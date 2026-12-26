use std::{net::Ipv4Addr, time::Duration};

use anyhow::Context;
use tempfile::TempDir;
use tokio::{io::AsyncReadExt, time::timeout};
use tracing::info;

use crate::{
    AddTorrent, CreateTorrentOptions, Session, create_torrent,
    spawn_utils::BlockingSpawner,
    tests::test_util::{TestPeerMetadata, setup_test_logging},
};

use super::test_util::create_default_random_dir_with_torrents;

async fn e2e_stream() -> anyhow::Result<()> {
    setup_test_logging();
    let files = create_default_random_dir_with_torrents(1, 8192, Some("test_e2e_stream"));
    let torrent = create_torrent(
        files.path(),
        CreateTorrentOptions {
            name: None,
            piece_length: Some(1024),
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await?;

    let orig_content = std::fs::read(files.path().join("0.data")).unwrap();
    let server_session = Session::new_with_opts(
        files.path().into(),
        crate::SessionOptions {
            dht: None,
            peer_id: Some(TestPeerMetadata::good().as_peer_id()),
            persistence: None,
            listen: Some(crate::listen::ListenerOptions {
                listen_addr: (Ipv4Addr::LOCALHOST, 16001).into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await
    .context("error creating server session")?;

    info!("created server session");

    timeout(
        Duration::from_secs(5),
        server_session
            .add_torrent(
                AddTorrent::from_bytes(torrent.as_bytes()?),
                Some(crate::AddTorrentOptions {
                    paused: false,
                    output_folder: Some(files.path().to_str().unwrap().to_owned()),
                    overwrite: true,
                    ..Default::default()
                }),
            )
            .await?
            .into_handle()
            .unwrap()
            .wait_until_completed(),
    )
    .await?
    .context("error adding torrent")?;

    info!("server torrent was completed");

    let peer = server_session
        .listen_addr()
        .context("expected listen_addr to be set")?;

    let client_dir = TempDir::with_prefix("test_e2e_stream_client")?;

    let client_session = Session::new_with_opts(
        client_dir.path().into(),
        crate::SessionOptions {
            dht: None,
            persistence: None,
            peer_id: Some(TestPeerMetadata::good().as_peer_id()),
            ..Default::default()
        },
    )
    .await?;

    info!("created client session");

    let client_handle = client_session
        .add_torrent(
            AddTorrent::from_bytes(torrent.as_bytes()?),
            Some(crate::AddTorrentOptions {
                paused: false,
                initial_peers: Some(vec![peer]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .unwrap();

    client_handle.wait_until_initialized().await?;

    info!("client torrent initialized, starting stream");

    let mut stream = client_handle.stream(0).await?;
    let mut buf = Vec::<u8>::with_capacity(8192);
    stream.read_to_end(&mut buf).await?;

    if buf != orig_content {
        panic!("contents differ")
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_e2e_stream() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), e2e_stream()).await?
}

async fn seeder(
    files: &std::path::Path,
    torrent: &crate::CreateTorrentResult,
) -> anyhow::Result<(std::sync::Arc<Session>, std::net::SocketAddr)> {
    let session = Session::new_with_opts(
        files.into(),
        crate::SessionOptions {
            dht: None,
            peer_id: Some(TestPeerMetadata::good().as_peer_id()),
            persistence: None,
            listen: Some(crate::listen::ListenerOptions {
                listen_addr: (Ipv4Addr::LOCALHOST, 0).into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;
    let opts = crate::AddTorrentOptions {
        output_folder: Some(files.to_str().unwrap().to_owned()),
        overwrite: true,
        ..Default::default()
    };
    session
        .add_torrent(AddTorrent::from_bytes(torrent.as_bytes()?), Some(opts))
        .await?
        .into_handle()
        .unwrap()
        .wait_until_completed()
        .await?;
    let addr = session.listen_addr().context("no listen address")?;
    Ok((session, addr))
}

async fn small_torrent(files: &std::path::Path) -> anyhow::Result<crate::CreateTorrentResult> {
    let opts = CreateTorrentOptions {
        name: None,
        piece_length: Some(1024),
        ..Default::default()
    };
    create_torrent(files, opts, &BlockingSpawner::new(1)).await
}

// Streams that wait for data held the permits that writing the data needs.
async fn many_waiting_streams() -> anyhow::Result<()> {
    setup_test_logging();
    let files = create_default_random_dir_with_torrents(1, 8192, Some("test_many_streams"));
    let torrent = small_torrent(files.path()).await?;
    let content = std::fs::read(files.path().join("0.data"))?;
    let (_server, peer) = seeder(files.path(), &torrent).await?;

    let dir = TempDir::with_prefix("test_many_streams_client")?;
    let client = Session::new_with_opts(
        dir.path().into(),
        crate::SessionOptions {
            dht: None,
            persistence: None,
            peer_id: Some(TestPeerMetadata::good().as_peer_id()),
            ..Default::default()
        },
    )
    .await?;
    let handle = client
        .add_torrent(AddTorrent::from_bytes(torrent.as_bytes()?), None)
        .await?
        .into_handle()
        .unwrap();
    handle.wait_until_initialized().await?;

    let permits = handle.shared().spawner.semaphore().available_permits();
    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..permits + 2 {
        let mut stream = handle.clone().stream(0).await?;
        readers.spawn(async move {
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.map(|_| buf)
        });
    }
    // No peer yet, so all of them wait.
    tokio::time::sleep(Duration::from_millis(100)).await;
    handle
        .live()
        .context("not live")?
        .add_peer_if_not_seen(peer)?;
    while let Some(read) = readers.join_next().await {
        assert!(read?? == content, "contents differ");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_many_waiting_streams_do_not_block_the_download() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), many_waiting_streams()).await?
}

// Pieces of an unselected file never finish the torrent, and so few bytes do not reach the
// flush threshold: only the pause can write them to the bitfield file.
async fn pause_flushes() -> anyhow::Result<()> {
    setup_test_logging();
    let files = create_default_random_dir_with_torrents(2, 8192, Some("test_pause_flush"));
    let torrent = small_torrent(files.path()).await?;
    let (_server, peer) = seeder(files.path(), &torrent).await?;

    let dir = TempDir::with_prefix("test_pause_flush_client")?;
    let state = TempDir::with_prefix("test_pause_flush_state")?;
    let client = Session::new_with_opts(
        dir.path().into(),
        crate::SessionOptions {
            dht: None,
            fastresume: true,
            persistence: Some(crate::SessionPersistenceConfig::Json {
                folder: Some(state.path().into()),
            }),
            peer_id: Some(TestPeerMetadata::good().as_peer_id()),
            ..Default::default()
        },
    )
    .await?;
    let opts = crate::AddTorrentOptions {
        only_files: Some(vec![0]),
        initial_peers: Some(vec![peer]),
        ..Default::default()
    };
    let handle = client
        .add_torrent(AddTorrent::from_bytes(torrent.as_bytes()?), Some(opts))
        .await?
        .into_handle()
        .unwrap();
    handle.wait_until_completed().await?;

    let bitfield = state
        .path()
        .join(format!("{}.bitv", handle.info_hash().as_string()));
    let saved = || std::fs::read(&bitfield).map(|b| b.iter().map(|b| b.count_ones()).sum::<u32>());
    while saved()? != 8 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The finished torrent drops its seeder. A stream opened before that is done would find
    // the peer gone for good.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut stream = handle.clone().stream(1).await?;
    stream.read_to_end(&mut Vec::new()).await?;
    drop(stream);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(saved()?, 8, "something else flushed the bitfield");
    client.pause(&handle).await?;
    while saved()? != 16 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pause_saves_the_pieces_we_have() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), pause_flushes()).await?
}
