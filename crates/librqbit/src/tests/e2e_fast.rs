//! The Fast extension (BEP 6): a real session against a wire-level peer, and two sessions.

use std::{
    collections::HashSet,
    net::SocketAddr,
    time::{Duration, Instant},
};

use anyhow::Context;
use librqbit_core::Id20;
use tokio::{io::AsyncReadExt, time::timeout};

use super::fake_peer::{
    BLOCK, ClientOpts, FakePeer, Fixture, PIECES, Recv, SeederOpts, Wire, handshake_bytes, peer_id,
    run, start_client, start_seeder,
};

const SUGGEST_PIECE: u8 = 13;
const HAVE_ALL: u8 = 14;
const HAVE_NONE: u8 = 15;
const ALLOWED_FAST: u8 = 17;

/// Long enough for everything a session sends on its own after the handshake.
const QUIET: Duration = Duration::from_millis(700);

async fn connect_fast(addr: SocketAddr, info_hash: Id20) -> anyhow::Result<FakePeer> {
    let mut p = FakePeer::connect_without_handshake(addr).await?;
    let mut hs = handshake_bytes(info_hash, &peer_id(b"-FK0006-"));
    hs[27] |= 0x04;
    p.send_raw(&hs).await?;
    let mut reply = [0u8; 68];
    timeout(Duration::from_secs(5), p.stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply[27] & 0x04 != 0, "fast bit not set in the reply");
    Ok(p)
}

async fn listening_client(seed: &Fixture) -> anyhow::Result<Fixture> {
    start_client(
        seed,
        ClientOpts {
            listen: true,
            ..Default::default()
        },
    )
    .await
}

async fn completed(client: &Fixture) -> anyhow::Result<()> {
    timeout(
        Duration::from_secs(20),
        client.handle.wait_until_completed(),
    )
    .await
    .context("not completed")?
}

async fn next_request(peer: &mut FakePeer) -> anyhow::Result<(u32, u32, u32)> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match peer
            .recv(deadline.saturating_duration_since(Instant::now()))
            .await
        {
            Recv::Msg(Wire::Request(p, b, l)) => return Ok((p, b, l)),
            Recv::Msg(_) => {}
            Recv::Timeout => anyhow::bail!("no request"),
            Recv::Closed => anyhow::bail!("closed, no request"),
        }
    }
}

/// Serves every request until the client has announced all `pieces`. Returns the pieces that
/// were requested.
async fn serve_until_have(
    peer: &mut FakePeer,
    seed: &Fixture,
    pieces: HashSet<u32>,
) -> anyhow::Result<HashSet<u32>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let (mut haves, mut requested) = (HashSet::new(), HashSet::new());
    while !pieces.is_subset(&haves) {
        match peer
            .recv(deadline.saturating_duration_since(Instant::now()))
            .await
        {
            Recv::Msg(Wire::Request(p, b, l)) => {
                requested.insert(p);
                peer.piece(p, b, seed.block(p, b, l)).await?;
            }
            Recv::Msg(Wire::Have(p)) => {
                haves.insert(p);
            }
            Recv::Msg(_) => {}
            Recv::Timeout => anyhow::bail!("timed out, have {haves:?}"),
            // A finished client leaves a peer that has everything, maybe before the last "have".
            Recv::Closed if pieces.is_subset(&requested) => break,
            Recv::Closed => anyhow::bail!("closed, have {haves:?}"),
        }
    }
    Ok(requested)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_seeder_sends_have_all_only_to_fast_peers() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;

        let mut peer = connect_fast(seed.addr(), seed.info_hash).await?;
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert!(msgs.contains(&Wire::Other(HAVE_ALL)), "{msgs:?}");
        assert!(!msgs.iter().any(|m| matches!(m, Wire::Bitfield(_))));

        let mut peer =
            FakePeer::connect(seed.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert!(msgs.contains(&Wire::Bitfield(vec![0xf0])), "{msgs:?}");
        assert!(!msgs.iter().any(|m| matches!(m, Wire::Other(_))));
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_request_for_a_missing_piece_is_rejected() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;

        let mut peer = connect_fast(client.addr(), seed.info_hash).await?;
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert!(msgs.contains(&Wire::Other(HAVE_NONE)), "{msgs:?}");
        peer.request(1, BLOCK, BLOCK).await?;
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert_eq!(msgs, vec![Wire::Reject(1, BLOCK, BLOCK)]);

        // Without the extension there is no way to say no but to disconnect.
        let mut peer =
            FakePeer::connect(client.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        peer.request(1, BLOCK, BLOCK).await?;
        peer.expect_closed(Duration::from_secs(5)).await?;
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_fast_message_from_a_peer_without_the_extension_disconnects() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let mut peer =
            FakePeer::connect(seed.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        peer.send(HAVE_NONE, &[]).await?;
        peer.expect_closed(Duration::from_secs(5)).await?;
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_allowed_fast_pieces_are_downloaded_while_choked() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;

        let mut peer = connect_fast(client.addr(), seed.info_hash).await?;
        peer.send(HAVE_ALL, &[]).await?;
        peer.send(SUGGEST_PIECE, &1u32.to_be_bytes()).await?;
        // Nonsense is ignored.
        peer.send(ALLOWED_FAST, &1000u32.to_be_bytes()).await?;
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert!(!msgs.iter().any(|m| matches!(m, Wire::Request(..))));

        peer.send(ALLOWED_FAST, &2u32.to_be_bytes()).await?;
        let requested = serve_until_have(&mut peer, &seed, HashSet::from([2])).await?;
        assert_eq!(requested, HashSet::from([2]));
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert!(!msgs.iter().any(|m| matches!(m, Wire::Request(..))));

        // The unchoke wakes the requester at once, not at its next poll.
        let unchoked = Instant::now();
        peer.unchoke().await?;
        let (piece, begin, len) = next_request(&mut peer).await?;
        assert!(unchoked.elapsed() < Duration::from_secs(2));
        peer.piece(piece, begin, seed.block(piece, begin, len))
            .await?;
        serve_until_have(&mut peer, &seed, HashSet::from([0, 1, 3])).await?;
        completed(&client).await?;
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rejected_requests_are_asked_again_later() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;

        let mut peer = connect_fast(client.addr(), seed.info_hash).await?;
        peer.send(HAVE_ALL, &[]).await?;
        peer.unchoke().await?;

        // Reject the first request, and what the client cancels because of it.
        let (rejected, begin, len) = next_request(&mut peer).await?;
        peer.send(16, &FakePeer::triple(rejected, begin, len))
            .await?;
        let mut answered_cancels = 0;
        let mut early = Vec::new();
        let until = Instant::now() + Duration::from_millis(1500);
        while let Recv::Msg(m) = peer
            .recv(until.saturating_duration_since(Instant::now()))
            .await
        {
            match m {
                Wire::Cancel(p, b, l) => {
                    assert_eq!(p, rejected);
                    peer.send(16, &FakePeer::triple(p, b, l)).await?;
                    answered_cancels += 1;
                }
                Wire::Request(p, b, l) if p != rejected => {
                    peer.piece(p, b, seed.block(p, b, l)).await?;
                }
                Wire::Request(_, b, _) => early.push(b),
                _ => {}
            }
        }
        assert!(answered_cancels <= 1);
        // The other block may have been requested before the reject arrived, the rejected one
        // must not be requested again.
        assert!(!early.contains(&begin), "asked again at once: {early:?}");

        let requested = serve_until_have(&mut peer, &seed, HashSet::from([rejected])).await?;
        assert!(requested.contains(&rejected));
        completed(&client).await?;
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_requests_rejected_by_a_choke_are_sent_again_after_the_unchoke() -> anyhow::Result<()>
{
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;

        let mut peer = connect_fast(client.addr(), seed.info_hash).await?;
        peer.send(HAVE_ALL, &[]).await?;
        peer.unchoke().await?;
        let mut requests = HashSet::from([next_request(&mut peer).await?]);
        let (msgs, _) = peer.collect(QUIET).await;
        requests.extend(msgs.iter().filter_map(|m| match m {
            Wire::Request(p, b, l) => Some((*p, *b, *l)),
            _ => None,
        }));
        assert_eq!(requests.len(), PIECES as usize * 2);

        peer.send(0, &[]).await?;
        for (p, b, l) in &requests {
            peer.send(16, &FakePeer::triple(*p, *b, *l)).await?;
        }
        let (msgs, closed) = peer.collect(QUIET).await;
        assert!(!closed);
        assert!(!msgs.iter().any(|m| matches!(m, Wire::Request(..))));

        let unchoked = Instant::now();
        peer.unchoke().await?;
        let (p, b, l) = next_request(&mut peer).await?;
        assert!(unchoked.elapsed() < Duration::from_secs(1));
        peer.piece(p, b, seed.block(p, b, l)).await?;
        serve_until_have(&mut peer, &seed, (0..PIECES).collect()).await?;
        completed(&client).await?;
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_two_sessions_transfer() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = start_client(
            &seed,
            ClientOpts {
                initial_peers: vec![seed.addr()],
                ..Default::default()
            },
        )
        .await?;
        completed(&client).await?;
        let got = std::fs::read(find_file(client._dir.path()))?;
        assert!(got == seed.content, "content differs");
        Ok(())
    })
    .await
}

fn find_file(dir: &std::path::Path) -> std::path::PathBuf {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .find(|e| e.file_name() == "0.data")
        .expect("downloaded file")
        .into_path()
}
