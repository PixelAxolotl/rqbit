use std::{net::Ipv4Addr, path::Path, sync::Arc, time::Duration};

use anyhow::Context;
use sha1w::{ISha1, Sha1};
use tempfile::TempDir;
use tokio::time::timeout;

use crate::{
    AddTorrent, AddTorrentOptions, Session, SessionOptions, listen::ListenerOptions,
    tests::test_util::setup_test_logging,
};

const PIECE: usize = 16384;

/// The first two files end exactly where the third one starts.
const FILES: [(&str, usize); 4] = [
    ("aligned/a.bin", PIECE),
    ("empty/a.bin", 0),
    ("b.bin", PIECE + 1000),
    ("wanted-empty.bin", 0),
];
const WANTED: [usize; 2] = [2, 3];

fn torrent(data: &[u8]) -> Vec<u8> {
    let mut out = b"d4:infod5:filesl".to_vec();
    for (name, len) in FILES {
        out.extend(format!("d6:lengthi{len}e4:pathl").bytes());
        for part in name.split('/') {
            out.extend(format!("{}:{part}", part.len()).bytes());
        }
        out.extend(b"ee");
    }
    let hashes = data.chunks(PIECE).flat_map(|piece| {
        let mut hash = Sha1::new();
        hash.update(piece);
        hash.finish()
    });
    let hashes: Vec<u8> = hashes.collect();
    let len = hashes.len();
    out.extend(format!("e4:name1:t12:piece lengthi{PIECE}e6:pieces{len}:").bytes());
    out.extend(hashes);
    out.extend(b"ee");
    out
}

/// A session that has the wanted files in `dir`, from `peer` if they are not there.
async fn have_wanted(
    dir: &Path,
    torrent: &[u8],
    peer: Option<&Arc<Session>>,
) -> anyhow::Result<Arc<Session>> {
    let session = Session::new_with_opts(
        dir.into(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: Some(ListenerOptions {
                listen_addr: (Ipv4Addr::LOCALHOST, 0).into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;
    let peer = peer.map(|p| p.listen_addr().context("no address"));
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(torrent.to_vec()),
            Some(AddTorrentOptions {
                output_folder: Some(dir.to_str().unwrap().to_owned()),
                overwrite: true,
                only_files: Some(WANTED.to_vec()),
                initial_peers: Some(peer.transpose()?.into_iter().collect()),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle")?;
    timeout(Duration::from_secs(10), handle.wait_until_completed())
        .await
        .context("not completed")??;
    Ok(session)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_e2e_unselected_files_before_a_selected_one() -> anyhow::Result<()> {
    setup_test_logging();
    let data: Vec<u8> = (0..2 * PIECE + 1000).map(|i| (i % 251) as u8).collect();
    let torrent = torrent(&data);
    let dirs = [(); 3].map(|_| TempDir::with_prefix("test_e2e_unselected").unwrap());
    std::fs::write(dirs[0].path().join("b.bin"), &data[PIECE..])?;

    // Each one downloads from the one before, which lacks the unselected files.
    let mut sessions: Vec<Arc<Session>> = Vec::new();
    for dir in &dirs {
        let session = have_wanted(dir.path(), &torrent, sessions.last()).await?;
        sessions.push(session);
        let names = std::fs::read_dir(dir.path())?.map(|e| Ok(e?.file_name()));
        let mut names = names.collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        assert_eq!(names, ["b.bin", "wanted-empty.bin"]);
        assert!(std::fs::read(dir.path().join("b.bin"))? == data[PIECE..]);
    }
    Ok(())
}
