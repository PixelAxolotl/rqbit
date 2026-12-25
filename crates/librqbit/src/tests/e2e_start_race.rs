//! Resuming a torrent while its initial check is ending.

use std::time::Duration;

use super::test_util::create_default_random_dir_with_torrents;
use crate::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, Session, SessionOptions, create_torrent,
    spawn_utils::BlockingSpawner, torrent_state::ManagedTorrentState,
};

// The check must not count as finished before its result is in the state: a resume would then
// start a second one on the same state, and the torrent would be left without its files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_no_second_check_before_the_first_ones_result_is_in() -> anyhow::Result<()> {
    let dir = create_default_random_dir_with_torrents(1, 8 * 1024 * 1024, Some("rqbit_race"));
    let torrent = create_torrent(
        dir.path(),
        CreateTorrentOptions::default(),
        &BlockingSpawner::new(1),
    )
    .await?;
    let session = Session::new_with_opts(
        dir.path().into(),
        SessionOptions {
            dht: None,
            persistence: None,
            disable_local_service_discovery: true,
            ..Default::default()
        },
    )
    .await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(torrent.as_bytes()?),
            Some(AddTorrentOptions {
                paused: true,
                output_folder: Some(dir.path().to_str().unwrap().to_owned()),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .unwrap();

    // Keep the check from storing its result, and give it time to finish.
    let g = handle.locked.read();
    let ManagedTorrentState::Initializing(init) = &g.state else {
        panic!("the check was over before it could be held up");
    };
    std::thread::sleep(Duration::from_secs(2));
    assert!(!init.try_start_check(), "a second check could start");
    drop(g);
    Ok(())
}
