//! Binding to a network adapter, and pausing while the data is being checked.

use std::{sync::Arc, time::Duration};

use tempfile::TempDir;
use tokio::sync::Semaphore;

use crate::{
    AddTorrent, AddTorrentOptions, BitV, BitVFactory, CreateTorrentOptions, ManagedTorrent,
    Session, SessionOptions, api::TorrentIdOrHash, create_torrent, spawn_utils::BlockingSpawner,
    type_aliases::BF,
};

async fn torrent_bytes(trackers: Vec<String>) -> bytes::Bytes {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("data.bin");
    std::fs::write(&file, vec![7u8; 100_000]).unwrap();
    create_torrent(
        &file,
        CreateTorrentOptions {
            trackers,
            piece_length: Some(16384),
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await
    .unwrap()
    .as_bytes()
    .unwrap()
}

fn offline_options() -> SessionOptions {
    SessionOptions {
        dht: None,
        listen: None,
        disable_local_service_discovery: true,
        ipv4_only: true,
        ..Default::default()
    }
}

async fn add(session: &Arc<Session>, bytes: bytes::Bytes, paused: bool) -> Arc<ManagedTorrent> {
    session
        .add_torrent(
            AddTorrent::from_bytes(bytes),
            Some(AddTorrentOptions {
                paused,
                overwrite: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .into_handle()
        .unwrap()
}

/// Whether the web seed and the HTTP tracker on 127.0.0.1 are contacted by a
/// session bound to `device`.
#[cfg(target_os = "linux")]
async fn contacted_through(device: &str) -> (bool, bool) {
    use tokio::net::TcpListener;
    let web_seed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracker_url = format!("http://{}/announce", tracker.local_addr().unwrap());

    let out = TempDir::new().unwrap();
    let session = Session::new_with_opts(
        out.path().to_owned(),
        SessionOptions {
            bind_device_name: Some(device.to_owned()),
            ..offline_options()
        },
    )
    .await
    .unwrap();
    let handle = add(&session, torrent_bytes(vec![tracker_url]).await, false).await;
    session.set_web_seeds(
        handle.info_hash(),
        vec![format!(
            "http://{}/data.bin",
            web_seed.local_addr().unwrap()
        )],
    );

    let wait = Duration::from_secs(8);
    let (web_seed, tracker) = tokio::join!(
        tokio::time::timeout(wait, web_seed.accept()),
        tokio::time::timeout(wait, tracker.accept()),
    );
    session.stop().await;
    (web_seed.is_ok(), tracker.is_ok())
}

/// A request to 127.0.0.1 can only arrive if it is allowed to use "lo".
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn web_seeds_and_http_trackers_keep_to_the_bound_device() {
    let Some(other) = std::fs::read_dir("/sys/class/net")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .find(|name| name != "lo")
    else {
        eprintln!("skipped: there is no device besides lo");
        return;
    };
    assert_eq!(contacted_through("lo").await, (true, true));
    assert_eq!(contacted_through(&other).await, (false, false), "{other}");
}

/// Holds the fast-resume check until the test lets it go.
struct HeldBitVFactory(Arc<Semaphore>);

#[async_trait::async_trait]
impl BitVFactory for HeldBitVFactory {
    async fn load(&self, _: TorrentIdOrHash) -> anyhow::Result<Option<Box<dyn BitV>>> {
        self.0.acquire().await?.forget();
        // 7 pieces, none of them claimed: passes fast resume.
        let have: BF = BF::from_boxed_slice(vec![0u8; 1].into_boxed_slice());
        Ok(Some(Box::new(have)))
    }

    async fn clear(&self, _: TorrentIdOrHash) -> anyhow::Result<()> {
        Ok(())
    }

    async fn store_initial_check(
        &self,
        _: TorrentIdOrHash,
        b: BF,
    ) -> anyhow::Result<Box<dyn BitV>> {
        Ok(Box::new(b))
    }
}

async fn held_session(out: &TempDir) -> (Arc<Session>, Arc<Semaphore>) {
    let gate = Arc::new(Semaphore::new(0));
    let session = Session::new_with_opts(
        out.path().to_owned(),
        SessionOptions {
            disable_trackers: true,
            bitv_factory: Some(Arc::new(HeldBitVFactory(gate.clone()))),
            ..offline_options()
        },
    )
    .await
    .unwrap();
    (session, gate)
}

#[tokio::test(flavor = "multi_thread")]
async fn pause_during_fast_resume_check_is_kept() {
    let out = TempDir::new().unwrap();
    let (session, gate) = held_session(&out).await;
    let handle = add(&session, torrent_bytes(vec![]).await, false).await;

    session.pause(&handle).await.unwrap();
    gate.add_permits(1);
    handle.wait_until_initialized().await.unwrap();
    assert!(handle.is_paused());
    assert!(handle.live().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_during_fast_resume_check_is_kept() {
    let out = TempDir::new().unwrap();
    let (session, gate) = held_session(&out).await;
    let handle = add(&session, torrent_bytes(vec![]).await, true).await;

    session.unpause(&handle).await.unwrap();
    gate.add_permits(1);
    handle.wait_until_initialized().await.unwrap();
    assert!(!handle.is_paused());
    assert!(handle.live().is_some());
}
