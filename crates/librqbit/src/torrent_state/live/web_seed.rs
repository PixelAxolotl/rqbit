//! Web seeds (BEP 19): plain HTTP servers that hold the content.
//!
//! Each web seed is treated like a peer that has every piece. A fetcher task
//! reserves a piece the normal way (under a synthetic peer address), pulls it
//! with HTTP range requests, and hands the bytes to the same write and
//! hash-check path peers use, so a bad web seed is caught by the piece hash.
//!
//! The URLs live on the session (`Session::set_web_seeds`), so the app can
//! supply them without the torrent file format carrying them, and the switch
//! can be flipped while torrents run.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};

use anyhow::Context;
use librqbit_core::constants::CHUNK_SIZE;
use tracing::{debug, error, trace, warn};

use super::*;

/// Most web seed URLs worked on at once per torrent.
const MAX_ACTIVE: usize = 2;
/// Failures in a row before a URL is left alone for a while.
const FAILURES_BEFORE_PAUSE: u32 = 4;
const PAUSE_AFTER_FAILURES: Duration = Duration::from_secs(600);

pub(super) fn write_to_disk(
    state: &TorrentStateLive,
    addr: PeerHandle,
    counters: &AtomicPeerCounters,
    piece: &Piece<ByteBuf<'_>>,
    chunk_info: &ChunkInfo,
) -> anyhow::Result<()> {
    let index = piece.index;

    // If someone stole the piece by now, ignore it.
    // However if they didn't, don't let them steal it while we are writing.
    // So that by the time we are done writing AND if it was the last piece,
    // we can actually checksum etc.
    // Otherwise it might get into some weird state.
    let ppl_guard = {
        let g = state.lock_read("check_steal");

        let ppl = state
            .per_piece_locks
            .get(piece.index as usize)
            .map(|l| l.read());

        match g.get_pieces()?.get_inflight(chunk_info.piece_index) {
            Some(inflight) if inflight.peer == addr => {}
            Some(inflight) => {
                debug!(
                    "in-flight piece {} was stolen by {}, ignoring",
                    chunk_info.piece_index, inflight.peer
                );
                return Ok(());
            }
            None => {
                debug!(
                    "in-flight piece {} not found. it was probably completed by someone else",
                    chunk_info.piece_index
                );
                return Ok(());
            }
        };

        ppl
    };

    // While we hold per piece lock, noone can steal it.
    // So we can proceed writing knowing that the piece is ours now and will still be by the time
    // the write is finished.
    //

    if !cfg!(feature = "_disable_disk_write_net_benchmark") {
        match state.file_ops().write_chunk(addr, piece, chunk_info) {
            Ok(()) => {}
            Err(e) => {
                error!(
                    id = state.shared.id,
                    info_hash = ?state.shared.info_hash,
                    "FATAL: error writing chunk to disk: {e:#}"
                );
                return state.on_fatal_error(e);
            }
        };
    }

    let mut resumed = false;
    let full_piece_download_time = {
        let mut g = state.lock_write("mark_chunk_downloaded");
        let chunk_marking_result = g.get_pieces_mut()?.mark_chunk_downloaded(piece);
        trace!(?piece, chunk_marking_result=?chunk_marking_result);

        match chunk_marking_result {
            Some(ChunkMarkingResult::Completed) => {
                trace!("piece={} done, will write and checksum", piece.index);
                // Remove from inflight to prevent others from stealing it during hash check.
                resumed = g
                    .get_pieces()?
                    .get_inflight(chunk_info.piece_index)
                    .is_some_and(|i| i.resumed);
                g.get_pieces_mut()?.take_inflight(chunk_info.piece_index)
            }
            Some(ChunkMarkingResult::PreviouslyCompleted) => {
                // TODO: we might need to send cancellations here.
                debug!("piece={} was done by someone else, ignoring", piece.index);
                return Ok(());
            }
            Some(ChunkMarkingResult::NotCompleted) => None,
            None => {
                anyhow::bail!(
                    "bogus data received: {:?}, cannot map this to a chunk, dropping peer",
                    piece
                );
            }
        }
    };

    // We don't care about per piece lock anymore, as it's removed from inflight pieces.
    // It shouldn't impact perf anyway, but dropping just in case.
    drop(ppl_guard);

    let full_piece_download_time = match full_piece_download_time {
        Some(t) => t,
        None => return Ok(()),
    };

    // Pieces whose expected hash is unknown (BEP 52: the piece layer of their file was
    // not fetched yet) are never reserved. Should one complete all the same, it cannot be
    // trusted: it fails like a piece whose hash did not match, and is downloaded again.
    if !state.metadata.info.can_verify_piece(chunk_info.piece_index) {
        warn!(
            id = state.shared.id,
            info_hash = ?state.shared.info_hash,
            ?addr,
            "piece={index} cannot be verified yet: its piece layer is not known"
        );
        state
            .lock_write("mark_piece_unverifiable")
            .get_pieces_mut()?
            .mark_piece_hash_failed(chunk_info.piece_index);
        state.new_pieces_notify.notify_waiters();
        anyhow::bail!("piece {index} cannot be verified: its piece layer is not known")
    }

    let checked = state
        .file_ops()
        .check_piece(chunk_info.piece_index)
        .with_context(|| format!("error checking piece={index}"));
    if checked.is_err() {
        state
            .lock_write("mark_piece_unchecked")
            .get_pieces_mut()?
            .mark_piece_hash_failed(chunk_info.piece_index);
        state.new_pieces_notify.notify_waiters();
    }
    match checked? {
        true => {
            let file_bytes = {
                let mut g = state.lock_write("mark_piece_downloaded");
                let pieces = g.get_pieces_mut()?;
                pieces.mark_piece_hash_ok(chunk_info.piece_index);
                pieces.chunks().file_bytes_in_piece(chunk_info.piece_index)
            };

            // Global piece counters.
            let piece_len = state.lengths.piece_length(chunk_info.piece_index) as u64;
            state
                .stats
                .downloaded_and_checked_bytes
                // This counter is used to compute "is_finished", so using
                // stronger ordering.
                .fetch_add(piece_len, Ordering::Release);
            state
                .stats
                .downloaded_and_checked_pieces
                // This counter is used to compute "is_finished", so using
                // stronger ordering.
                .fetch_add(1, Ordering::Release);
            // Padding is not part of what we have, like in the chunk
            // tracker's progress.
            state
                .stats
                .have_bytes
                .fetch_add(file_bytes, Ordering::Relaxed);
            #[allow(clippy::cast_possible_truncation)]
            state.stats.total_piece_download_ms.fetch_add(
                full_piece_download_time.as_millis() as u64,
                Ordering::Relaxed,
            );

            // Per-peer piece counters.
            counters.on_piece_completed(piece_len, (!resumed).then_some(full_piece_download_time));
            state.peers.reset_peer_backoff(addr);

            trace!(piece = index, "successfully downloaded and verified");

            state.on_piece_completed(chunk_info.piece_index)?;

            state.transmit_haves(chunk_info.piece_index);
        }
        false => {
            warn!(
                id = state.shared.id,
                info_hash = ?state.shared.info_hash,
                ?addr,
                "checksum for piece={} did not validate", index
            );
            let to_blame = state
                .lock_write("mark_piece_broken")
                .get_pieces_mut()?
                .mark_piece_hash_failed_by(chunk_info.piece_index, addr);
            state.new_pieces_notify.notify_waiters();
            // Another peer's blocks may be the bad ones. The piece is now downloaded afresh.
            if to_blame {
                anyhow::bail!("i am probably a bogus peer. dying.")
            }
        }
    };
    Ok(())
}

/// One stretch of a piece, served from one file (or zero padding).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Segment {
    Fetch {
        url: url::Url,
        start: u64,
        /// Inclusive, as in an HTTP `Range` header.
        end: u64,
    },
    Zeros(u64),
}

/// Whether a web seed URL is that of a directory holding `name/…`. A v2-only
/// torrent (BEP 52) has no `length`: one with a single file is told by a `file
/// tree` that holds nothing but a file called like the torrent.
fn is_multi_file(has_length: bool, name: &str, files: &[crate::file_info::FileInfo]) -> bool {
    let single_v2 =
        matches!(files, [f] if f.relative_filename.as_path() == std::path::Path::new(name));
    !has_length && !single_v2
}

/// Work out which HTTP requests make up bytes `[offset, offset + len)` of the
/// torrent. A single-file torrent's base URL is the file itself unless it ends
/// in `/`; a multi-file torrent's is the directory holding `name/…`.
pub(super) fn plan(
    base: &str,
    name: &str,
    multi_file: bool,
    files: &[crate::file_info::FileInfo],
    offset: u64,
    len: u64,
) -> anyhow::Result<Vec<Segment>> {
    let base = url::Url::parse(base).context("bad web seed url")?;
    if !matches!(base.scheme(), "http" | "https") {
        anyhow::bail!("web seed must be http or https");
    }
    let end = offset + len;
    let mut out = Vec::new();
    for f in files {
        let f_start = f.offset_in_torrent;
        let f_end = f_start + f.len;
        if f_end <= offset || f_start >= end || f.len == 0 {
            continue;
        }
        let from = offset.max(f_start);
        let to = end.min(f_end);
        if f.attrs.padding {
            out.push(Segment::Zeros(to - from));
            continue;
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("web seed url cannot take a path"))?;
            if multi_file {
                segs.pop_if_empty();
                segs.push(name);
                for c in f.relative_filename.components() {
                    segs.push(&c.as_os_str().to_string_lossy());
                }
            } else if base.path().ends_with('/') {
                segs.pop_if_empty();
                segs.push(name);
            }
        }
        out.push(Segment::Fetch {
            url,
            start: from - f_start,
            end: to - f_start - 1,
        });
    }
    Ok(out)
}

/// GET one byte range. Servers that ignore `Range` are refused unless they
/// answer exactly the bytes asked for.
async fn fetch_range(
    client: &reqwest::Client,
    url: url::Url,
    start: u64,
    end: u64,
) -> anyhow::Result<bytes::Bytes> {
    let want = end - start + 1;
    let resp = client
        .get(url)
        .header(reqwest::header::RANGE, format!("bytes={start}-{end}"))
        .send()
        .await
        .context("web seed request failed")?;
    let status = resp.status();
    if status != reqwest::StatusCode::PARTIAL_CONTENT
        && !(status == reqwest::StatusCode::OK && resp.content_length() == Some(want))
    {
        anyhow::bail!("web seed answered {status} to a range request");
    }
    if resp.content_length().is_some_and(|l| l != want) {
        anyhow::bail!(
            "web seed sent {:?} bytes, wanted {want}",
            resp.content_length()
        );
    }
    let body = resp.bytes().await.context("web seed body failed")?;
    if body.len() as u64 != want {
        anyhow::bail!("web seed sent {} bytes, wanted {want}", body.len());
    }
    Ok(body)
}

/// Reserve a piece for the synthetic peer `addr`.
fn reserve(state: &TorrentStateLive, addr: PeerHandle) -> Option<ValidPieceIndex> {
    let mut g = state.lock_write("web_seed_reserve");
    let TorrentStateLocked {
        pieces,
        file_priorities,
        ..
    } = &mut **g;
    let pieces = pieces.as_mut()?;
    if let Some(session) = state.torrent().session.upgrade() {
        let own = state.torrent().options.sequential;
        pieces.set_sequential(own.unwrap_or_else(|| session.sequential()));
    }
    match pieces.acquire_piece(AcquireRequest {
        peer: addr,
        // No average time: a web seed never steals from real peers.
        peer_avg_time: None,
        priority_pieces: state.streams.iter_next_pieces(&state.lengths),
        file_priorities,
        file_infos: &state.metadata.file_infos,
        // A piece whose expected hash is not known yet (BEP 52: its file's piece
        // layer is still being fetched from peers) could not be checked.
        peer_has_piece: |p| state.metadata.info.can_verify_piece(p),
        can_steal: |_| false,
    }) {
        AcquireResult::Reserved(p) => {
            // A web seed fetches the whole piece, which is checked once no block is missing.
            // Blocks left by a peer would still be in place by then.
            pieces.forget_blocks(p);
            Some(p)
        }
        AcquireResult::Stolen { .. } | AcquireResult::NoneAvailable => None,
    }
}

fn give_back(state: &TorrentStateLive, addr: PeerHandle) {
    if let Ok(pieces) = state.lock_write("web_seed_release").get_pieces_mut() {
        pieces.release_pieces_owned_by(addr);
    }
    state.new_pieces_notify.notify_waiters();
}

enum Round {
    Idle,
    Fetched,
}

async fn one_piece(
    state: &Arc<TorrentStateLive>,
    client: &reqwest::Client,
    base: &str,
    addr: PeerHandle,
    counters: &AtomicPeerCounters,
) -> anyhow::Result<Round> {
    let Some(piece) = reserve(state, addr) else {
        return Ok(Round::Idle);
    };
    let result = async {
        let len = state.lengths.piece_length(piece) as u64;
        let offset = state.lengths.piece_offset(piece);
        let info = state.info();
        let name = info.name().map(|n| n.into_owned()).unwrap_or_default();
        let multi = is_multi_file(
            info.info().length.is_some(),
            &name,
            &state.metadata.file_infos,
        );
        let segments = plan(base, &name, multi, &state.metadata.file_infos, offset, len)?;
        let mut buf: Vec<u8> = Vec::with_capacity(len as usize);
        for seg in segments {
            match seg {
                Segment::Zeros(n) => buf.resize(buf.len() + n as usize, 0),
                Segment::Fetch { url, start, end } => {
                    let want = (end - start + 1).min(u32::MAX as u64) as u32;
                    if let Some(n) = std::num::NonZeroU32::new(want) {
                        state.ratelimits.prepare_for_download(n).await?;
                        if let Some(session) = state.torrent().session.upgrade() {
                            session.ratelimits.prepare_for_download(n).await?;
                        }
                    }
                    buf.extend_from_slice(&fetch_range(client, url, start, end).await?);
                }
            }
        }
        if buf.len() as u64 != len {
            anyhow::bail!("assembled {} bytes for a {len} byte piece", buf.len());
        }
        let mut begin = 0u32;
        while (begin as usize) < buf.len() {
            let n = (buf.len() as u32 - begin).min(CHUNK_SIZE);
            let chunk_info = state
                .lengths
                .chunk_info_from_received_data(piece, begin, n)
                .context("piece does not split into chunks")?;
            let data = &buf[begin as usize..(begin + n) as usize];
            let msg = Piece::from_data(piece.get(), begin, data);
            counters
                .fetched_bytes
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            state
                .stats
                .fetched_bytes
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            state
                .session_stats
                .counters
                .fetched_bytes
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            state
                .shared
                .spawner
                .block_in_place_with_semaphore(|| {
                    write_to_disk(state, addr, counters, &msg, &chunk_info)
                })
                .await?;
            begin += n;
        }
        anyhow::Ok(())
    }
    .await;
    match result {
        Ok(()) => Ok(Round::Fetched),
        Err(e) => {
            give_back(state, addr);
            Err(e)
        }
    }
}

struct RunningGuard {
    set: Arc<parking_lot::Mutex<HashSet<String>>>,
    url: String,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.set.lock().remove(&self.url);
    }
}

async fn fetcher(
    state: Weak<TorrentStateLive>,
    base: String,
    slot: u16,
    _guard: RunningGuard,
) -> crate::Result<()> {
    let addr: PeerHandle = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), slot);
    // The session's client, so requests keep to its bound adapter and proxy.
    let Some(client) = state
        .upgrade()
        .and_then(|s| s.torrent().session.upgrade())
        .map(|s| s.web_seed_client.clone())
    else {
        return Ok(());
    };
    let counters = AtomicPeerCounters::default();
    let mut failures = 0u32;
    loop {
        let Some(st) = state.upgrade() else {
            return Ok(());
        };
        let enabled = st
            .torrent()
            .session
            .upgrade()
            .is_some_and(|s| s.web_seeds_enabled());
        if !enabled {
            give_back(&st, addr);
            return Ok(());
        }
        if st.is_finished() {
            drop(st);
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        let outcome = one_piece(&st, &client, &base, addr, &counters).await;
        drop(st);
        match outcome {
            Ok(Round::Fetched) => failures = 0,
            Ok(Round::Idle) => {
                if let Some(st) = state.upgrade() {
                    tokio::select! {
                        _ = st.new_pieces_notify.notified() => {},
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {},
                    }
                }
            }
            Err(e) => {
                failures += 1;
                debug!(url = %base, failures, "web seed failed: {e:#}");
                if failures >= FAILURES_BEFORE_PAUSE {
                    warn!(url = %base, "web seed keeps failing; pausing it for a while");
                    tokio::time::sleep(PAUSE_AFTER_FAILURES).await;
                    failures = 0;
                } else {
                    tokio::time::sleep(Duration::from_secs(1 << failures.min(5))).await;
                }
            }
        }
    }
}

/// Starts a fetcher for each configured web seed URL (up to [`MAX_ACTIVE`]),
/// and restarts ones that stopped because the switch was turned off and on.
pub(super) async fn task_manager(state: Weak<TorrentStateLive>) -> crate::Result<()> {
    let running: Arc<parking_lot::Mutex<HashSet<String>>> = Default::default();
    let mut next_slot: u16 = 1;
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let Some(st) = state.upgrade() else {
            return Ok(());
        };
        let Some(session) = st.torrent().session.upgrade() else {
            continue;
        };
        if !session.web_seeds_enabled() {
            continue;
        }
        let urls = session.web_seeds_for(&st.torrent().info_hash);
        for url in urls.into_iter().take(MAX_ACTIVE) {
            if !running.lock().insert(url.clone()) {
                continue;
            }
            let slot = next_slot;
            next_slot = next_slot.wrapping_add(1).max(1);
            trace!(%url, "starting web seed");
            let guard = RunningGuard {
                set: running.clone(),
                url: url.clone(),
            };
            st.spawn(
                debug_span!(parent: st.shared.span.clone(), "web_seed"),
                format!("[{}]web_seed", st.shared.id),
                fetcher(Arc::downgrade(&st), url, slot, guard),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_info::FileInfo;
    use librqbit_core::torrent_metainfo::FileDetailsAttrs;

    fn file(rel: &str, offset: u64, len: u64, padding: bool) -> FileInfo {
        FileInfo {
            relative_filename: rel.into(),
            offset_in_torrent: offset,
            piece_range: 0..0,
            attrs: FileDetailsAttrs {
                padding,
                ..Default::default()
            },
            len,
        }
    }

    #[test]
    fn single_file_uses_the_url_as_is() {
        let files = [file("movie.mkv", 0, 100, false)];
        let segs = plan("http://h/dl/movie.mkv", "movie.mkv", false, &files, 10, 20).unwrap();
        assert_eq!(
            segs,
            vec![Segment::Fetch {
                url: "http://h/dl/movie.mkv".parse().unwrap(),
                start: 10,
                end: 29
            }]
        );
    }

    #[test]
    fn a_v2_single_file_torrent_is_told_by_its_file_tree() {
        let one = [file("a.iso", 0, 100, false)];
        assert!(!is_multi_file(true, "whatever", &one));
        assert!(!is_multi_file(false, "a.iso", &one));
        assert!(is_multi_file(false, "dir", &one));
        let two = [file("a.iso", 0, 100, false), file("b", 128, 5, false)];
        assert!(is_multi_file(false, "a.iso", &two));
    }

    #[test]
    fn single_file_with_trailing_slash_appends_the_name() {
        let files = [file("a b.iso", 0, 100, false)];
        let segs = plan("http://h/dl/", "a b.iso", false, &files, 0, 100).unwrap();
        match &segs[0] {
            Segment::Fetch { url, .. } => assert_eq!(url.as_str(), "http://h/dl/a%20b.iso"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_piece_spanning_files_makes_one_request_per_file() {
        let files = [
            file("d/one.bin", 0, 60, false),
            file("d/pad", 60, 4, true),
            file("d/sub/two.bin", 64, 100, false),
        ];
        let segs = plan("http://h/root/", "Show", true, &files, 50, 30).unwrap();
        assert_eq!(segs.len(), 3);
        assert_eq!(
            segs[0],
            Segment::Fetch {
                url: "http://h/root/Show/d/one.bin".parse().unwrap(),
                start: 50,
                end: 59
            }
        );
        assert_eq!(segs[1], Segment::Zeros(4));
        assert_eq!(
            segs[2],
            Segment::Fetch {
                url: "http://h/root/Show/d/sub/two.bin".parse().unwrap(),
                start: 0,
                end: 15
            }
        );
    }

    #[test]
    fn non_http_urls_are_refused() {
        let files = [file("x", 0, 1, false)];
        assert!(plan("ftp://h/x", "x", false, &files, 0, 1).is_err());
        assert!(plan("not a url", "x", false, &files, 0, 1).is_err());
    }

    /// A one-shot HTTP server that answers a single range request.
    async fn serve_once(body: &'static [u8], status: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
            assert!(req.contains("range: bytes=2-5"), "request was {req}");
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(body).await.unwrap();
        });
        format!("http://{addr}/f")
    }

    #[tokio::test]
    async fn range_fetch_returns_the_requested_bytes() {
        let url = serve_once(b"cdef", "206 Partial Content").await;
        let got = fetch_range(&reqwest::Client::new(), url.parse().unwrap(), 2, 5)
            .await
            .unwrap();
        assert_eq!(&got[..], b"cdef");
    }

    #[tokio::test]
    async fn a_server_ignoring_range_is_refused() {
        let url = serve_once(b"abcdefghij", "200 OK").await;
        let got = fetch_range(&reqwest::Client::new(), url.parse().unwrap(), 2, 5).await;
        assert!(got.is_err());
    }

    #[tokio::test]
    async fn a_short_body_is_refused() {
        let url = serve_once(b"cd", "206 Partial Content").await;
        let got = fetch_range(&reqwest::Client::new(), url.parse().unwrap(), 2, 5).await;
        assert!(got.is_err());
    }
}
