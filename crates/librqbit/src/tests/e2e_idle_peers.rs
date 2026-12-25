//! Peers that are quiet for a while, and pieces that change hands half-way.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use super::fake_peer::*;

/// Longer than the 10 seconds a peer has to answer a request.
const QUIET_PEER: Duration = Duration::from_secs(13);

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

/// Requests that arrive within `within`, and whether the other side closed the connection.
async fn requests(peer: &mut FakePeer, within: Duration) -> (HashSet<(u32, u32, u32)>, bool) {
    let (msgs, closed) = peer.collect(within).await;
    let requests = msgs
        .into_iter()
        .filter_map(|m| match m {
            Wire::Request(p, b, l) => Some((p, b, l)),
            _ => None,
        })
        .collect();
    (requests, closed)
}

// A leecher that has nothing yet, and so asks for nothing, is not dropped.
#[tokio::test(flavor = "multi_thread")]
async fn test_quiet_leecher_is_not_disconnected() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let mut peer =
            FakePeer::connect(seed.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        let (_, closed) = peer.collect(QUIET_PEER).await;
        assert!(!closed, "a quiet peer was disconnected");
        peer.interested().await?;
        peer.request(0, 0, BLOCK).await?;
        peer.expect_pieces(1, Duration::from_secs(5)).await?;
        Ok(())
    })
    .await
}

// A seed that keeps us choked for a while (as real ones do until a slot is free) is still
// there when it unchokes.
#[tokio::test(flavor = "multi_thread")]
async fn test_choking_seed_is_waited_for() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;
        let mut peer =
            FakePeer::connect(client.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        peer.bitfield(&[0xf0]).await?;
        let (_, closed) = peer.collect(QUIET_PEER).await;
        assert!(!closed, "a choking peer was disconnected");
        peer.unchoke().await?;
        let (asked, _) = requests(&mut peer, Duration::from_secs(2)).await;
        assert!(!asked.is_empty());
        Ok(())
    })
    .await
}

// A peer that sits on our requests is still dropped, so that others are asked.
#[tokio::test(flavor = "multi_thread")]
async fn test_peer_that_answers_no_request_is_disconnected() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;
        let mut peer =
            FakePeer::connect(client.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        peer.bitfield(&[0xf0]).await?;
        // Quiet for longer than the request timeout first: the timer starts with the requests.
        peer.collect(QUIET_PEER).await;
        peer.unchoke().await?;
        let asked_at = Instant::now();
        let (asked, closed) = requests(&mut peer, Duration::from_secs(20)).await;
        assert!(!asked.is_empty());
        assert!(closed, "the peer kept our requests");
        let held = asked_at.elapsed();
        assert!(held >= Duration::from_secs(9), "dropped after {held:?}");
        Ok(())
    })
    .await
}

// Blocks that arrived before the peer sending a piece went away are not downloaded again.
#[tokio::test(flavor = "multi_thread")]
async fn test_only_missing_blocks_of_an_abandoned_piece_are_requested() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;

        let mut first =
            FakePeer::connect(client.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        first.bitfield(&[0xf0]).await?;
        first.unchoke().await?;
        let (asked, _) = requests(&mut first, Duration::from_secs(1)).await;
        let &(piece, begin, len) = asked.iter().next().expect("no request");
        first
            .piece(piece, begin, seed.block(piece, begin, len))
            .await?;
        first.collect(Duration::from_secs(1)).await;
        drop(first);

        let mut second =
            FakePeer::connect(client.addr(), seed.info_hash, &peer_id(b"-FK0002-")).await?;
        second.bitfield(&[0xf0]).await?;
        second.unchoke().await?;
        let (again, _) = requests(&mut second, Duration::from_secs(2)).await;
        assert!(!again.is_empty());
        assert!(
            !again.contains(&(piece, begin, len)),
            "asked for a block it already has: {again:?}"
        );
        for &(p, b, l) in &again {
            second.piece(p, b, seed.block(p, b, l)).await?;
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            client.handle.wait_until_completed(),
        )
        .await??;
        Ok(())
    })
    .await
}

// BEP 3: a choke without the Fast extension drops our requests. They are asked again after the
// unchoke, and the peer is not taken for one that ignores them.
#[tokio::test(flavor = "multi_thread")]
async fn test_requests_dropped_by_a_plain_choke_are_sent_again() -> anyhow::Result<()> {
    run(async {
        let seed = start_seeder(SeederOpts::default()).await?;
        let client = listening_client(&seed).await?;
        let mut peer =
            FakePeer::connect(client.addr(), seed.info_hash, &peer_id(b"-FK0001-")).await?;
        peer.bitfield(&[0xf0]).await?;
        peer.unchoke().await?;
        let (asked, _) = requests(&mut peer, Duration::from_secs(1)).await;
        assert!(!asked.is_empty());

        peer.send(0, &[]).await?;
        let (_, closed) = peer.collect(QUIET_PEER).await;
        assert!(!closed, "a choking peer was disconnected");

        peer.unchoke().await?;
        let (again, _) = requests(&mut peer, Duration::from_secs(8)).await;
        assert_eq!(again, asked);
        for &(p, b, l) in &again {
            peer.piece(p, b, seed.block(p, b, l)).await?;
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            client.handle.wait_until_completed(),
        )
        .await??;
        Ok(())
    })
    .await
}
