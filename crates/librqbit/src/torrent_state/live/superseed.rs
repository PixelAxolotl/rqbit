//! Super-seeding (BEP 16): while we are the only complete copy, show peers no
//! pieces at first and offer them one piece at a time. A peer is offered
//! another piece once the piece it was given shows up at some other peer, so
//! each byte we upload is a byte the swarm can re-share.
//!
//! This module is the pure bookkeeping; `mod.rs` sends the `Have` messages.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A peer that has not passed its piece on within this long is offered a new
/// one anyway, so a quiet swarm never stalls it.
pub(crate) const OFFER_TIMEOUT: Duration = Duration::from_secs(90);

struct PeerOffers<P> {
    /// Pieces the peer already has (from its bitfield and `Have` messages).
    has: Vec<bool>,
    /// The piece offered to this peer that has not been seen elsewhere yet.
    outstanding: Option<(u32, Instant)>,
    key: P,
}

pub(crate) struct SuperSeed<P: Copy + Eq + std::hash::Hash> {
    /// Times each piece was offered to some peer.
    offers: Vec<u32>,
    /// Pieces seen at a peer other than the one they were offered to.
    spread: Vec<bool>,
    peers: HashMap<P, PeerOffers<P>>,
}

impl<P: Copy + Eq + std::hash::Hash> SuperSeed<P> {
    pub fn new(pieces: usize) -> Self {
        Self {
            offers: vec![0; pieces],
            spread: vec![false; pieces],
            peers: HashMap::new(),
        }
    }

    pub fn pieces(&self) -> usize {
        self.offers.len()
    }

    /// Fraction of pieces known to be out in the swarm, 0.0 to 1.0.
    #[cfg(test)]
    pub fn spread_fraction(&self) -> f64 {
        if self.spread.is_empty() {
            return 1.0;
        }
        self.spread.iter().filter(|s| **s).count() as f64 / self.spread.len() as f64
    }

    /// A peer connected. `has` is its bitfield, empty if it sent none. The
    /// first offer is returned.
    pub fn peer_connected(&mut self, peer: P, has: Vec<bool>, now: Instant) -> Option<u32> {
        let mut has = has;
        has.resize(self.pieces(), false);
        self.peers.insert(
            peer,
            PeerOffers {
                has,
                outstanding: None,
                key: peer,
            },
        );
        self.offer_to(peer, now)
    }

    pub fn peer_gone(&mut self, peer: P) {
        self.peers.remove(&peer);
    }

    /// Replace what we know a peer has (a bitfield arriving after connect).
    pub fn peer_bitfield(&mut self, peer: P, has: Vec<bool>) {
        if let Some(p) = self.peers.get_mut(&peer) {
            let mut has = has;
            has.resize(self.offers.len(), false);
            p.has = has;
        }
    }

    /// A peer announced a piece. Every other peer that was holding that
    /// piece as its outstanding offer has passed it on and gets a new one;
    /// the returned list says who is offered what.
    pub fn peer_has(&mut self, peer: P, piece: u32, now: Instant) -> Vec<(P, u32)> {
        let idx = piece as usize;
        if idx >= self.offers.len() {
            return Vec::new();
        }
        if let Some(p) = self.peers.get_mut(&peer) {
            p.has[idx] = true;
        }
        let released: Vec<P> = self
            .peers
            .values()
            .filter(|o| o.key != peer && o.outstanding.is_some_and(|(p, _)| p == piece))
            .map(|o| o.key)
            .collect();
        let mut out = Vec::new();
        if !released.is_empty() {
            self.spread[idx] = true;
        }
        for other in released {
            if let Some(o) = self.peers.get_mut(&other) {
                o.outstanding = None;
            }
            if let Some(next) = self.offer_to(other, now) {
                out.push((other, next));
            }
        }
        out
    }

    /// Offer fresh pieces to peers that have held one for too long.
    pub fn expire(&mut self, now: Instant) -> Vec<(P, u32)> {
        let stale: Vec<P> = self
            .peers
            .values()
            .filter(|o| {
                o.outstanding
                    .is_some_and(|(_, since)| now.duration_since(since) >= OFFER_TIMEOUT)
            })
            .map(|o| o.key)
            .collect();
        let mut out = Vec::new();
        for peer in stale {
            if let Some(o) = self.peers.get_mut(&peer) {
                o.outstanding = None;
            }
            if let Some(next) = self.offer_to(peer, now) {
                out.push((peer, next));
            }
        }
        out
    }

    /// Pick the least-offered piece the peer lacks, preferring pieces that
    /// have not reached the swarm yet.
    fn offer_to(&mut self, peer: P, now: Instant) -> Option<u32> {
        let o = self.peers.get(&peer)?;
        if o.outstanding.is_some() {
            return None;
        }
        let pick = (0..self.offers.len())
            .filter(|i| !o.has[*i])
            .min_by_key(|i| (self.spread[*i], self.offers[*i], *i))?;
        self.offers[pick] += 1;
        let o = self.peers.get_mut(&peer)?;
        o.has[pick] = true;
        o.outstanding = Some((pick as u32, now));
        Some(pick as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn first_peers_get_different_pieces() {
        let mut s = SuperSeed::<u8>::new(4);
        let t = now();
        let a = s.peer_connected(1, vec![], t).unwrap();
        let b = s.peer_connected(2, vec![], t).unwrap();
        let c = s.peer_connected(3, vec![], t).unwrap();
        assert_eq!((a, b, c), (0, 1, 2));
    }

    #[test]
    fn a_peer_with_everything_gets_nothing() {
        let mut s = SuperSeed::<u8>::new(3);
        assert_eq!(s.peer_connected(1, vec![true; 3], now()), None);
    }

    #[test]
    fn a_peer_is_not_offered_what_it_has() {
        let mut s = SuperSeed::<u8>::new(3);
        assert_eq!(s.peer_connected(1, vec![true, true, false], now()), Some(2));
    }

    #[test]
    fn new_piece_only_after_the_last_one_is_seen_elsewhere() {
        let mut s = SuperSeed::<u8>::new(4);
        let t = now();
        assert_eq!(s.peer_connected(1, vec![], t), Some(0));
        assert_eq!(s.peer_connected(2, vec![], t), Some(1));
        // Peer 1 announcing its own piece is not "spread".
        assert!(s.peer_has(1, 0, t).is_empty());
        // Peer 2 got piece 0 from peer 1: peer 1 is released.
        let next = s.peer_has(2, 0, t);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].0, 1);
        assert_ne!(next[0].1, 0, "never re-offer a piece it already holds");
        assert!(s.spread_fraction() > 0.0);
    }

    #[test]
    fn spread_pieces_are_offered_last() {
        let mut s = SuperSeed::<u8>::new(3);
        let t = now();
        s.peer_connected(1, vec![], t); // piece 0
        s.peer_connected(2, vec![], t); // piece 1
        s.peer_has(2, 0, t); // piece 0 is now spread, peer 1 is offered 2
        let c = s.peer_connected(3, vec![], t).unwrap();
        assert_ne!(c, 0, "an already spread piece is the last choice");
    }

    #[test]
    fn stale_offers_expire() {
        let mut s = SuperSeed::<u8>::new(3);
        let t = now();
        s.peer_connected(1, vec![], t);
        assert!(s.expire(t + Duration::from_secs(10)).is_empty());
        let again = s.expire(t + OFFER_TIMEOUT);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].0, 1);
    }

    #[test]
    fn departed_peers_are_forgotten() {
        let mut s = SuperSeed::<u8>::new(2);
        let t = now();
        s.peer_connected(1, vec![], t);
        s.peer_connected(2, vec![], t);
        s.peer_gone(1);
        // Peer 1 is gone, so peer 2 announcing piece 0 releases nobody.
        assert!(s.peer_has(2, 0, t).is_empty());
        assert!(s.expire(t + OFFER_TIMEOUT * 2).len() <= 1);
    }

    #[test]
    fn out_of_range_announcements_are_ignored() {
        let mut s = SuperSeed::<u8>::new(2);
        s.peer_connected(1, vec![], now());
        assert!(s.peer_has(1, 99, now()).is_empty());
    }
}
