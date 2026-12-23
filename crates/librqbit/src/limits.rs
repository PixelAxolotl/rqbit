use arc_swap::ArcSwapOption;
use governor::DefaultDirectRateLimiter as RateLimiter;
use governor::Quota;
use serde::Deserialize;
use serde::Serialize;
use std::num::NonZeroU32;
use std::sync::Arc;

#[derive(Default, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsConfig {
    pub upload_bps: Option<NonZeroU32>,
    pub download_bps: Option<NonZeroU32>,
}

struct Bucket {
    limiter: RateLimiter,
    burst: NonZeroU32,
}

struct Limit {
    limiter: ArcSwapOption<Bucket>,
    current_bps: std::sync::atomic::AtomicU32,
}

impl Limit {
    fn new_inner(bps: Option<NonZeroU32>) -> Option<Arc<Bucket>> {
        let bps = bps?;
        Some(Arc::new(Bucket {
            limiter: RateLimiter::direct(Quota::per_second(bps)),
            burst: bps,
        }))
    }

    fn new(bps: Option<NonZeroU32>) -> Self {
        use std::sync::atomic::AtomicU32;
        Self {
            limiter: ArcSwapOption::new(Self::new_inner(bps)),
            current_bps: AtomicU32::new(bps.map(|v| v.get()).unwrap_or(0)),
        }
    }

    async fn acquire(&self, size: NonZeroU32) -> crate::Result<()> {
        // Governor rejects sizes above the burst, so take them in parts, re-reading the limit each time.
        let mut left = size;
        loop {
            let lim = self.limiter.load().clone();
            let Some(bucket) = lim.as_ref() else {
                return Ok(());
            };
            let part = left.min(bucket.burst);
            bucket.limiter.until_n_ready(part).await?;
            match NonZeroU32::new(left.get() - part.get()) {
                Some(rest) => left = rest,
                None => return Ok(()),
            }
        }
    }

    fn set(&self, limit: Option<NonZeroU32>) {
        use std::sync::atomic::Ordering;
        let new = Self::new_inner(limit);
        self.limiter.swap(new);
        self.current_bps
            .store(limit.map(|v| v.get()).unwrap_or(0), Ordering::Relaxed);
    }

    fn get(&self) -> Option<NonZeroU32> {
        use std::sync::atomic::Ordering;
        NonZeroU32::new(self.current_bps.load(Ordering::Relaxed))
    }
}

pub struct Limits {
    down: Limit,
    up: Limit,
}

impl Limits {
    pub fn new(config: LimitsConfig) -> Self {
        Self {
            down: Limit::new(config.download_bps),
            up: Limit::new(config.upload_bps),
        }
    }

    pub async fn prepare_for_upload(&self, len: NonZeroU32) -> crate::Result<()> {
        self.up.acquire(len).await
    }

    pub async fn prepare_for_download(&self, len: NonZeroU32) -> crate::Result<()> {
        self.down.acquire(len).await
    }

    pub fn set_upload_bps(&self, bps: Option<NonZeroU32>) {
        self.up.set(bps);
    }

    pub fn set_download_bps(&self, bps: Option<NonZeroU32>) {
        self.down.set(bps);
    }

    pub fn get_upload_bps(&self) -> Option<NonZeroU32> {
        self.up.get()
    }

    pub fn get_download_bps(&self) -> Option<NonZeroU32> {
        self.down.get()
    }

    pub fn get_config(&self) -> LimitsConfig {
        LimitsConfig {
            upload_bps: self.get_upload_bps(),
            download_bps: self.get_download_bps(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn nz(v: u32) -> NonZeroU32 {
        NonZeroU32::new(v).unwrap()
    }

    #[tokio::test]
    async fn request_above_limit_waits_instead_of_failing() {
        let limit = Limit::new(Some(nz(1000)));
        let start = Instant::now();
        limit.acquire(nz(2500)).await.unwrap();
        // 2500 bytes at 1000 B/s, less the first second's 1000-byte burst
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(1400), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }

    #[tokio::test]
    async fn limit_lowered_or_removed_while_waiting_does_not_error() {
        for new_limit in [Some(nz(500)), None] {
            let limit = Arc::new(Limit::new(Some(nz(1000))));
            let waiter = {
                let limit = limit.clone();
                tokio::spawn(async move { limit.acquire(nz(2000)).await })
            };
            tokio::time::sleep(Duration::from_millis(100)).await;
            limit.set(new_limit);
            waiter.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn no_limit_returns_at_once() {
        let limit = Limit::new(None);
        let start = Instant::now();
        limit.acquire(nz(1 << 20)).await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(50));
    }
}
