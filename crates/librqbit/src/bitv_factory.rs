use std::path::PathBuf;

use anyhow::Context;

use crate::{
    api::TorrentIdOrHash,
    bitv::{BitV, DiskBackedBitV},
    spawn_utils::BlockingSpawner,
    type_aliases::BF,
};

#[async_trait::async_trait]
pub trait BitVFactory: Send + Sync {
    async fn load(&self, id: TorrentIdOrHash) -> anyhow::Result<Option<Box<dyn BitV>>>;
    async fn clear(&self, id: TorrentIdOrHash) -> anyhow::Result<()>;
    async fn store_initial_check(
        &self,
        id: TorrentIdOrHash,
        b: BF,
    ) -> anyhow::Result<Box<dyn BitV>>;
}

pub struct NonPersistentBitVFactory {}

#[async_trait::async_trait]
impl BitVFactory for NonPersistentBitVFactory {
    async fn load(&self, _: TorrentIdOrHash) -> anyhow::Result<Option<Box<dyn BitV>>> {
        Ok(None)
    }

    async fn clear(&self, _id: TorrentIdOrHash) -> anyhow::Result<()> {
        Ok(())
    }

    async fn store_initial_check(
        &self,
        _id: TorrentIdOrHash,
        b: BF,
    ) -> anyhow::Result<Box<dyn BitV>> {
        Ok(Box::new(b))
    }
}

/// Stores each torrent's have-pieces bitfield as `<info-hash>.bitv` in a
/// folder, without any of the session persistence (torrents are not
/// re-added on start). Lets an app that manages its own torrent list use
/// fastresume: on the next start only a sample of pieces is re-checked.
pub struct DirBitVFactory {
    folder: PathBuf,
    spawner: BlockingSpawner,
}

impl DirBitVFactory {
    pub async fn new(folder: PathBuf, max_blocking_threads: usize) -> anyhow::Result<Self> {
        tokio::fs::create_dir_all(&folder)
            .await
            .with_context(|| format!("error creating {folder:?}"))?;
        Ok(Self {
            folder,
            spawner: BlockingSpawner::new(max_blocking_threads),
        })
    }

    fn filename(&self, id: TorrentIdOrHash) -> anyhow::Result<PathBuf> {
        match id {
            TorrentIdOrHash::Hash(h) => Ok(self.folder.join(format!("{}.bitv", h.as_string()))),
            TorrentIdOrHash::Id(_) => anyhow::bail!("DirBitVFactory needs an info hash"),
        }
    }
}

#[async_trait::async_trait]
impl BitVFactory for DirBitVFactory {
    async fn load(&self, id: TorrentIdOrHash) -> anyhow::Result<Option<Box<dyn BitV>>> {
        let filename = self.filename(id)?;
        match DiskBackedBitV::new(filename, self.spawner.clone()).await {
            Ok(bitv) => Ok(Some(bitv.into_dyn())),
            Err(e) => {
                if let Some(e) = e.downcast_ref::<std::io::Error>()
                    && e.kind() == std::io::ErrorKind::NotFound
                {
                    return Ok(None);
                }
                Err(e)
            }
        }
    }

    async fn clear(&self, id: TorrentIdOrHash) -> anyhow::Result<()> {
        let filename = self.filename(id)?;
        match tokio::fs::remove_file(&filename).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("error removing {filename:?}"))
            }
            _ => Ok(()),
        }
    }

    async fn store_initial_check(
        &self,
        id: TorrentIdOrHash,
        b: BF,
    ) -> anyhow::Result<Box<dyn BitV>> {
        let filename = self.filename(id)?;
        let tmp = filename.with_extension("bitv.tmp");
        tokio::fs::write(&tmp, b.as_raw_slice())
            .await
            .with_context(|| format!("error writing {tmp:?}"))?;
        tokio::fs::rename(&tmp, &filename)
            .await
            .with_context(|| format!("error renaming {tmp:?} to {filename:?}"))?;
        Ok(DiskBackedBitV::new(filename, self.spawner.clone())
            .await?
            .into_dyn())
    }
}
