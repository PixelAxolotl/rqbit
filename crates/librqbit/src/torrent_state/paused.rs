use std::{collections::HashSet, sync::Arc};

use tracing::warn;

use crate::{
    chunk_tracker::{ChunkTracker, HaveNeededSelected},
    storage::TorrentStorage,
    type_aliases::{FileInfos, FileStorage},
};

use super::{ManagedTorrentShared, TorrentMetadata, streaming::TorrentStreams};

pub struct TorrentStatePaused {
    pub(crate) shared: Arc<ManagedTorrentShared>,
    pub(crate) metadata: Arc<TorrentMetadata>,
    pub(crate) files: FileStorage,
    pub(crate) chunk_tracker: ChunkTracker,
    pub(crate) streams: Arc<TorrentStreams>,
}

impl TorrentStatePaused {
    pub(crate) fn update_only_files(&mut self, only_files: &HashSet<usize>) -> anyhow::Result<()> {
        self.chunk_tracker
            .update_only_files(&self.metadata.file_infos, only_files)?;
        create_empty_files(&*self.files, &self.metadata.file_infos, only_files);
        Ok(())
    }

    pub(crate) fn hns(&self) -> &HaveNeededSelected {
        self.chunk_tracker.get_hns()
    }
}

/// No piece is ever written to a file of length 0, so selecting it has to create it.
pub(crate) fn create_empty_files(
    files: &dyn TorrentStorage,
    file_infos: &FileInfos,
    only_files: &HashSet<usize>,
) {
    for &idx in only_files {
        let fi = &file_infos[idx];
        if fi.len == 0
            && !fi.attrs.padding
            && let Err(e) = files.ensure_file_length(idx, 0)
        {
            warn!("error creating {:?}: {e:#}", fi.relative_filename);
        }
    }
}
