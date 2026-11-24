// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Log storage and state machine. The log (the vote, the entries and with them the membership)
//! may be kept in a `StateFile`, to survive restarts; the state machine is rebuilt from it.

// the traits are async, but in memory nothing needs to wait
#![allow(clippy::unused_async_trait_impl)]

use crate::ids::ClusterId;
use crate::raft::model::TypeConfig;
use concurrency::sync::{Arc, Mutex};
use futures_util::{Stream, TryStreamExt};
use openraft::alias::{EntryOf, LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf, VoteOf};
use openraft::entry::RaftEntry;
use openraft::storage::{
    EntryResponder, IOFlushed, LogState, RaftLogReader, RaftLogStorage, RaftSnapshotBuilder,
    RaftStateMachine,
};
use openraft::{EntryPayload, OptionalSend};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{Debug, Write as _};
use std::fs::{self, File};
use std::io::{self, Write};
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
use tokio::task::spawn_blocking;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Log {
    vote: Option<VoteOf<TypeConfig>>,
    committed: Option<LogIdOf<TypeConfig>>,
    purged: Option<LogIdOf<TypeConfig>>,
    entries: BTreeMap<u64, EntryOf<TypeConfig>>,
}

/// Keeps the log of a cluster in a file
#[derive(Clone)]
pub struct StateFile(PathBuf);

impl StateFile {
    /// The file of `cluster` in `dir`. It's named after the cluster, hex-encoded since cluster names
    /// may hold any character.
    #[must_use]
    pub fn new(dir: &Path, cluster: &ClusterId) -> Self {
        let name = cluster.as_str().bytes().fold(String::new(), |mut name, b| {
            let _ = write!(name, "{b:02x}");
            name
        });
        Self(dir.join(format!("{name}.raft")))
    }

    /// The log kept, if any: a missing file has none.
    ///
    /// # Errors
    /// Fails if the file exists but can't be read or parsed. Starting without it could vote twice
    /// in a term, so the instance won't start until the file is fixed or removed.
    async fn load(&self) -> io::Result<Option<Log>> {
        let file = self.0.clone();
        let data = match spawn_blocking(move || fs::read(file)).await? {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&data).map(Some).map_err(|e| {
            let msg = format!("corrupt raft state file {}: {e}", self.0.display());
            io::Error::new(io::ErrorKind::InvalidData, msg)
        })
    }

    /// Keep `log`, durably: replace the file atomically, so the log survives a restart once this
    /// returns.
    ///
    /// # Errors
    /// Fails if the log can't be kept. That stops raft: it must not e.g. vote and forget it.
    async fn save(&self, log: &Log) -> io::Result<()> {
        let data = serde_json::to_vec(log).map_err(io::Error::other)?;
        let file = self.0.clone();
        spawn_blocking(move || {
            let tmp = file.with_extension("tmp");
            let mut f = File::create(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
            fs::rename(&tmp, &file)?;
            if let Some(dir) = file.parent() {
                File::open(dir)?.sync_all()?; // the rename
            }
            Ok(())
        })
        .await?
    }
}

/// The log. Clones share it, so the store is its own reader.
#[derive(Clone, Default)]
pub struct LogStore {
    log: Arc<Mutex<Log>>,
    file: Option<StateFile>, // where the log is kept, if anywhere
}

impl LogStore {
    /// A store keeping the log in `file`, starting with the log kept there
    ///
    /// # Errors
    /// Fails if the log can't be loaded.
    pub async fn open(file: StateFile) -> io::Result<Self> {
        let log = file.load().await?.unwrap_or_default();
        Ok(Self {
            log: Arc::new(Mutex::new(log)),
            file: Some(file),
        })
    }

    /// Change the log with `change`: once this returns, the change is kept in our file, if any
    async fn change(&mut self, change: impl FnOnce(&mut Log)) -> io::Result<()> {
        let mut log = self.log.lock().clone();
        change(&mut log);
        if let Some(file) = &self.file {
            file.save(&log).await?; // an error stops raft: we must not vote and forget it
        }
        *self.log.lock() = log;
        Ok(())
    }
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        let log = self.log.lock();
        Ok(log.entries.range(range).map(|(_, e)| e.clone()).collect())
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        Ok(self.log.lock().vote.clone())
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, io::Error> {
        let log = self.log.lock();
        let last = log.entries.values().next_back().map(RaftEntry::log_id);
        Ok(LogState {
            last_purged_log_id: log.purged,
            last_log_id: last.or_else(|| log.purged),
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), io::Error> {
        self.change(|log| log.vote = Some(vote.clone())).await
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogIdOf<TypeConfig>>,
    ) -> Result<(), io::Error> {
        self.change(|log| log.committed = committed).await
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<TypeConfig>>, io::Error> {
        Ok(self.log.lock().committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: IOFlushed<TypeConfig>,
    ) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = EntryOf<TypeConfig>> + OptionalSend,
    {
        let entries: Vec<_> = entries.into_iter().map(|e| (e.index(), e)).collect();
        self.change(|log| log.entries.extend(entries)).await?;
        callback.io_completed(Ok(()));
        Ok(())
    }

    async fn truncate_after(
        &mut self,
        last_log_id: Option<LogIdOf<TypeConfig>>,
    ) -> Result<(), io::Error> {
        let start = last_log_id.map_or(0, |id| id.index() + 1);
        self.change(|log| drop(log.entries.split_off(&start))).await
    }

    async fn purge(&mut self, log_id: LogIdOf<TypeConfig>) -> Result<(), io::Error> {
        self.change(|log| {
            log.entries = log.entries.split_off(&(log_id.index() + 1));
            log.purged = Some(log_id);
        })
        .await
    }
}

#[derive(Default)]
struct Applied {
    last: Option<LogIdOf<TypeConfig>>,
    membership: StoredMembershipOf<TypeConfig>,
    snapshot: Option<SnapshotMetaOf<TypeConfig>>,
}

/// The state machine: there is no application state, only what was applied and the membership.
/// Snapshots are just their metadata.
#[derive(Clone, Default)]
pub struct StateMachine(Arc<Mutex<Applied>>);

impl RaftSnapshotBuilder<TypeConfig> for StateMachine {
    type SnapshotData = ();

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<TypeConfig, ()>, io::Error> {
        let mut sm = self.0.lock();
        let meta = SnapshotMetaOf::<TypeConfig> {
            last_log_id: sm.last,
            last_membership: sm.membership.clone(),
        };
        sm.snapshot = Some(meta.clone());
        Ok(SnapshotOf::<TypeConfig, ()> { meta, snapshot: () })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotData = ();
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>), io::Error> {
        let sm = self.0.lock();
        Ok((sm.last, sm.membership.clone()))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>> + Unpin + OptionalSend,
    {
        while let Some((entry, responder)) = entries.try_next().await? {
            let mut sm = self.0.lock();
            sm.last = Some(entry.log_id);
            if let EntryPayload::Membership(m) = entry.payload {
                sm.membership = StoredMembershipOf::<TypeConfig>::new(Some(entry.log_id), m);
            }
            drop(sm);
            if let Some(responder) = responder {
                responder.send(());
            }
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        (): (),
    ) -> Result<(), io::Error> {
        let mut sm = self.0.lock();
        sm.last.clone_from(&meta.last_log_id);
        sm.membership = meta.last_membership.clone();
        sm.snapshot = Some(meta.clone());
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, ()>>, io::Error> {
        let sm = self.0.lock();
        Ok(sm
            .snapshot
            .clone()
            .map(|meta| SnapshotOf::<TypeConfig, ()> { meta, snapshot: () }))
    }
}
