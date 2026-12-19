//! BGP update source connectors.
//!
//! Every connector normalizes its native feed into `BgpEvent`s and
//! pushes them into a shared channel, plus `SourceStatus` updates for
//! the dashboard. Connectors never return under normal operation --
//! they own their reconnect/backoff loops.
//!
//! Supported kinds:
//!   ris_live   RIPE RIS Live websocket (real-time UPDATE stream)
//!   mrt_dump   Periodic MRT TABLE_DUMP_V2 RIB snapshot (bview),
//!              e.g. RouteViews / RIS archive dumps
//!   irrd3_feed Poll an IRRd3 instance's observed-BGP API
//!              (/api/bgp/prefix) -- snapshot-resolution source,
//!              useful as a fallback or for collectors we don't run.
//!   bgproutes_live bgproutes.io live WebSocket (API-key auth,
//!              prefix-scoped; aggregates bgproutes/ris/routeviews VPs)
//!   mrt_updates  Poll a collector archive's update files
//!              (RouteViews / RIPE RIS .bz2 BGP4MP streams)

use async_trait::async_trait;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use xbgpmon_core::{BgpEvent, SourceStatus};

pub mod bgproutes;
pub mod irrd_feed;
pub mod mrt;
pub mod mrt_updates;
pub mod ris_live;

/// Messages flowing out of a connector.
#[derive(Debug)]
pub enum SourceMsg {
    Event(BgpEvent),
    Status(SourceStatus),
    /// Marks a snapshot boundary for snapshot-style sources (MRT
    /// dumps, irrd3 poller). `Begin` = state for `collector` under
    /// `source` is about to be replaced; `End` = replacement done.
    Snapshot { source: String, collector: String, phase: SnapshotPhase },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotPhase {
    Begin,
    End,
}

/// Optional feed of watched prefixes for connectors that support
/// server-side subscription filtering (RIS Live `prefix` param).
pub type PrefixFeed = watch::Receiver<Arc<Vec<String>>>;

#[async_trait]
pub trait Connector: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &str;
    /// Run until the task is aborted. Reconnect internally.
    async fn run(
        &self,
        tx: mpsc::Sender<SourceMsg>,
        prefixes: Option<PrefixFeed>,
    ) -> anyhow::Result<()>;
}

pub type SharedConnector = Arc<dyn Connector>;

/// Build a connector from a config `kind` + `params` blob.
pub fn build(name: &str, kind: &str, params: &Value) -> anyhow::Result<SharedConnector> {
    match kind {
        "ris_live" => Ok(Arc::new(ris_live::RisLive::new(name, params.clone()))),
        "mrt_dump" => Ok(Arc::new(mrt::MrtDump::new(name, params.clone()))),
        "irrd3_feed" => Ok(Arc::new(irrd_feed::IrrdFeed::new(name, params.clone()))),
        "bgproutes_live" => Ok(Arc::new(bgproutes::BgproutesLive::new(name, params.clone()))),
        "mrt_updates" => Ok(Arc::new(mrt_updates::MrtUpdates::new(name, params.clone()))),
        other => Err(anyhow::anyhow!("unknown connector kind '{other}'")),
    }
}
