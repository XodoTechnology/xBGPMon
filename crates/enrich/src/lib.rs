//! Enrichment clients: IRRd3 HTTP API, RFC 8210 RTR feed, ROA/ROV.

pub mod irrd;
pub mod roa;
pub mod rtr;

pub use irrd::IrrdClient;
pub use roa::{Roa, RoaSet, Rov};
pub use rtr::{parse_addr, fetch_roas_http, RtrClient, SharedRoaSet};
