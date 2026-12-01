//! Modular CLI subcommand handlers.
//!
//! Separated into `distributor`, `org`, `workstation`, `store`, and `template` modules so that
//! Hangalo's distributor provisioning commands and client org-admin commands can be
//! extracted cleanly into separate restricted binaries prior to production release.

pub mod distributor;
pub mod org;
pub mod store;
pub mod template;
pub mod workstation;
