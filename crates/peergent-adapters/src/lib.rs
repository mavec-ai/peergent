#![forbid(unsafe_code)]
//! Local harness adapters, setup planning, hooks, and diagnostics for Peergent.

pub mod agent;
pub mod diagnose;
pub mod error;
pub mod hook;
pub mod merge;
pub mod paths;
pub mod plan;
pub mod templates;

pub use agent::Agent;
pub use error::{AdapterError, MergeError};
pub use paths::{
    HarnessPaths, InstallContext, PathOverrides, display_safe_path, resolve_binary,
    resolve_data_dir, resolve_home, resolve_under_home,
};
