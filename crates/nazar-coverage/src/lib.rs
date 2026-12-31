//! Structural coverage inspection of container files.
//! Kapsayıcı dosyaların yapısal kapsam denetimi.
//!
//! A scan engine's "OK" does not say which parts of a container it skipped. This crate looks at the
//! container structure itself and names what an engine may not have examined. It never decompresses,
//! never reads entry data and never returns entry names.
//!
//! "No structural gap" is a statement about structure only: damaged compressed data inside a
//! well-formed archive, and everything inside nested archives, is outside what this crate can see.

#![forbid(unsafe_code)]

mod classify;
mod embedded;
mod error;
mod source;
mod startable;
mod zip;

pub use classify::{FileKind, OtherContainer, classify};
pub use error::{Budget, Damage, InspectError};
pub use startable::{FIRST_BYTES, has_startable_name, starts_like_startable};
pub use zip::{
    DEFAULT_ALLOWED_METHODS, EngineLimits, Gap, GapReason, ZipBudget, ZipCoverage, ZipOptions,
    ZipSummary, inspect_zip,
};
