//! xrs-specific extensions to the primitives in the `std::ffi` module.
//!
//! Strings of the operating system are bytes, as on Unix.

#[path = "../unix/ffi/os_str.rs"]
mod os_str;

#[unstable(feature = "xrs_ext", issue = "none")]
pub use self::os_str::{OsStrExt, OsStringExt};
