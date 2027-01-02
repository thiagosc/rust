//! Platform-specific extensions for xrs, a microkernel in the style of
//! MINIX 3.
//!
//! std is built on `xrs-rt`, the system interface of xrs: message passing,
//! the POSIX-like calls served by the process manager and the file server,
//! and the kernel calls of drivers and servers. A program that needs a call
//! std does not offer depends on that crate itself (never on `ulib`, the
//! runtime of the system's own programs, which has its own `_start`).

#![unstable(feature = "xrs_ext", issue = "none")]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod ffi;
pub mod fs;
pub mod net;
pub mod process;

/// A prelude for conveniently writing platform-specific code.
///
/// Includes all extension traits, and some important type definitions.
pub mod prelude {
    #[doc(no_inline)]
    pub use super::ffi::{OsStrExt, OsStringExt};
    #[doc(no_inline)]
    pub use super::fs::{
        DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
    };
    #[doc(no_inline)]
    pub use super::process::CommandExt;
}
