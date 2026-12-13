//! xrs-specific extensions to the primitives in the `std::process` module.

#![unstable(feature = "xrs_ext", issue = "none")]

use crate::process;
use crate::sys::AsInnerMut;

/// The ids of a child process, as on Unix.
pub trait CommandExt {
    /// The child runs with user id `id` (the calling process must be root,
    /// or `id` its own). Without `groups`, a child of root also drops its
    /// supplementary groups.
    fn uid(&mut self, id: u32) -> &mut process::Command;

    /// The child runs with group id `id`.
    fn gid(&mut self, id: u32) -> &mut process::Command;

    /// The child runs with the supplementary groups `groups` (root only).
    fn groups(&mut self, groups: &[u32]) -> &mut process::Command;
}

impl CommandExt for process::Command {
    fn uid(&mut self, id: u32) -> &mut process::Command {
        self.as_inner_mut().uid(id);
        self
    }

    fn gid(&mut self, id: u32) -> &mut process::Command {
        self.as_inner_mut().gid(id);
        self
    }

    fn groups(&mut self, groups: &[u32]) -> &mut process::Command {
        self.as_inner_mut().groups(groups);
        self
    }
}
