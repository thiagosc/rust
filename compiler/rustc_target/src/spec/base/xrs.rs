use crate::spec::{Cc, LinkerFlavor, Lld, Os, RelocModel, TargetOptions, TlsModel};

/// Options shared by the targets of xrs, a microkernel in the style of
/// MINIX 3. Programs are static ELF executables linked by `rust-lld` at a
/// fixed address; the standard library talks to the system through the
/// `xrs-rt` crate (there is no libc).
pub(crate) fn opts() -> TargetOptions {
    TargetOptions {
        os: Os::Xrs,
        linker: Some("rust-lld".into()),
        linker_flavor: LinkerFlavor::Gnu(Cc::No, Lld::Yes),
        executables: true,
        relocation_model: RelocModel::Static,
        position_independent_executables: false,
        static_position_independent_executables: false,
        crt_static_default: true,
        crt_static_respected: false,
        // std gives each thread a copy of the TLS segment and points `tp`
        // at it; programs are static, so local-exec is enough.
        has_thread_local: true,
        tls_model: TlsModel::LocalExec,
        main_needs_argc_argv: true,
        // Panics unwind (the default strategy). Unwind tables, and the
        // binary search table of .eh_frame_hdr: the unwinder (the
        // `unwinding` crate) walks the stack for panics and backtraces.
        default_uwtable: true,
        eh_frame_header: true,
        emit_debug_gdb_scripts: false,
        ..
    }
}
