# `riscv64gc-unknown-xrs`

**Tier: 3**

RISC-V 64-bit (RV64IMAFDC) programs for xrs, a multitasking microkernel in
the style of MINIX 3 that runs on the QEMU `virt` machine (Sv39).

## Target maintainers

None yet: the target is kept in a fork of Rust by the author of xrs.

## Requirements

Only cross-compilation; no host tools. The target supports `std` and
`alloc`. Programs are static ELF executables (`ET_EXEC`), linked by
`rust-lld` with a built-in linker script at the fixed address
`0x20_0000_0000` (two `PT_LOAD` segments). There is no libc and no dynamic
linking: the standard library talks to the system servers (process manager,
memory manager, file server) through the `xrs-rt` crate, and
`compiler-builtins` provides `memcpy` and the like.

`extern "C"` follows the standard RISC-V ELF psABI with the `lp64d` ABI.
Panics unwind: the unwinder is the `unwinding` crate (Rust, no C), which
reads `.eh_frame` through `.eh_frame_hdr`; the linker script keeps both in
the text segment. Backtraces are symbolized from the program's file, found
through `env::current_exe` (the path the file server recorded at exec).

The standard library supports the command line, environment variables,
standard input and output, the heap, files and directories, pipes,
processes (`fork`, `dup2` and `execve` underneath, with programs looked up
in `PATH`), `Instant` and `SystemTime` (the RISC-V `time` counter, read
with `rdtime`), `thread::sleep`, and threads with native thread-local
storage (local-exec: `std` gives each thread a copy of the TLS segment and
points `tp` at it) and stacks with a guard page (the main thread's
included, 8 MiB; a stack overflow prints std's message, from a `SIGSEGV`
handler on an alternate signal stack), futex-based locks, random data (`/dev/urandom`, which
the system reads from a virtio entropy device), `IsTerminal` and
`std::os::fd`, and `std::net` (TCP and UDP over IPv4 and IPv6, sockets
being file descriptors; host names from `/etc/hosts`, then DNS). The
sockets between processes are in `std::os::xrs::net`. Not supported:
multicast.

## Building the target

The standard library depends on `xrs-rt` by path, from a checkout of xrs
next to the Rust checkout (`library/std/Cargo.toml`). Then add the target to
`bootstrap.toml`:

```toml
[build]
target = ["x86_64-unknown-linux-gnu", "riscv64gc-unknown-xrs"]

[rust]
lld = true

[target.riscv64gc-unknown-xrs]
optimized-compiler-builtins = false
```

and build the library:

```text
./x build --stage 1 library --target x86_64-unknown-linux-gnu,riscv64gc-unknown-xrs
rustup toolchain link xrs build/host/stage1
```

## Building Rust programs

Rust does not ship pre-compiled artifacts for this target. With the
toolchain linked as `xrs`:

```text
cargo +xrs build --target riscv64gc-unknown-xrs
```

A program that needs a system call `std` does not offer depends on the
`xrs-rt` crate itself.

## Testing

Programs run on xrs under QEMU (`qemu-system-riscv64 -machine virt`); the
build tool of xrs installs them in `/bin` of its disk image. The Rust test
suite is not run for this target.

## Cross-compilation toolchains and C code

There is no C toolchain or libc for xrs.
