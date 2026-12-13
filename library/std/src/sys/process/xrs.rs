//! Processes of xrs: `fork`, then `dup2` and `execve` in the child, as a
//! Unix shell does. PM serves fork, exec, waitpid and kill.

use xrs_rt::abi::fs::{O_CLOEXEC, O_RDWR};
use xrs_rt::posix;

use super::env::{CommandEnv, CommandEnvs, CommandResolvedEnvs};
pub use crate::ffi::OsString as EnvKey;
use crate::ffi::{OsStr, OsString};
use crate::num::NonZero;
use crate::os::fd::{AsRawFd, FromRawFd};
use crate::os::xrs::ffi::{OsStrExt, OsStringExt};
use crate::path::Path;
use crate::process::StdioPipes;
use crate::sys::fd::FileDesc;
use crate::sys::fs::File;
use crate::sys::pal::{cvt, error};
use crate::{fmt, io};

////////////////////////////////////////////////////////////////////////////////
// Command
////////////////////////////////////////////////////////////////////////////////

pub struct Command {
    program: OsString,
    args: Vec<OsString>,
    env: CommandEnv,

    cwd: Option<OsString>,
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Stdio>,
    /// Ids the child takes on before exec (`std::os::xrs::process::CommandExt`).
    uid: Option<u32>,
    gid: Option<u32>,
    groups: Option<Box<[u32]>>,
}

#[derive(Debug)]
pub enum Stdio {
    Inherit,
    Null,
    MakePipe,
    ParentStdout,
    ParentStderr,
    InheritFile(File),
}

impl Command {
    pub fn new(program: &OsStr) -> Command {
        Command {
            program: program.to_owned(),
            args: vec![program.to_owned()],
            env: Default::default(),
            cwd: None,
            stdin: None,
            stdout: None,
            stderr: None,
            uid: None,
            gid: None,
            groups: None,
        }
    }

    pub fn uid(&mut self, id: u32) {
        self.uid = Some(id);
    }

    pub fn gid(&mut self, id: u32) {
        self.gid = Some(id);
    }

    pub fn groups(&mut self, groups: &[u32]) {
        self.groups = Some(Box::from(groups));
    }

    pub fn arg(&mut self, arg: &OsStr) {
        self.args.push(arg.to_owned());
    }

    pub fn env_mut(&mut self) -> &mut CommandEnv {
        &mut self.env
    }

    pub fn cwd(&mut self, dir: &OsStr) {
        self.cwd = Some(dir.to_owned());
    }

    pub fn stdin(&mut self, stdin: Stdio) {
        self.stdin = Some(stdin);
    }

    pub fn stdout(&mut self, stdout: Stdio) {
        self.stdout = Some(stdout);
    }

    pub fn stderr(&mut self, stderr: Stdio) {
        self.stderr = Some(stderr);
    }

    pub fn get_program(&self) -> &OsStr {
        &self.program
    }

    pub fn get_args(&self) -> CommandArgs<'_> {
        let mut iter = self.args.iter();
        iter.next();
        CommandArgs { iter }
    }

    pub fn get_envs(&self) -> CommandEnvs<'_> {
        self.env.iter()
    }

    pub fn get_env_clear(&self) -> bool {
        self.env.does_clear()
    }

    pub fn get_resolved_envs(&self) -> CommandResolvedEnvs {
        CommandResolvedEnvs::new(self.env.capture())
    }

    pub fn get_current_dir(&self) -> Option<&Path> {
        self.cwd.as_ref().map(|cs| Path::new(cs))
    }

    pub fn spawn(
        &mut self,
        default: Stdio,
        needs_stdin: bool,
    ) -> io::Result<(Process, StdioPipes)> {
        // The child's environment: ours, with the changes of the command.
        let env: Vec<Vec<u8>> = self
            .env
            .capture()
            .into_iter()
            .map(|(k, v)| {
                let mut s = k.into_vec();
                s.push(b'=');
                s.extend_from_slice(v.as_bytes());
                s
            })
            .collect();
        let paths = self.resolve_program()?;
        let default_in = if needs_stdin { &default } else { &Stdio::Null };
        let (child_in, parent_in) = self.stdin.as_ref().unwrap_or(default_in).to_child(true)?;
        let (child_out, parent_out) = self.stdout.as_ref().unwrap_or(&default).to_child(false)?;
        let (child_err, parent_err) = self.stderr.as_ref().unwrap_or(&default).to_child(false)?;

        // Everything the child needs is ready before the fork: the child
        // only calls the system.
        let argv: Vec<&[u8]> = self.args.iter().map(|a| a.as_bytes()).collect();
        let envp: Vec<&[u8]> = env.iter().map(|e| e.as_slice()).collect();
        let paths: Vec<&[u8]> = paths.iter().map(|p| p.as_slice()).collect();
        let cwd = self.cwd.as_deref().map(|c| c.as_bytes());
        // The child reports a failed exec through this pipe; a successful
        // exec closes it (O_CLOEXEC).
        let (report_r, report_w) = crate::sys::pipe::pipe()?;

        let pid = cvt(posix::fork())?;
        if pid == 0 {
            drop(report_r);
            let ids = Ids { uid: self.uid, gid: self.gid, groups: self.groups.as_deref() };
            let e = child_exec(&paths, &argv, &envp, cwd, ids, [&child_in, &child_out, &child_err]);
            let _ = report_w.write(&e.to_le_bytes());
            posix::exit(127);
        }
        drop(report_w);
        drop((child_in, child_out, child_err));

        let mut code = [0u8; 4];
        let mut got = 0;
        while got < code.len() {
            match report_r.read(&mut code[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.is_interrupted() => {}
                Err(e) => return Err(e),
            }
        }
        if got == code.len() {
            // exec failed: reap the child, return its error.
            let _ = posix::waitpid(pid, 0);
            return Err(error(i32::from_le_bytes(code)));
        }
        let process = Process { pid, status: None };
        Ok((process, StdioPipes { stdin: parent_in, stdout: parent_out, stderr: parent_err }))
    }

    /// The paths to try for the program: the name itself if it holds a
    /// `/`, else the name in each directory of PATH (that of the child if
    /// the command sets it, else ours; `/bin` without one), in order.
    fn resolve_program(&self) -> io::Result<Vec<Vec<u8>>> {
        let p = self.program.as_bytes();
        if p.is_empty() {
            return Err(io::const_error!(io::ErrorKind::InvalidInput, "empty program name"));
        }
        if p.contains(&b'/') {
            return Ok(vec![p.to_vec()]);
        }
        let path_var = if self.env.have_changed_path() {
            self.env.capture().remove(OsStr::new("PATH"))
        } else {
            crate::env::var_os("PATH")
        };
        let path_var = path_var.unwrap_or_else(|| OsString::from("/bin"));
        let paths = path_var
            .as_bytes()
            .split(|&c| c == b':')
            .map(|dir| {
                // An empty entry is the working directory.
                let dir = if dir.is_empty() { &b"."[..] } else { dir };
                let mut full = dir.to_vec();
                if !full.ends_with(b"/") {
                    full.push(b'/');
                }
                full.extend_from_slice(p);
                full
            })
            .collect();
        Ok(paths)
    }
}

/// What the child does with one of its standard descriptors.
enum ChildStdio {
    /// Keeps the one it inherits.
    Inherit,
    /// Makes this descriptor its own (closed in the parent after the fork).
    Owned(FileDesc),
    /// Copies this descriptor of the parent (not closed).
    Parent(i32),
}

impl Stdio {
    /// Sets up the descriptor of the child and the end the parent keeps.
    fn to_child(&self, readable: bool) -> io::Result<(ChildStdio, Option<ChildPipe>)> {
        Ok(match self {
            Stdio::Inherit => (ChildStdio::Inherit, None),
            Stdio::Null => {
                let fd = cvt(posix::open("/dev/null", O_RDWR | O_CLOEXEC, 0))?;
                // SAFETY: a new descriptor, owned by nobody else.
                (ChildStdio::Owned(unsafe { FileDesc::from_raw_fd(fd) }), None)
            }
            Stdio::MakePipe => {
                let (r, w) = crate::sys::pipe::pipe()?;
                if readable {
                    (ChildStdio::Owned(r), Some(w))
                } else {
                    (ChildStdio::Owned(w), Some(r))
                }
            }
            Stdio::ParentStdout => (ChildStdio::Parent(1), None),
            Stdio::ParentStderr => (ChildStdio::Parent(2), None),
            Stdio::InheritFile(f) => (ChildStdio::Parent(f.fd().as_raw_fd()), None),
        })
    }
}

/// The ids the child takes on, if any.
struct Ids<'a> {
    uid: Option<u32>,
    gid: Option<u32>,
    groups: Option<&'a [u32]>,
}

/// In the child after the fork: sets up descriptors 0..2, the ids (groups,
/// then group id, then user id, as on Unix; a new user id without new
/// groups drops the supplementary groups when root may) and the working
/// directory, then runs the program from the first of `paths` that holds
/// one. Returns only on error, with the error.
fn child_exec(
    paths: &[&[u8]],
    argv: &[&[u8]],
    envp: &[&[u8]],
    cwd: Option<&[u8]>,
    ids: Ids<'_>,
    stdio: [&ChildStdio; 3],
) -> i32 {
    for (target, s) in stdio.into_iter().enumerate() {
        let src = match s {
            ChildStdio::Inherit => continue,
            ChildStdio::Owned(fd) => fd.as_raw_fd(),
            ChildStdio::Parent(fd) => *fd,
        };
        let target = target as i32;
        if src == target {
            // dup2 onto itself would keep FD_CLOEXEC set.
            let r = posix::fcntl(target, xrs_rt::abi::fs::F_SETFD, 0);
            if let Err(e) = r {
                return e;
            }
        } else if let Err(e) = posix::dup2(src, target) {
            return e;
        }
    }
    if let Some(groups) = ids.groups {
        let r = posix::setgroups(groups);
        if r < 0 {
            return r;
        }
    } else if ids.uid.is_some() && posix::geteuid() == 0 {
        let r = posix::setgroups(&[]);
        if r < 0 {
            return r;
        }
    }
    if let Some(gid) = ids.gid {
        let r = posix::setgid(gid);
        if r < 0 {
            return r;
        }
    }
    if let Some(uid) = ids.uid {
        let r = posix::setuid(uid);
        if r < 0 {
            return r;
        }
    }
    if let Some(dir) = cwd {
        let r = posix::chdir(dir);
        if r < 0 {
            return r;
        }
    }
    // As execvp does: a missing file goes on to the next directory; any
    // other error stops the search, except that EACCES is kept and
    // reported if nothing is found.
    use xrs_rt::abi::{EACCES, ENOENT, ENOTDIR};
    let mut result = ENOENT;
    for path in paths {
        match posix::execve(path, argv, envp) {
            ENOENT | ENOTDIR => {}
            EACCES => result = EACCES,
            e => return e,
        }
    }
    result
}

pub fn output(cmd: &mut Command) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let (mut process, mut pipes) = cmd.spawn(Stdio::MakePipe, false)?;
    drop(pipes.stdin.take());
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    match (pipes.stdout.take(), pipes.stderr.take()) {
        (None, None) => {}
        (Some(out), None) => {
            out.read_to_end(&mut stdout)?;
        }
        (None, Some(err)) => {
            err.read_to_end(&mut stderr)?;
        }
        (Some(out), Some(err)) => read_output(out, &mut stdout, err, &mut stderr)?,
    }
    let status = process.wait()?;
    Ok((status, stdout, stderr))
}

impl From<ChildPipe> for Stdio {
    fn from(pipe: ChildPipe) -> Stdio {
        Stdio::InheritFile(File::from_fd(pipe))
    }
}

impl From<io::Stdout> for Stdio {
    fn from(_: io::Stdout) -> Stdio {
        Stdio::ParentStdout
    }
}

impl From<io::Stderr> for Stdio {
    fn from(_: io::Stderr) -> Stdio {
        Stdio::ParentStderr
    }
}

impl From<File> for Stdio {
    fn from(file: File) -> Stdio {
        Stdio::InheritFile(file)
    }
}

impl fmt::Debug for Command {
    // show all attributes
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            let mut debug_command = f.debug_struct("Command");
            debug_command.field("program", &self.program).field("args", &self.args);
            if !self.env.is_unchanged() {
                debug_command.field("env", &self.env);
            }

            if self.cwd.is_some() {
                debug_command.field("cwd", &self.cwd);
            }

            if self.stdin.is_some() {
                debug_command.field("stdin", &self.stdin);
            }
            if self.stdout.is_some() {
                debug_command.field("stdout", &self.stdout);
            }
            if self.stderr.is_some() {
                debug_command.field("stderr", &self.stderr);
            }
            if self.uid.is_some() {
                debug_command.field("uid", &self.uid);
            }
            if self.gid.is_some() {
                debug_command.field("gid", &self.gid);
            }
            if self.groups.is_some() {
                debug_command.field("groups", &self.groups);
            }

            debug_command.finish()
        } else {
            if let Some(ref cwd) = self.cwd {
                write!(f, "cd {cwd:?} && ")?;
            }
            if self.env.does_clear() {
                write!(f, "env -i ")?;
                // Altered env vars will be printed next, that should exactly work as expected.
            } else {
                // Removed env vars need the command to be wrapped in `env`.
                let mut any_removed = false;
                for (key, value_opt) in self.get_envs() {
                    if value_opt.is_none() {
                        if !any_removed {
                            write!(f, "env ")?;
                            any_removed = true;
                        }
                        write!(f, "-u {} ", key.to_string_lossy())?;
                    }
                }
            }
            // Altered env vars can just be added in front of the program.
            for (key, value_opt) in self.get_envs() {
                if let Some(value) = value_opt {
                    write!(f, "{}={value:?} ", key.to_string_lossy())?;
                }
            }
            if self.program != self.args[0] {
                write!(f, "[{:?}] ", self.program)?;
            }
            write!(f, "{:?}", self.args[0])?;

            for arg in &self.args[1..] {
                write!(f, " {:?}", arg)?;
            }
            Ok(())
        }
    }
}

/// A wait status: the exit code in bits 8..16, the signal that ended the
/// process in the low bits.
#[derive(PartialEq, Eq, Clone, Copy, Debug, Default)]
pub struct ExitStatus(i32);

impl ExitStatus {
    pub fn exit_ok(&self) -> Result<(), ExitStatusError> {
        match NonZero::new(self.0) {
            None => Ok(()),
            Some(e) => Err(ExitStatusError(e)),
        }
    }

    pub fn code(&self) -> Option<i32> {
        if self.signal().is_none() { Some((self.0 >> 8) & 0xff) } else { None }
    }

    /// The signal that ended the process.
    pub fn signal(&self) -> Option<i32> {
        match self.0 & 0x7f {
            0 => None,
            sig => Some(sig),
        }
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code() {
            Some(code) => write!(f, "exit status: {code}"),
            None => write!(f, "signal: {}", self.0 & 0x7f),
        }
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitStatusError(NonZero<i32>);

impl Into<ExitStatus> for ExitStatusError {
    fn into(self) -> ExitStatus {
        ExitStatus(self.0.get())
    }
}

impl ExitStatusError {
    pub fn code(self) -> Option<NonZero<i32>> {
        ExitStatus(self.0.get()).code().map(|c| NonZero::new(c).unwrap())
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitCode(u8);

impl ExitCode {
    pub const SUCCESS: ExitCode = ExitCode(0);
    pub const FAILURE: ExitCode = ExitCode(1);

    pub fn as_i32(&self) -> i32 {
        self.0 as i32
    }
}

impl From<u8> for ExitCode {
    fn from(code: u8) -> Self {
        Self(code)
    }
}

pub struct Process {
    pid: posix::Pid,
    /// Set once the child was reaped.
    status: Option<ExitStatus>,
}

impl Process {
    pub fn id(&self) -> u32 {
        self.pid as u32
    }

    pub fn kill(&mut self) -> io::Result<()> {
        if self.status.is_some() {
            return Ok(());
        }
        crate::sys::pal::cvt_status(posix::kill(self.pid, xrs_rt::abi::sig::SIGKILL))
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        loop {
            match posix::waitpid(self.pid, 0) {
                Ok((_, status)) => {
                    let status = ExitStatus(status);
                    self.status = Some(status);
                    return Ok(status);
                }
                Err(e) if e == xrs_rt::abi::EINTR => {}
                Err(e) => return Err(error(e)),
            }
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        let (pid, status) = cvt(posix::waitpid(self.pid, xrs_rt::abi::pm::WNOHANG))?;
        if pid == 0 {
            return Ok(None);
        }
        let status = ExitStatus(status);
        self.status = Some(status);
        Ok(Some(status))
    }
}

pub struct CommandArgs<'a> {
    iter: crate::slice::Iter<'a, OsString>,
}

impl<'a> Iterator for CommandArgs<'a> {
    type Item = &'a OsStr;
    fn next(&mut self) -> Option<&'a OsStr> {
        self.iter.next().map(|os| &**os)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.iter.size_hint()
    }
}

impl<'a> ExactSizeIterator for CommandArgs<'a> {
    fn len(&self) -> usize {
        self.iter.len()
    }
    fn is_empty(&self) -> bool {
        self.iter.is_empty()
    }
}

impl<'a> fmt::Debug for CommandArgs<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter.clone()).finish()
    }
}

pub type ChildPipe = crate::sys::pipe::Pipe;

/// Reads the output and the errors of a child at once: a thread reads the
/// errors, so a child that fills one pipe while we wait on the other does
/// not wait forever. Without a thread, reads one after the other.
pub fn read_output(
    out: ChildPipe,
    stdout: &mut Vec<u8>,
    err: ChildPipe,
    stderr: &mut Vec<u8>,
) -> io::Result<()> {
    // The thread gets its own descriptor, so `err` is still ours if it
    // cannot be started.
    let reader = err.try_clone().ok().and_then(|copy| {
        crate::thread::Builder::new()
            .spawn(move || {
                let mut buf = Vec::new();
                copy.read_to_end(&mut buf).map(|_| buf)
            })
            .ok()
    });
    match reader {
        Some(reader) => {
            drop(err);
            let r = out.read_to_end(stdout);
            let e = reader.join().unwrap_or_else(|_| Err(io::Error::other("reader panicked")));
            r?;
            *stderr = e?;
        }
        None => {
            out.read_to_end(stdout)?;
            err.read_to_end(stderr)?;
        }
    }
    Ok(())
}

pub fn getpid() -> u32 {
    posix::getpid() as u32
}
