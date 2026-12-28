// Runs a command as if it had been started directly, but stays its parent.

use std::os::unix::process::ExitStatusExt as _;
use std::sync::atomic::{AtomicI32, Ordering};

use anyhow::Context as _;

const FORWARDED: &[libc::c_int] = &[
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

// 0 while there is none
static CHILD: AtomicI32 = AtomicI32::new(0);
static PENDING: AtomicI32 = AtomicI32::new(0);

// only does what is allowed in a signal handler
extern "C" fn forward(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    let child = CHILD.load(Ordering::SeqCst);
    if child == 0 {
        PENDING.store(signal, Ordering::SeqCst);
        return;
    }
    // safety: the kernel passes a valid siginfo_t because of SA_SIGINFO
    let (sender, code) = unsafe { ((*info).si_pid(), (*info).si_code) };
    // the terminal sends a ctrl-c to the command too. linux has no pid for a
    // sender in another pid namespace, but a code
    if sender != 0 || (cfg!(target_os = "linux") && code <= 0) {
        // safety: a raw call to kill
        unsafe { libc::kill(child, signal) };
    }
}

fn forward_signals() -> std::io::Result<()> {
    for signal in FORWARDED {
        // safety: both structs are valid, and the handler has the signature
        // that SA_SIGINFO asks for. a handler, unlike an ignored signal, is
        // not passed on to the command
        let ret = unsafe {
            let mut old = std::mem::zeroed::<libc::sigaction>();
            let mut new = std::mem::zeroed::<libc::sigaction>();
            let handler: extern "C" fn(
                libc::c_int,
                *mut libc::siginfo_t,
                *mut libc::c_void,
            ) = forward;
            #[allow(clippy::as_conversions)]
            {
                new.sa_sigaction = handler as libc::sighandler_t;
            }
            new.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigemptyset(&raw mut new.sa_mask);
            let ret =
                libc::sigaction(*signal, std::ptr::null(), &raw mut old);
            // such as with nohup
            if ret == 0 && old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            libc::sigaction(*signal, &raw const new, std::ptr::null_mut())
        };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn run(
    command: &[std::ffi::OsString],
) -> anyhow::Result<std::process::ExitStatus> {
    let (program, args) = command.split_first().context("no command")?;
    forward_signals().context("failed to set up signals")?;
    let mut child = std::process::Command::new(program)
        .args(args)
        .spawn()
        .with_context(|| {
            format!("failed to run {}", program.to_string_lossy())
        })?;
    let pid = i32::try_from(child.id())?;
    CHILD.store(pid, Ordering::SeqCst);
    let pending = PENDING.swap(0, Ordering::SeqCst);
    if pending != 0 {
        // safety: a raw call to kill
        unsafe { libc::kill(pid, pending) };
    }

    // waits without freeing the pid, so that no signal goes to another
    // process that got it
    let _ = rustix::process::waitid(
        rustix::process::WaitId::Pid(
            rustix::process::Pid::from_raw(pid).context("no pid")?,
        ),
        rustix::process::WaitIdOptions::EXITED
            | rustix::process::WaitIdOptions::NOWAIT,
    );
    CHILD.store(0, Ordering::SeqCst);
    child.wait().context("failed to wait for the command")
}

/// Exits like the command did. A shell stops a script on ctrl-c only if the
/// command died from the signal, and not if it returned 130.
pub fn exit_like(status: std::process::ExitStatus) -> ! {
    if let Some(signal) = status.signal() {
        // not for those that would leave a core dump
        if FORWARDED.contains(&signal) && signal != libc::SIGQUIT {
            // safety: raw calls with a valid signal
            unsafe {
                libc::signal(signal, libc::SIG_DFL);
                libc::raise(signal);
            }
        }
        std::process::exit(128 + signal);
    }
    std::process::exit(status.code().unwrap_or(1));
}
