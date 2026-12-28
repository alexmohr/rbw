// Finds out which programs are behind a request, to show in the prompts.
//
// These are hints. A program can pick its own name and arguments, and nothing
// here is used to decide what is allowed, except for `parent` and `version`,
// which come from the kernel.

use std::ffi::OsString;
use std::path::PathBuf;

// more than this is a loop or not of interest
const MAX_DEPTH: usize = 32;

// programs whose own name says less than that of the script they run
const INTERPRETERS: &[&str] = &[
    "bash", "bun", "dash", "deno", "fish", "ksh", "node", "perl", "python",
    "ruby", "sh", "zsh",
];

/// The names of the program and its ancestors, the closest first, without init.
pub fn chain(pid: u32) -> Vec<String> {
    let mut chain = vec![];
    let mut next = Some(pid);
    while let Some(pid) = next.filter(|pid| *pid > 1) {
        if chain.len() == MAX_DEPTH {
            break;
        }
        if let Some(name) = name(pid) {
            chain.push(name);
        }
        next = sys::parent(pid);
    }
    chain
}

/// Whether the user is somewhere else and can't reach the dialogs on this
/// machine's screen.
pub fn is_remote(chain: &[String]) -> bool {
    chain.iter().any(|name| {
        matches!(name.as_str(), "sshd" | "sshd-session" | "mosh-server")
    })
}

pub use sys::parent;
#[cfg(target_os = "macos")]
pub use sys::version;

fn name(pid: u32) -> Option<String> {
    let exe = sys::exe(pid)
        .and_then(|exe| Some(exe.file_name()?.to_string_lossy().to_string()))
        .or_else(|| sys::comm(pid))?;
    Some(describe(&exe, &sys::args(pid)))
}

fn describe(exe: &str, args: &[OsString]) -> String {
    let base = |arg: &OsString| {
        std::path::Path::new(arg)
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
    };
    // some programs install every version under its number
    if exe.starts_with(|c: char| c.is_ascii_digit()) {
        return args
            .first()
            .and_then(base)
            .unwrap_or_else(|| exe.to_string());
    }
    // python3.12 and the like
    let plain = exe
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
        .to_lowercase();
    // only the first argument, and only if it is not an option: the others
    // may be secrets
    if INTERPRETERS.contains(&plain.as_str()) {
        if let Some(script) = args
            .get(1)
            .filter(|arg| !arg.to_string_lossy().starts_with('-'))
            .and_then(base)
        {
            return format!("{script} ({exe})");
        }
    }
    exe.to_string()
}

#[cfg(target_os = "macos")]
mod sys {
    use super::{OsString, PathBuf};
    use std::os::unix::ffi::OsStringExt as _;

    // proc_bsdshortinfo from sys/proc_info.h. unlike proc_bsdinfo, it is
    // also available for the processes of other users, such as the login
    // between a terminal and its shell
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ShortInfo {
        pid: u32,
        ppid: u32,
        pgid: u32,
        status: u32,
        comm: [u8; 16],
        flags: u32,
        uid: u32,
        gid: u32,
        ruid: u32,
        rgid: u32,
        svuid: u32,
        svgid: u32,
        rfu: u32,
    }
    const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;

    fn info(pid: u32) -> Option<ShortInfo> {
        let mut info = std::mem::MaybeUninit::<ShortInfo>::zeroed();
        let size = libc::c_int::try_from(size_of::<ShortInfo>()).ok()?;
        // safety: writes at most size bytes, and all bit patterns are valid
        unsafe {
            let len = libc::proc_pidinfo(
                i32::try_from(pid).ok()?,
                PROC_PIDT_SHORTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            );
            (len == size).then(|| info.assume_init())
        }
    }

    pub fn parent(pid: u32) -> Option<u32> {
        info(pid).map(|info| info.ppid)
    }

    // proc_uniqidentifierinfo from sys/proc_info_private.h
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UniqueInfo {
        uuid: [u8; 16],
        unique_id: u64,
        parent_unique_id: u64,
        version: u32,
        original_parent_version: u32,
        reserved: [u64; 2],
    }
    const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;

    // the same number as in an audit token
    pub fn version(pid: u32) -> Option<u32> {
        let mut info = std::mem::MaybeUninit::<UniqueInfo>::zeroed();
        let size = libc::c_int::try_from(size_of::<UniqueInfo>()).ok()?;
        // safety: writes at most size bytes, and all bit patterns are valid
        unsafe {
            let len = libc::proc_pidinfo(
                i32::try_from(pid).ok()?,
                PROC_PIDUNIQIDENTIFIERINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            );
            (len == size).then(|| info.assume_init().version)
        }
    }

    pub fn comm(pid: u32) -> Option<String> {
        let comm = info(pid)?.comm;
        let len = comm.iter().position(|c| *c == 0).unwrap_or(comm.len());
        Some(String::from_utf8_lossy(&comm[..len]).to_string())
            .filter(|comm| !comm.is_empty())
    }

    pub fn exe(pid: u32) -> Option<PathBuf> {
        // PROC_PIDPATHINFO_MAXSIZE
        let mut buf = vec![0_u8; 4096];
        let size = u32::try_from(buf.len()).ok()?;
        // safety: proc_pidpath writes at most size bytes to buf
        let len = unsafe {
            libc::proc_pidpath(
                i32::try_from(pid).ok()?,
                buf.as_mut_ptr().cast(),
                size,
            )
        };
        let len = usize::try_from(len).ok().filter(|len| *len > 0)?;
        buf.truncate(len);
        Some(OsString::from_vec(buf).into())
    }

    pub fn args(pid: u32) -> Vec<OsString> {
        let Ok(pid) = i32::try_from(pid) else {
            return vec![];
        };
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        // ARG_MAX, which is what the kernel wants to have room for
        let mut buf = vec![0_u8; 1024 * 1024];
        let mut len = buf.len();
        // safety: writes at most len bytes to buf, and updates len
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret != 0 {
            return vec![];
        }
        buf.truncate(len);
        super::parse_procargs(&buf)
    }
}

#[cfg(not(target_os = "macos"))]
mod sys {
    use super::{OsString, PathBuf};
    use std::os::unix::ffi::OsStringExt as _;

    pub fn parent(pid: u32) -> Option<u32> {
        let stat =
            std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // the name in front of it can contain anything
        let after_name = stat.rsplit_once(')')?.1;
        after_name.split_whitespace().nth(1)?.parse().ok()
    }

    pub fn comm(pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|comm| comm.trim_end().to_string())
            .filter(|comm| !comm.is_empty())
    }

    pub fn exe(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    pub fn args(pid: u32) -> Vec<OsString> {
        std::fs::read(format!("/proc/{pid}/cmdline"))
            .unwrap_or_default()
            .split(|c| *c == 0)
            .map(|arg| OsString::from_vec(arg.to_vec()))
            .collect()
    }
}

// KERN_PROCARGS2: the number of arguments, the path of the program, padding,
// and then the arguments followed by the environment, which must not be read
#[cfg(any(target_os = "macos", test))]
fn parse_procargs(buf: &[u8]) -> Vec<OsString> {
    use std::os::unix::ffi::OsStringExt as _;

    let Some((argc, rest)) = buf.split_first_chunk::<4>() else {
        return vec![];
    };
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).unwrap_or(0);
    let Some(path_len) = rest.iter().position(|c| *c == 0) else {
        return vec![];
    };
    let rest = &rest[path_len..];
    let padding = rest.iter().take_while(|c| **c == 0).count();
    rest[padding..]
        .split(|c| *c == 0)
        .take(argc)
        .map(|arg| OsString::from_vec(arg.to_vec()))
        .collect()
}

#[cfg(test)]
mod test {
    use super::*;

    fn args(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn names_scripts_but_no_other_arguments() {
        for (exe, argv, expected) in [
            ("git", &["git", "push", "secret"][..], "git"),
            ("zsh", &["-zsh"], "zsh"),
            ("bash", &["bash", "-c", "secret"], "bash"),
            ("bash", &["bash", "/a/deploy.sh", "x"], "deploy.sh (bash)"),
            ("python3.12", &["python", "b.py"], "b.py (python3.12)"),
            ("2.1.0", &["/usr/bin/claude", "x"], "claude"),
            ("2.1.0", &[], "2.1.0"),
        ] {
            assert_eq!(describe(exe, &args(argv)), expected);
        }
    }

    #[test]
    fn parses_the_arguments_and_not_the_environment() {
        let mut buf = 2_i32.to_ne_bytes().to_vec();
        buf.extend(b"/bin/sh\0\0\0\0sh\0a.sh\0TOKEN=secret\0");
        assert_eq!(parse_procargs(&buf), args(&["sh", "a.sh"]));
        assert_eq!(parse_procargs(&buf[..3]), args(&[]));
        assert_eq!(parse_procargs(&buf[..8]), args(&[]));
    }

    #[test]
    fn finds_the_parent_of_a_process() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let child_chain = chain(child.id());
        let own_chain = chain(std::process::id());
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(child_chain[0], "sleep");
        assert_eq!(child_chain[1..], own_chain[..]);
    }

    #[test]
    fn recognizes_ssh_sessions() {
        let chain = |names: &[&str]| {
            names.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
        };
        assert!(is_remote(&chain(&["rbw", "zsh", "sshd-session"])));
        assert!(!is_remote(&chain(&["rbw", "ssh", "zsh", "iTerm2"])));
    }
}
