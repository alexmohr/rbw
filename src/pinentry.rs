use crate::prelude::*;

use std::convert::TryFrom as _;

use tokio::io::AsyncWriteExt as _;

pub async fn getpin(
    pinentry: &str,
    prompt: &str,
    desc: &str,
    err: Option<&str>,
    environment: &crate::protocol::Environment,
    grab: bool,
) -> Result<crate::locked::Password> {
    match getpin_unless(
        pinentry,
        prompt,
        desc,
        err,
        environment,
        grab,
        std::future::pending::<std::convert::Infallible>(),
    )
    .await?
    {
        Answer::Password(password) => Ok(password),
        Answer::Other(never) => match never {},
    }
}

pub enum Answer<T> {
    Password(crate::locked::Password),
    Other(T),
}

/// Like `getpin`, but takes the dialog away again when `other` is done first.
pub async fn getpin_unless<T>(
    pinentry: &str,
    prompt: &str,
    desc: &str,
    err: Option<&str>,
    environment: &crate::protocol::Environment,
    grab: bool,
    other: impl std::future::Future<Output = T> + Send,
) -> Result<Answer<T>> {
    let mut commands = vec![
        format!("SETPROMPT {}", escape(prompt)),
        format!("SETDESC {}", escape(desc)),
    ];
    if let Some(err) = err {
        commands.push(format!("SETERROR {}", escape(err)));
    }
    commands.push("GETPIN".to_string());
    ask(pinentry, &commands, environment, grab, other).await
}

/// Shows a message until `other` is done. None when the user pressed the
/// button, or closed it, before that.
pub async fn message_until<T>(
    pinentry: &str,
    desc: &str,
    button: &str,
    environment: &crate::protocol::Environment,
    other: impl std::future::Future<Output = T> + Send,
) -> Option<T> {
    let mut other = std::pin::pin!(other);
    let commands = [
        format!("SETDESC {}", escape(desc)),
        format!("SETOK {}", escape(button)),
        "CONFIRM --one-button".to_string(),
    ];
    match ask(pinentry, &commands, environment, false, other.as_mut()).await {
        Ok(Answer::Other(other)) => Some(other),
        Ok(Answer::Password(_)) | Err(Error::PinentryCancelled) => None,
        // there may be no screen, or it is a script that only knows GETPIN
        Err(e) => {
            log::warn!("failed to show a message: {e}");
            Some(other.await)
        }
    }
}

async fn ask<T>(
    pinentry: &str,
    commands: &[String],
    environment: &crate::protocol::Environment,
    grab: bool,
    other: impl std::future::Future<Output = T> + Send,
) -> Result<Answer<T>> {
    if commands.iter().any(|command| command.len() > MAX_LINE) {
        return Err(Error::PinentryPromptTooLong);
    }
    let mut opts = tokio::process::Command::new(pinentry);
    opts.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut args = vec!["--timeout".into(), "0".into()];
    if let Some(tty) = environment.tty() {
        args.extend(["--ttyname".into(), tty.into()]);
    }

    let env_vars = environment.env_vars();
    // Not all pinentry appear to respect the --display flag, so we also keep the environment
    // variable.
    if let Some(display) =
        env_vars.get(std::ffi::OsString::from("DISPLAY").as_os_str())
    {
        args.extend(["--display".into(), display.clone()]);
    }
    if !grab {
        args.push("--no-global-grab".into());
    }
    opts.args(args);

    for env_var in &*crate::protocol::ENVIRONMENT_VARIABLES_OS {
        if let Some(val) = env_vars.get(env_var) {
            opts.env(env_var, val);
        } else {
            opts.env_remove(env_var);
        }
    }
    opts.envs(env_vars);

    let terminal = environment.tty().and_then(Terminal::save);
    let mut child = opts.spawn().map_err(|source| Error::Spawn { source })?;
    // unwrap is safe because we specified stdin as piped in the command opts
    // above
    let mut stdin = child.stdin.take().unwrap();

    // pinentry also says OK when it starts
    let mut ncommands = 1;
    for command in std::iter::once("SETTITLE rbw")
        .chain(commands.iter().map(String::as_str))
    {
        stdin
            .write_all(format!("{command}\n").as_bytes())
            .await
            .map_err(|source| Error::WriteStdin { source })?;
        ncommands += 1;
    }
    drop(stdin);

    let mut buf = crate::locked::Vec::new();
    buf.zero();
    // unwrap is safe because we specified stdout as piped in the command opts
    // above
    let mut stdout = child.stdout.take().unwrap();
    let len = tokio::select! {
        len = read_password(ncommands, buf.data_mut(), &mut stdout) => len?,
        other = other => {
            stop(&mut child).await;
            if let Some(terminal) = terminal {
                terminal.restore();
            }
            return Ok(Answer::Other(other));
        }
    };
    buf.truncate(len);

    child
        .wait()
        .await
        .map_err(|source| Error::PinentryWait { source })?;

    Ok(Answer::Password(crate::locked::Password::new(buf)))
}

// pinentry-tty turns off echo and leaves it like that when it is stopped
struct Terminal {
    tty: std::fs::File,
    settings: rustix::termios::Termios,
}

impl Terminal {
    fn save(tty: &std::ffi::OsStr) -> Option<Self> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(tty)
            .ok()?;
        let settings = rustix::termios::tcgetattr(&tty).ok()?;
        Some(Self { tty, settings })
    }

    fn restore(&self) {
        let _ = rustix::termios::tcsetattr(
            &self.tty,
            rustix::termios::OptionalActions::Now,
            &self.settings,
        );
    }
}

// politely first, and waiting for it: a pinentry on a terminal has to restore
// it before anything else is printed there
async fn stop(child: &mut tokio::process::Child) {
    if let Some(pid) = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ =
            rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
    if tokio::time::timeout(std::time::Duration::from_secs(1), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
    }
}

// pinentry reads lines of at most 1002 bytes with their line end, and exits
// when it gets a longer one
const MAX_LINE: usize = 1000;

/// Whether pinentry can show this description.
pub fn fits(desc: &str) -> bool {
    "SETDESC ".len() + escape(desc).len() <= MAX_LINE
}

// pinentry decodes percent escapes, and a raw newline would start another
// command, so text that comes from elsewhere can't be sent as it is
fn escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

async fn read_password<R>(
    mut ncommands: u8,
    data: &mut [u8],
    mut r: R,
) -> Result<usize>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncReadExt + Unpin + Send,
{
    let mut len = 0;
    loop {
        let nl = data.iter().take(len).position(|c| *c == b'\n');
        if let Some(nl) = nl {
            if data.starts_with(b"OK") {
                if ncommands == 1 {
                    len = 0;
                    break;
                }
                data.copy_within((nl + 1).., 0);
                len -= nl + 1;
                ncommands -= 1;
            } else if data.starts_with(b"D ") {
                data.copy_within(2..nl, 0);
                len = nl - 2;
                break;
            } else if data.starts_with(b"S ") {
                data.copy_within((nl + 1).., 0);
                len -= nl + 1;
            } else if data.starts_with(b"ERR ") {
                let line: Vec<u8> = data.iter().take(nl).copied().collect();
                let line = String::from_utf8(line).unwrap();
                let mut split = line.splitn(3, ' ');
                let _ = split.next(); // ERR
                let code = split.next();
                match code {
                    Some("83886179") => {
                        return Err(Error::PinentryCancelled);
                    }
                    Some(code) => {
                        if let Some(error) = split.next() {
                            return Err(Error::PinentryErrorMessage {
                                error: error.to_string(),
                            });
                        }
                        return Err(Error::PinentryErrorMessage {
                            error: format!("unknown error ({code})"),
                        });
                    }
                    None => {
                        return Err(Error::PinentryErrorMessage {
                            error: "unknown error".to_string(),
                        });
                    }
                }
            } else {
                return Err(Error::FailedToParsePinentry {
                    out: String::from_utf8_lossy(data)
                        .trim_end_matches('\0')
                        .to_string(),
                });
            }
        } else {
            let bytes = r
                .read(&mut data[len..])
                .await
                .map_err(|source| Error::PinentryReadOutput { source })?;
            if bytes == 0 {
                return Err(Error::PinentryReadOutput {
                    source: std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF",
                    ),
                });
            }
            len += bytes;
        }
    }

    len = percent_decode(&mut data[..len]);

    Ok(len)
}

// not using the percent-encoding crate because it doesn't provide a way to do
// this in-place, and we want the password to always live within the locked
// vec. should really move something like this into the percent-encoding crate
// at some point.
fn percent_decode(buf: &mut [u8]) -> usize {
    let mut read_idx = 0;
    let mut write_idx = 0;
    let len = buf.len();

    while read_idx < len {
        let mut c = buf[read_idx];

        if c == b'%' && read_idx + 2 < len {
            if let Some(h) = char::from(buf[read_idx + 1]).to_digit(16) {
                if let Some(l) = char::from(buf[read_idx + 2]).to_digit(16) {
                    // h and l were parsed from a single hex digit, so they
                    // must be in the range 0-15, so these unwraps are safe
                    c = u8::try_from(h).unwrap() * 0x10
                        + u8::try_from(l).unwrap();
                    read_idx += 2;
                }
            }
        }

        buf[write_idx] = c;
        read_idx += 1;
        write_idx += 1;
    }

    write_idx
}

#[test]
fn test_escape() {
    assert_eq!(escape("plain text"), "plain text");
    assert_eq!(escape("a\nGETPIN\r"), "a%0AGETPIN%0D");
    assert_eq!(escape("100%0Afake"), "100%250Afake");
}

#[test]
fn test_read_password() {
    let good_inputs = &[
        (0, &b"D super secret password\n"[..]),
        (4, &b"OK\nOK\nOK\nD super secret password\nOK\n"[..]),
        (12, &b"OK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nD super secret password\nOK\n"[..]),
        (24, &b"OK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nD super secret password\nOK\n"[..]),
    ];
    for (ncommands, input) in good_inputs {
        let mut buf = [0; 64];
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let len = read_password(*ncommands, &mut buf, &input[..])
                .await
                .unwrap();
            assert_eq!(&buf[0..len], b"super secret password");
        });
    }

    let match_inputs = &[
        (&b"OK\nOK\nOK\nOK\n"[..], &b""[..]),
        (&b"D foo%25bar\n"[..], &b"foo%bar"[..]),
        (&b"D foo%0abar\n"[..], &b"foo\nbar"[..]),
        (&b"D foo%0Abar\n"[..], &b"foo\nbar"[..]),
        (&b"D foo%0Gbar\n"[..], &b"foo%0Gbar"[..]),
        (&b"D foo%0\n"[..], &b"foo%0"[..]),
        (&b"D foo%\n"[..], &b"foo%"[..]),
        (&b"D %25foo\n"[..], &b"%foo"[..]),
        (&b"D %25\n"[..], &b"%"[..]),
    ];

    for (input, output) in match_inputs {
        let mut buf = [0; 64];
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let len = read_password(4, &mut buf, &input[..]).await.unwrap();
            assert_eq!(&buf[0..len], &output[..]);
        });
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[tokio::test]
    async fn too_long_prompt_is_an_error() {
        let longest = "\n".repeat(330);
        assert!(fits(&longest));
        let desc = format!("{longest}\n");
        assert!(!fits(&desc));
        let res = getpin(
            "/nonexistent",
            "Master Password",
            &desc,
            None,
            &crate::protocol::Environment::default(),
            false,
        )
        .await;
        assert!(matches!(res, Err(Error::PinentryPromptTooLong)));
    }
}
