use anyhow::Context as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

// a pid alone is reused too quickly to remember an approval by: something
// could take the pid of an `rbw` that just exited. the second number tells
// two processes with the same pid apart
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Peer {
    pub pid: u32,
    generation: u64,
}

impl Peer {
    pub fn of(sock: &tokio::net::UnixStream) -> Option<Self> {
        let pid = u32::try_from(sock.peer_cred().ok()?.pid()?).ok()?;
        Self::new(sock, pid)
    }

    #[cfg(target_os = "macos")]
    fn new(sock: &tokio::net::UnixStream, pid: u32) -> Option<Self> {
        use std::os::fd::AsRawFd as _;

        // audit_token_t: the kernel's own description of the peer, taken
        // when it connected. val[5] is the pid, val[7] the pid's version
        let mut token = [0_u32; 8];
        let mut len = libc::socklen_t::try_from(size_of_val(&token)).ok()?;
        // safety: token is valid for len bytes
        let ret = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                token.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        if ret != 0 || usize::try_from(len).ok()? != size_of_val(&token) {
            return None;
        }
        (token[5] == pid).then(|| Self {
            pid,
            generation: u64::from(token[7]),
        })
    }

    // the process that has this pid now
    #[cfg(target_os = "macos")]
    pub fn current(pid: u32) -> Option<Self> {
        Some(Self {
            pid,
            generation: u64::from(crate::process::version(pid)?),
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn new(_sock: &tokio::net::UnixStream, pid: u32) -> Option<Self> {
        Self::current(pid)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn current(pid: u32) -> Option<Self> {
        // field 22, the start time, counted from the end because the
        // command name in field 2 can contain anything
        let stat =
            std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_name = stat.rsplit_once(')')?.1;
        let generation =
            after_name.split_whitespace().nth(19)?.parse().ok()?;
        Some(Self { pid, generation })
    }

    #[cfg(test)]
    pub fn for_test(pid: u32, generation: u64) -> Self {
        Self { pid, generation }
    }
}

pub struct Sock(tokio::net::UnixStream);

impl Sock {
    pub fn new(s: tokio::net::UnixStream) -> Self {
        Self(s)
    }

    // the process on the other end, to tell the user who is asking
    pub fn peer(&self) -> Option<Peer> {
        Peer::of(&self.0)
    }

    // returns when the other end is gone
    pub async fn closed(&mut self) {
        use tokio::io::AsyncReadExt as _;

        let mut buf = [0; 64];
        while self.0.read(&mut buf).await.is_ok_and(|len| len > 0) {}
    }

    pub async fn send(
        &mut self,
        res: &rbw::protocol::Response,
    ) -> anyhow::Result<()> {
        if let rbw::protocol::Response::Error { error } = res {
            log::warn!("{error}");
        }

        let Self(sock) = self;
        sock.write_all(
            serde_json::to_string(res)
                .context("failed to serialize message")?
                .as_bytes(),
        )
        .await
        .context("failed to write message to socket")?;
        sock.write_all(b"\n")
            .await
            .context("failed to write message to socket")?;
        Ok(())
    }

    pub async fn recv(
        &mut self,
    ) -> anyhow::Result<std::result::Result<rbw::protocol::Request, String>>
    {
        let Self(sock) = self;
        let mut buf = tokio::io::BufStream::new(sock);
        let mut line = String::new();
        buf.read_line(&mut line)
            .await
            .context("failed to read message from socket")?;
        // the message itself stays out of the error: it ends up in the log,
        // and a request can carry a plaintext to encrypt or to copy
        Ok(serde_json::from_str(&line)
            .map_err(|e| format!("failed to parse message: {e}")))
    }
}

pub fn listen() -> anyhow::Result<tokio::net::UnixListener> {
    let path = rbw::dirs::socket_file();
    // if the socket already doesn't exist, that's fine
    let _ = std::fs::remove_file(&path);
    let sock = tokio::net::UnixListener::bind(&path)
        .context("failed to listen on socket")?;
    log::debug!("listening on socket {}", path.to_string_lossy());
    Ok(sock)
}
