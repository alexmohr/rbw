use std::io::{BufRead as _, Write as _};

use anyhow::Context as _;

// one reader for all messages: it can read ahead into the next one
pub struct Sock(std::io::BufReader<std::os::unix::net::UnixStream>);

impl Sock {
    // not returning anyhow::Result here because we want to be able to handle
    // specific kinds of std::io::Results differently
    pub fn connect() -> std::io::Result<Self> {
        Ok(Self(std::io::BufReader::new(
            std::os::unix::net::UnixStream::connect(rbw::dirs::socket_file())?,
        )))
    }

    pub fn send(
        &mut self,
        msg: &rbw::protocol::Request,
    ) -> anyhow::Result<()> {
        let sock = self.0.get_mut();
        sock.write_all(
            serde_json::to_string(msg)
                .context("failed to serialize message to agent")?
                .as_bytes(),
        )
        .context("failed to send message to agent")?;
        sock.write_all(b"\n")
            .context("failed to send message to agent")?;
        Ok(())
    }

    pub fn recv(&mut self) -> anyhow::Result<rbw::protocol::Response> {
        loop {
            let mut line = String::new();
            self.0
                .read_line(&mut line)
                .context("failed to read message from agent")?;
            match serde_json::from_str(&line)
                .context("failed to parse message from agent")?
            {
                rbw::protocol::Response::Notice { message } => {
                    eprintln!("{message}");
                }
                res => return Ok(res),
            }
        }
    }
}
