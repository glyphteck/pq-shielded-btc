//! A local wallet has its own process. Only public requests, receipts and
//! sign-off cross its inherited control pipe. There is no RPC listener.
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    env,
    io::{self, Read, Write},
    process::{Child, Command, Stdio},
};

const LIMIT: usize = 16 * 1024 * 1024;

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(value)?)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, tail) = postcard::take_from_bytes(bytes)?;
    ensure!(tail.is_empty(), "trailing wallet data");
    Ok(value)
}

fn write(out: &mut impl Write, frame: &[u8]) -> Result<()> {
    ensure!(frame.len() <= LIMIT, "wallet response too large");
    out.write_all(&(frame.len() as u32).to_le_bytes())?;
    out.write_all(frame)?;
    out.flush()?;
    Ok(())
}

fn read(input: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    if input.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut length[1..])?;
    let len = u32::from_le_bytes(length) as usize;
    ensure!(len <= LIMIT, "wallet message too large");
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

pub fn serve<T: DeserializeOwned>(mut dispatch: impl FnMut(T) -> Result<Vec<u8>>) -> Result<()> {
    let mut requests = io::stdin().lock();
    let mut responses = io::stdout().lock();
    while let Some(bytes) = read(&mut requests)? {
        let reply = dispatch(decode(&bytes)?)?;
        write(&mut responses, &reply)?;
    }
    Ok(())
}

pub struct Session(Child);

impl Session {
    pub fn start(name: &str) -> Result<Self> {
        Self::spawn(name, None)
    }
    pub fn wallet(name: &str, directory: &std::path::Path) -> Result<Self> {
        Self::spawn(name, Some(directory))
    }
    fn spawn(name: &str, directory: Option<&std::path::Path>) -> Result<Self> {
        let mut command = Command::new(env::current_exe()?);
        if let Some(dir) = directory {
            command.current_dir(dir);
        }
        Ok(Self(
            command
                .arg(name)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        ))
    }

    pub fn ask<T: Serialize, R: DeserializeOwned>(&mut self, request: &T) -> Result<R> {
        self.send(request)?;
        self.receive()
    }

    /// Queue one request per worker before collecting a group's responses.
    pub fn send<T: Serialize>(&mut self, request: &T) -> Result<()> {
        write(
            self.0.stdin.as_mut().context("wallet input")?,
            &encode(request)?,
        )
    }

    pub fn receive<R: DeserializeOwned>(&mut self) -> Result<R> {
        let bytes = read(self.0.stdout.as_mut().context("wallet output")?)?
            .context("wallet closed before sign-off")?;
        decode(&bytes)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.0.stdin.take();
        let _ = self.0.wait();
    }
}
