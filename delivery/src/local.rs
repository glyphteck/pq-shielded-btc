//! A local wallet uses a private inherited pipe, with no RPC listener.
//! The local driver can see requests, receipts and payment breakdowns.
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

/// A single length-delimited object inside a fixed-width relay message.
/// The caller authenticates and encrypts this entire frame for private use.
pub fn packet<T: Serialize>(item: &T, width: usize) -> Result<Vec<u8>> {
    let bytes = zeroize::Zeroizing::new(encode(item)?);
    ensure!(
        bytes.len() + 4 <= width && width <= LIMIT,
        "message exceeds relay frame"
    );
    let mut frame = Vec::with_capacity(width);
    frame.extend(u32::try_from(bytes.len())?.to_le_bytes());
    frame.extend_from_slice(&bytes);
    frame.resize(width, 0);
    Ok(frame)
}

pub fn unpack<T: DeserializeOwned>(bytes: impl AsRef<[u8]>) -> Result<T> {
    ensure!(bytes.as_ref().len() <= LIMIT, "oversized relay frame");
    let (n, rest) = bytes
        .as_ref()
        .split_first_chunk::<4>()
        .context("missing frame length")?;
    let (body, padding) = rest
        .split_at_checked(u32::from_le_bytes(*n) as usize)
        .context("short frame")?;
    ensure!(padding.iter().all(|&b| b == 0), "unexpected relay padding");
    decode(body)
}

#[test]
fn relay_frame_preserves_exact_objects_and_rejects_nonzero_padding() -> Result<()> {
    let mut frame = packet(&[7u8, 8, 9], 8)?;
    assert_eq!(frame, [3, 0, 0, 0, 7, 8, 9, 0]);
    assert_eq!(unpack::<[u8; 3]>(&frame)?, [7, 8, 9]);
    assert!(unpack::<[u8; 2]>(&frame).is_err());
    assert!(unpack::<[u8; 3]>(&frame[..6]).is_err());
    frame[7] = 1;
    assert!(unpack::<[u8; 3]>(&frame).is_err());
    assert!(packet(&[7u8, 8, 9], 6).is_err());
    assert!(packet(&(), LIMIT + 1).is_err());
    Ok(())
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
    serve_frames(|bytes| dispatch(decode(bytes)?))
}

/// An inherited control pipe with the same size and EOF rules for callers
/// that define their own typed encoding at the application boundary.
pub fn serve_frames(mut dispatch: impl FnMut(&[u8]) -> Result<Vec<u8>>) -> Result<()> {
    let mut requests = io::stdin().lock();
    let mut responses = io::stdout().lock();
    while let Some(bytes) = read(&mut requests)? {
        let reply = dispatch(&bytes)?;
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
