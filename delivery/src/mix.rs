//! Disconnected, fixed-size batch delivery. Each hop runs in its own process,
//! retains only that hop's ML-KEM key, and shuffles a complete authenticated
//! batch before forwarding. All sockets, including the exit, are loopback.
use super::{
    ColdEncapKey, MAC, MLKEM768_CT_LEN, NONCE, cold_decap_key_from_seed, decapsulate, encapsulate,
    open, seal_bytes,
};
use super::{PUBLIC_KEY_BYTES, parse_public_key, public_key};
use anyhow::{Context, Result, ensure};
use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    env,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub const TRANSACTION_WIDTH: usize = 400_004;
const HOPS: usize = 3;
pub(crate) const fn ingress(width: usize) -> usize {
    width + HOPS * OVERHEAD
}
const OVERHEAD: usize = MLKEM768_CT_LEN + NONCE + MAC;
const TIMEOUT: Duration = Duration::from_secs(90);
const HOP: &str = "__local-payment-hop";

#[derive(Clone)]
struct Batch {
    nonce: [u8; 32],
    count: usize,
    width: usize,
}

fn number(mut reader: impl Read) -> Result<usize> {
    let mut bytes = [0u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes) as usize)
}

/// Check the capacity before starting a group of local processes.
pub fn check_batch(count: usize, width: usize) -> Result<()> {
    ensure!(
        (1..=512).contains(&count) && (1..=TRANSACTION_WIDTH).contains(&width),
        "invalid relay batch dimensions"
    );
    ensure!(
        count * ingress(width) <= 16 * 1024 * 1024,
        "relay batch exceeds 16 MiB"
    );
    Ok(())
}

impl Batch {
    fn check(&self) -> Result<()> {
        check_batch(self.count, self.width)
    }

    fn encode(&self) -> Vec<u8> {
        let mut frame = self.nonce.to_vec();
        frame.extend((self.count as u32).to_le_bytes());
        frame.extend((self.width as u32).to_le_bytes());
        frame
    }

    fn read(mut reader: impl Read) -> Result<Self> {
        let mut nonce = [0; 32];
        reader.read_exact(&mut nonce)?;
        let batch = Self {
            nonce,
            count: number(&mut reader)?,
            width: number(&mut reader)?,
        };
        batch.check()?;
        Ok(batch)
    }

    fn context(&self, depth: usize) -> Vec<u8> {
        let mut value = b"glyphteck/bitcoin/local-batch/v1".to_vec();
        value.extend(self.encode());
        value.push(depth as u8);
        value
    }
}

fn post(port: u16, frame: &[u8]) -> Result<()> {
    let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), TIMEOUT)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(frame)?;
    Ok(())
}

fn hop() -> Result<()> {
    let mut control = io::stdin().lock();
    let batch = Batch::read(&mut control)?;
    let depth = number(&mut control)?;
    let next = u16::try_from(number(&mut control)?)?;
    ensure!((1..=HOPS).contains(&depth) && (depth == 1) == (next == 0));
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *seed);
    let key = cold_decap_key_from_seed(*seed);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let mut reply = io::stdout().lock();
    reply.write_all(&listener.local_addr()?.port().to_le_bytes())?;
    reply.write_all(&public_key(key.encapsulation_key()))?;
    reply.flush()?;
    let deadline = Instant::now() + TIMEOUT;
    let length = batch.width + depth * OVERHEAD;
    let aad = batch.context(depth);
    let mut seen = HashSet::new();
    let mut packets = Vec::with_capacity(batch.count);
    while packets.len() < batch.count {
        ensure!(Instant::now() < deadline, "local delivery timed out");
        let (mut stream, _) = match listener.accept() {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        // macOS passes the listener's nonblocking mode to accepted sockets.
        // Each fixed-size frame has its own bounded blocking read.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        let mut packet = vec![0; length];
        stream.read_exact(&mut packet)?;
        ensure!(seen.insert(Sha256::digest(&packet)), "duplicate packet");
        let (body, k) = decapsulate(&key, &packet).context("short packet")?;
        let plain = open(&k, &aad, body).context("wrong batch or packet")?;
        ensure!(plain.len() + OVERHEAD == length);
        packets.push(plain);
    }
    packets.shuffle(&mut OsRng);
    for packet in packets {
        if next == 0 {
            reply.write_all(&packet)?;
        } else {
            post(next, &packet)?;
        }
    }
    reply.flush()?;
    Ok(())
}

struct Workers(Vec<Child>);

impl Drop for Workers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Only public keys, a local port and the batch description go to senders.
struct Route {
    batch: Batch,
    keys: Vec<ColdEncapKey>,
    port: u16,
}

impl Route {
    fn send(&self, bytes: &[u8]) -> Result<()> {
        ensure!(bytes.len() == self.batch.width);
        let mut packet = Zeroizing::new(bytes.to_vec());
        for (i, ek) in self.keys.iter().enumerate() {
            let (mut wrapped, key) = encapsulate(ek);
            wrapped.extend(seal_bytes(&key, &self.batch.context(i + 1), packet)?);
            packet = Zeroizing::new(wrapped);
        }
        post(self.port, &packet)
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = self.batch.encode();
        data.extend(self.port.to_le_bytes());
        for k in &self.keys {
            data.extend(public_key(k));
        }
        data
    }

    fn read(mut reader: impl Read) -> Result<Self> {
        let batch = Batch::read(&mut reader)?;
        let mut port = [0; 2];
        reader.read_exact(&mut port)?;
        let keys = (0..HOPS)
            .map(|_| read_key(&mut reader))
            .collect::<Result<_>>()?;
        Ok(Self {
            batch,
            keys,
            port: u16::from_le_bytes(port),
        })
    }
}

fn read_key(mut reader: impl Read) -> Result<ColdEncapKey> {
    let mut pk = [0; PUBLIC_KEY_BYTES];
    reader.read_exact(&mut pk)?;
    parse_public_key(&pk)
}

pub struct Mailbox {
    workers: Workers,
    route: Route,
}

impl Mailbox {
    pub fn start(count: usize, width: usize) -> Result<Self> {
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let batch = Batch {
            nonce,
            count,
            width,
        };
        batch.check()?;
        let mut workers = Workers(vec![]);
        let mut keys = vec![];
        let mut port = 0u16;
        for depth in 1..=HOPS {
            let mut init = batch.encode();
            init.extend((depth as u32).to_le_bytes());
            init.extend((port as u32).to_le_bytes());
            workers.0.push(
                Command::new(env::current_exe()?)
                    .arg(HOP)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()?,
            );
            let hop = workers.0.last_mut().context("start local hop")?;
            hop.stdin
                .take()
                .context("relay control")?
                .write_all(&init)?;
            let reply = hop.stdout.as_mut().context("relay reply")?;
            let mut bytes = [0; 2];
            reply.read_exact(&mut bytes)?;
            port = u16::from_le_bytes(bytes);
            keys.push(read_key(reply)?);
        }
        Ok(Self {
            workers,
            route: Route { batch, keys, port },
        })
    }

    pub fn address(&self) -> Vec<u8> {
        self.route.encode()
    }

    pub fn collect(mut self) -> Result<Vec<Vec<u8>>> {
        let batch = &self.route.batch;
        let reply = self.workers.0[0]
            .stdout
            .as_mut()
            .context("no delivery pipe")?;
        let mut result = vec![vec![0; batch.width]; batch.count];
        for slot in &mut result {
            reply.read_exact(slot)?;
        }
        for child in &mut self.workers.0 {
            ensure!(child.wait()?.success(), "delivery process failed");
        }
        Ok(result)
    }
}

pub fn submit(address: &[u8], message: &[u8]) -> Result<()> {
    Route::read(address)?.send(message)
}

pub fn dispatch() -> Result<bool> {
    let mut args = env::args_os().skip(1);
    match (args.next().as_deref().and_then(|a| a.to_str()), args.next()) {
        (Some(HOP), None) => hop()?,
        (Some(super::measurement::CLIENT), None) => super::measurement::client()?,
        (Some("privacy"), None) => super::measurement::measure()?,
        _ => return Ok(false),
    }
    Ok(true)
}
