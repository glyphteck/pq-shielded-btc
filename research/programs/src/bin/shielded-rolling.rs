#![no_main]
#![no_std]
extern crate alloc;

#[path = "../rolling.rs"]
mod rolling;
use risc0_zkvm::{Digest, guest::env};

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut len = [0u32];
    env::read_slice(&mut len);
    let mut bytes = alloc::vec![0u8; len[0] as usize];
    env::read_slice(&mut bytes);
    let request = borsh::from_slice::<rolling::Request>(&bytes).expect("rolling request");
    match request.check().expect("rolling payment rules") {
        rolling::Approval::Compose(program, journal) => {
            env::verify(Digest::from_bytes(program), &journal).expect("note authorization");
        }
        // Use the same two-segment minimum as the original pool guest.
        rolling::Approval::Direct => while env::cycle_count() < (1 << 17) {},
    }
    env::commit_slice(&request.spend.journal());
}
