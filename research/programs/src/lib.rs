#![no_std]
extern crate alloc;

use alloc::vec;
use glyphteck_payments::{Payment, Request};
use risc0_zkvm::guest::env;

pub fn run<S: Payment>() {
    let mut len = [0u32];
    env::read_slice(&mut len);
    let mut bytes = vec![0u8; len[0] as usize];
    env::read_slice(&mut bytes);
    let req = borsh::from_slice::<Request<S>>(&bytes).expect("payment request");
    req.check().expect("payment rules");
    env::commit_slice(&req.ctx.journal());
    // The local producer uses 2^17-cycle segments. Request at least two so
    // even a short payment ends in the same recursion join as a long one.
    // cycle_count is a host hint only. The node enforces the actual join.
    // The syscall is the work. A CPU spin hint would emit a PAUSE
    // instruction outside this guest's supported RV32IM instructions.
    while env::cycle_count() < (1 << 17) {}
}
