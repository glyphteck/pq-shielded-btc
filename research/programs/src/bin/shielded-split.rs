#![no_main]
#![no_std]
risc0_zkvm::guest::entry!(main);

fn main() {
    glyphteck_programs::run::<glyphteck_payments::split::Split>();
}
