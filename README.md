# pq shielded btc

can a wallet receive a private bitcoin payment, spend it again and later collect the result without a custodian? this rust proof of concept lets you replay both sides of that question on bitcoin regtest.

- **no soft fork** · four funders make eight private transfers in two rounds. one bitcoin transaction pays six equal withdrawals. everyone must cooperate until settlement. after confirmation each owner can spend independently.
- **optional bitcoin core research build** · a shared pool accepts a proof of each payment. an offline recipient can return and request a withdrawal without getting the senders back online. personal coins use P2MR and SHRINCS.

**test coins only.** bitcoin inputs, final payouts and timing are public. stock spending still uses ECDSA. neither experiment establishes anonymity or end-to-end post-quantum security. [what an observer sees](BOUNDARIES.md#what-an-observer-sees) · [recent research](RESEARCH.md) · [what would need to change in bitcoin](CONSENSUS.md)

## replay the public round

use [rust with cargo](https://rustup.rs/), a C compiler and an unmodified [bitcoin core](https://bitcoincore.org/en/download/) `bitcoind` on your path. the reference run used rust 1.98.1 and bitcoin core 32.1. from the repository root, run

```sh
cargo run --release --locked -- replay fixtures/regtest.json
```

cargo fetches dependencies on first use. replay starts a temporary, disconnected node, submits the public blocks and checks the payments and proofs. you need no wallet, real funds, signing tools or custom node. on a small machine, set `CARGO_BUILD_JOBS=2` and `RAYON_NUM_THREADS=2` to limit parallel work.

look for **138 blocks, 33 spends, 22 data outputs and zero outstanding note sats**. compare the [receipt](RECEIPT.md) for the tip, fees and note root. without a node you can [check the accounting](CONTRIBUTING.md#local-checks) directly from the fixture.

**cost of this round.** publishing the proofs and settling the withdrawals cost 3,201,452 test sats at a quoted 2 sats/vB, including the publisher payment. that is 17.79% of the 18,000,000 sats in principal. [the receipt](RECEIPT.md#what-bitcoin-confirmed) also accounts for funding, cancellation and collection. the price is dominated by the 1,568,000 bytes published for independent recovery.

## what does a payment reveal?

suppose alice receives a note from bob. she spends part of that note to carol and keeps the rest as change. the first two payments have no individual bitcoin outputs. the wallets verify the proofs and recover their own payments from encrypted messages.

```mermaid
flowchart LR
    a["4 deposits × 4.5M sats"] --> b["4 private payments"]
    b --> c["4 payments spending incoming notes"]
    c --> d["6 claims combining 2 notes each"]
    d --> e["1 joint bitcoin transaction"]
    e --> f["6 public outputs × 3M sats"]
```

the fixture has four wallets that both pay and receive, plus two that only receive. the [wallets](src/payments.rs) choose the intermediate values privately. the example fixes which roles can trade and everyone's final balance. knowing that plan tells you each funder's net outflow. the [comparison test](src/settlement/private_payments.rs) changes both the recipients and amounts and compares the resulting withdrawal instructions. it tests accounting. it cannot establish that observers learn nothing else.

**the notes are conditional until the joint transaction confirms.** a funder can stop the round even after the others have paid publication fees. a proof alone cannot release bitcoin on stock core. see [who can spend at each step](BOUNDARIES.md#bitcoin-ownership).

## two ways to settle

| question | stock bitcoin core | [optional research build](research/README.md) |
| --- | --- | --- |
| who controls the bitcoin? | separate funders until the joint payout | a program controls the shared state |
| who verifies the private transfers? | participating wallets and the public reader | the modified node verifies a transaction-bound STARK |
| what protects personal outputs? | one-time [PQSB](BOUNDARIES.md#cryptographic-scope) scripts in P2WSH, including ECDSA | P2MR with Hashstone and stateless SHRINCS |
| what must stay available? | all four signers through settlement | current pool state, wallet recovery data, prover and fees |
| what did it cost? | [funding, publication and payout](RECEIPT.md) | [deposits, transfers and exits](research/README.md#recorded-round) |

the two workloads have different rules, payment counts and exit guarantees. [compare their scope](CONSENSUS.md) before comparing fees. all participants run on one machine. replay checks public facts. creating a fresh round also checks private delivery, recovery and spending.

## use the reader in another wallet

the [rust example](examples/receipt.rs) exports a verified public receipt. the JSON includes settlement costs, six withdrawal outpoints and a SHA-256 digest for every data output. node progress goes to stderr.

```sh
cargo run --release --locked --example receipt -- fixtures/regtest.json > receipt.json
```

to use the reader in another rust project, add the release as a dependency. the library returns the [confirmed amounts and original bytes](src/chain.rs) after stopping its temporary node.

```toml
[dependencies]
pq-shielded-btc = { git = "https://github.com/glyphteck/pq-shielded-btc", tag = "v0.1.0" }
```

```rust
use pq_shielded_btc::StockRound;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = std::env::args_os().nth(1).expect("provide a public round file");
    let receipt = StockRound::read(file)?.replay()?;
    let round = receipt.settlement;
    println!("{} transfers, {} withdrawals, {} miner sats",
             round.transfers, round.payouts.len(), round.miner_sats);
    Ok(())
}
```

pass the path to [the public round](fixtures/regtest.json) as the first argument and [compare the records](REPRODUCING.md#compare-a-receipt) with your own bitcoin reader. keep your wallet accounts and private keys separate.

## measure private delivery

```sh
cargo run --release --locked -- privacy
cargo run --release --locked -p glyphteck-delivery --example recovery
```

the first command starts three loopback relays and groups of up to 128 local wallet clients. each client registers four destinations, sends one encrypted payment message to a different client and finds its own message by scanning every delivery. no bitcoin node or signing tools are needed. [what this measures](BOUNDARIES.md#what-the-transport-measures) explains why the client count cannot be read as an anonymity set. the second command exercises the [one-time decision store](BOUNDARIES.md#backup-requirements) across process exits and snapshot recovery.

## create a fresh round

creation also needs python 3.12 or later, git, a unix shell and a C++17 compiler available as `g++`. the reference run used apple silicon with the xcode command line tools. `prepare.py` downloads a pinned [PQSB implementation](https://github.com/EspressoSystems/PQSB/blob/3580b122962cca4089b92ae11cbd0ab1791682c5/README.md), checks the archive digest, extracts the signing modules, applies the [joint signing patch](joint-sighash.patch) and builds the signer under `target/`. see [reproduction notes](REPRODUCING.md) for the exact pins.

```sh
python3 prepare.py
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --release --locked -- create ./my-round.json
```

allow hours for creation. choose an unused filename. most of the time can go into one-time bitcoin signing. a single deposit may take minutes or longer. the runner reports each completed signer call and which public step is waiting. all five deposits are signed before the first one is submitted. the [four wallets](src/joint.rs) need a common transaction draft. a log entry like `1/4 ready` means the first wallet could use the draft and the next could not. the wallets try again without releasing a payout signature. the elapsed time covers all drafts so far. replay skips this work.

the runner checks standard mempool admission before mining each spend, restarts wallets and exercises chain reorganizations. it replays the completed chain on another empty node before writing the file.

**if interrupted, repeat the same command with the same output path.** both experiments keep disposable wallet records and local unlock files under `~/.local/state/glyphteck-shielded-bitcoin/` until successful completion. the same computer account can access every participant. keep this directory private. [how recovery works](BOUNDARIES.md#backup-requirements) explains the limits.

## optional research build

the first command checks [published signature vectors](RESEARCH.md#signature-compatibility) in rust and C++ with python 3.12+, cargo, git and a C++20 compiler. the second reads [current and archived SHRINCSnet blocks](research/README.md#shrincsnet-interoperability). neither needs a signet wallet. the third builds [a bitcoin core research node with Hashstone and a proof rule](research/README.md#run-the-optional-build) and replays a shared pool and a separate two-claim payment on disconnected regtest.

```sh
python3 research/run.py vectors
python3 research/run.py shrincsnet
python3 research/run.py replay research/fixtures/funded-regtest.json
```

## inspect the implementation

- [payment instructions](src/payments.rs), [batch and withdrawal rules](src/clearing.rs) and the [wire format](REPRODUCING.md#read-the-blocks-independently)
- [wallet processes](src/participant.rs), [joint signing](src/joint.rs), [wallet](src/wallet.rs), [delivery](delivery/src/lib.rs) and [one-time bitcoin keys](src/pqsb.rs)
- [local proofs and aggregation](src/agg.rs), [single spends](src/single.rs) and the [shared note tree](src/sha256_hash.rs)
- [settlement plans](src/settlement.rs), [proof verification](src/ledger.rs) and [public accounting](src/chain.rs)
- [encrypted recovery](delivery/src/recovery.rs), [batch transport](delivery/src/mix.rs), [round creation](src/carrier.rs) and the [local node](regtest/src/lib.rs)
- [personal coins](research/src/p2mr.rs), [transaction proof verifier](research/verifier/src/lib.rs), [pool](research/payments/src/pool.rs), [split payment](research/payments/src/split.rs) and [research round](research/src/funded.rs)

## contribute and reuse

start by [reproducing the receipt](CONTRIBUTING.md#reproduce-a-result), checking the numbers with an independent block reader or making the setup easier on another platform. [contributions](CONTRIBUTING.md) are welcome. please [report security concerns privately](SECURITY.md).

the project is available under the [Apache License 2.0](LICENSE). you can use, modify and redistribute the code, including in commercial projects, under those terms. see the [notices](NOTICE) and retain the applicable license and attribution when redistributing.

## credits

the experiments build on [bitcoin core](https://github.com/bitcoin/bitcoin), [Hashstone](https://github.com/bitcoin-hashstone/bitcoin), [SHRINCSnet](https://shrincsnet.com/) and its [BDK wallet](https://github.com/shrincsnet/bdk-dev), [AppliedPQC's SHRINCS implementation](https://github.com/AppliedPQC/shrincs-rs), [shielded bitcoin research](https://github.com/77ph/shielded-bitcoin), [PQSB](https://github.com/EspressoSystems/PQSB), [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin), [RISC Zero](https://github.com/risc0/risc0/releases/tag/v3.2.0), [Plonky3](https://github.com/Plonky3/Plonky3) and [Plonky3 recursion](https://github.com/Plonky3/Plonky3-recursion). see the [stock lockfile](Cargo.lock) and [research lockfile](research/Cargo.lock) for pinned rust dependencies.

dependencies retain their own licenses. the separately fetched PQSB implementation is subject to its [upstream license scope](https://github.com/EspressoSystems/PQSB/blob/3580b122962cca4089b92ae11cbd0ab1791682c5/LICENSE).
