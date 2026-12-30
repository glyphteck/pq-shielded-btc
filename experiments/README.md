# bitcoin protocol comparisons

these isolated studies have their own [cargo workspace](Cargo.toml). the comparison client depends on the [l1 library](../l1/README.md) and [regtest harness](../regtest/). ordinary wallet builds, [core](../BITCOIN.md) and the [stock round](../REPRODUCING.md) do not require these studies. use disposable data and a trusted local executable for each experiment. never fund these addresses.

## two classical controls on stock bitcoin

the [comparison](src/transfer/classical.rs) uses [77ph's own libraries](https://github.com/77ph/shielded-bitcoin/tree/d09a56c25adf96513f58e83c53472b8f7262ac2b) in this separate workspace. choose either Halo 2 or Groth16. within a family, send the exact same mints and encrypted transfers over `OP_RETURN` and a taproot commitment and reveal. a fresh upstream indexer replays the result. [costs and assumptions](../COMPARISON.md)

**these are classical development protocols.** the operator controls the bitcoin backing. the Groth16 setup uses a published test seed and offers no soundness assurance. use it only to compare encoding costs and compatibility. an accepted transfer cannot compel a payout.

**fresh generation.** put stock `bitcoind` on the path. the two classical recordings are generated separately from the bundled stock payments. run from the repository root with unused output names. each `create` builds new proofs and checks both histories before saving them.

```sh
mkdir -p target
cargo run --release --locked --manifest-path experiments/Cargo.toml --example classical -- create halo2 8 target/halo2-round.json
cargo run --release --locked --manifest-path experiments/Cargo.toml --example classical -- create groth16 8 target/groth16-round.json
```

**replay an existing recording.** keep the family and payment count used to create the file. replay uses the existing proof bytes. compare mint fees and transfer fees separately.

```sh
cargo run --release --locked --manifest-path experiments/Cargo.toml --example classical -- replay halo2 8 target/halo2-round.json
cargo run --release --locked --manifest-path experiments/Cargo.toml --example classical -- replay groth16 8 target/groth16-round.json
```

## verify someone else's public signet payment

the [signet example](examples/signet.rs) reads a local development profile, complete binary blocks named by height and an independently supplied checkpoint. it checks header linkage, proof of work against the declared target, transaction and witness commitments and the upstream payment rules. a trusted bitcoin node must establish the correct branch and signet consensus. no keys or payment addresses are submitted.

**the second command downloads public blocks.** for an offline check of the recorded transaction alone, use the [inclusion receipt](../INDEX.md#read-a-public-signet-transaction).

```sh
cargo build --release --locked --manifest-path experiments/Cargo.toml --example signet
python3 -B tests/signet_history.py --binary "${CARGO_TARGET_DIR:-experiments/target}/release/examples/signet"
```

the [opt-in network test](../tests/signet_history.py) fetches four public signet blocks from mempool.space, starting at the [profile's activation](fixtures/signet-dev-3.json) and ending at height 335323. use `--source core` with an existing local signet node or `--socks5-port` with a local proxy for remote reads. the script pins the profile, block hashes and full block digests. it expects [77ph's public mint and transfer](https://github.com/77ph/shielded-bitcoin/tree/f35d6be559f6b3472553459113b7617c82079b4c#see-it-work) and requires a clean rejection after a block body changes. the [smaller offline sample](../INDEX.md#read-a-public-signet-transaction) checks only inclusion of the transfer.

this checks a fixed historical interval on one vault script. the [upstream release notes](https://github.com/77ph/shielded-bitcoin/blob/1972d1a55cc0b44ea6c8e69d1525af64de65319b/docs/releases/next.md) describe a change to the rules for accepting a deposit after a key handoff. the [deployment profile](https://github.com/77ph/shielded-bitcoin/blob/1972d1a55cc0b44ea6c8e69d1525af64de65319b/deployments/signet-dev-3.json) still has the same fields and values. matching the profile alone cannot establish that two versions will follow the same payments after a handoff. this comparison does not cover that transition.

## earlier hashcover and pool studies

the [transfer experiment](src/transfer.rs) creates three disposable depositors, publishes shielded transfers and demonstrates a vault payout to a taproot address. its development vault signer can withhold payouts. the publication signature alone cannot enforce the private ledger. replay reads the deployment and block bytes on a new node.

place a build of [bitcoin hashcover at the pinned revision](https://github.com/bitcoin-hashcover/bitcoin/tree/4c336d64cf471d601f71f3a977fc706adaaaac28) on the path as `bitcoind`. from the repository root, choose a new output file.

```sh
mkdir -p target/experiments
cargo run --manifest-path experiments/Cargo.toml --locked --release -- create target/experiments/blocks.json
cargo run --manifest-path experiments/Cargo.toml --locked --release -- replay target/experiments/blocks.json
```

the [pool comparison](pool/src/lib.rs) uses note commitments, encrypted memos and backup recovery. the standalone hashcover study uses its own protocol labels for commitments, memos and recovery. start with fresh test data. a recording made with different labels cannot be replayed here. the [public round](../RECEIPT.md) uses a separate format.

| commands | node and verification boundary |
| --- | --- |
| `pool-create`, `pool-replay`, `sha256-pool-create`, `sha256-pool-replay` | use the [pool patch](pool/hashcover.patch) on the pinned hashcover revision, installed as `glyphteck-pool-regtestd`, alongside the ordinary hashcover executable for comparison |
| `carrier-create`, `carrier-replay`, `sha256-carrier-create`, `sha256-carrier-replay` | use ordinary `bitcoind` with the [taproot witness carrier](src/pool/carrier.rs). wallets check the published ledger rules |

substitute the command and a fresh file name in the example above. these earlier checks run on temporary, disconnected nodes. a successful replay is evidence only for its selected experiment and node.
