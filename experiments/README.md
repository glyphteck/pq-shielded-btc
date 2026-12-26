# earlier bitcoin experiments

these isolated regtest studies have their own [cargo workspace](Cargo.toml). they are independent of the ordinary [wallet](../l1/README.md), [core node](../BITCOIN.md) and current [public round](../REPRODUCING.md). use disposable data and a trusted local executable for each experiment. never fund these addresses.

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

substitute the command and a fresh file name in the example above. all checks run on temporary, disconnected nodes. a successful replay is evidence only for its selected experiment and node.
