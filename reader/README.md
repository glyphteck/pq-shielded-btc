# verify a public bitcoin history

the [stock reader](src/lib.rs) submits the recorded blocks to a temporary, disconnected bitcoin core node. the payment library reconstructs the witness transcript and checks its proofs and payouts. the [l1 block reader](../l1/src/bitcoin_vault.rs) independently reconciles the block hash, spends and public data outputs. the report describes public backing and payouts. it confers no authority to spend.

for a single payment, use the [checkpointed light client](../INDEX.md#verify-a-shielded-round-without-proving). it checks transaction and witness inclusion against an independently chosen bitcoin checkpoint. it does not validate the complete chain.

from the repository root, put a trusted `bitcoind` on the path. the [included node](../BITCOIN.md) runs ordinary bitcoin rules. no wallet keys or remote endpoint are required.

```sh
cargo run --manifest-path reader/Cargo.toml --locked --release -p glyphteck-bitcoin-reader -- fixtures/regtest.json
```

compare with [the receipt](../RECEIPT.md). to use the same reader in node, place the executable on a trusted path. both the reader and `bitcoind` must be on the path for the node.js example. adjust the executable directory below if your cargo configuration overrides it.

```sh
cargo build --manifest-path reader/Cargo.toml --locked --release -p glyphteck-bitcoin-reader
export PATH="${CARGO_TARGET_DIR:-$PWD/reader/target}/release:$PATH"
node --input-type=module -e '
  import { resolve } from "node:path";
  import { readBitcoinVault } from "./l1/js/node.js";
  console.log(await readBitcoinVault(resolve("fixtures/regtest.json")));
'
```

the node entry point accepts one absolute file path. it starts the stock verifier only when requested, with no wasm, signing, node configuration or account argument. supply only trusted public files.

## modified consensus experiment

the distinct [research reader](research/src/main.rs) needs the [research build](../research/README.md#run-the-optional-build). run `python3 research/run.py node` from the repository root and add the directory containing the printed `glyphteck-proof-regtestd` binary to your path. it checks a different fixture with different node rules. use it only on disconnected regtest.

```sh
cargo run --manifest-path reader/Cargo.toml --locked --release -p glyphteck-research-reader -- research/fixtures/funded-regtest.json
```
