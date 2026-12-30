# bitcoin layer one

use the wallet as a [rust library](WALLET.md) or from [javascript](js/README.md). both use the same rust transaction, signing and recovery code. no account service, hosted endpoint, other application, proof system or node is required for local work.

**use disposable keys and regtest for evaluation.** the wallet understands mainnet data and can sign mainnet transactions. the code is unaudited. the [shielded experiments](../BOUNDARIES.md) are confined to disconnected regtest.

## choose a starting point

| task | entry point |
| --- | --- |
| create a wallet, review a payment, reopen and recover the result offline | [rust example](examples/payment.rs) |
| derive a disposable taproot address | [node example](examples/disposable.mjs) |
| read a raw transaction, block or inscription | [rust parser](src/bitcoin_data.rs) and [javascript examples](js/README.md) |
| review a private regtest invoice without a wallet or node | [offline invoice review](#review-an-invoice-offline) |
| connect a node with local cookie authentication | [node profile](../BITCOIN.md#connect-a-node) and [javascript providers](js/README.md#connect-to-bitcoin-core) |
| verify a public shielded history | [disconnected reader](../reader/README.md) |

the direct wallet uses bip86 account zero with separate receive and change branches. its own inputs are taproot, with ordinary payments to p2pkh, p2sh, p2wpkh, p2wsh and p2tr outputs. the wallet supports `MAINNET` and `REGTEST`. the [full node](../BITCOIN.md) also provides bitcoin core's wallet tools, descriptors and rpc interface. node support for a feature does not imply a high-level wallet method for it.

a host that needs chain state must choose a provider. a local indexed core node checks its own chain. a remote explorer sees requests and can omit or misrepresent data. confirm network selection and the provider's trust boundary before using either. the host provides durable conditional storage and a secret wrapping key. losing either can prevent recovery. keep account identifiers, application labels, encryption namespaces and object versions stable across restarts.

the standalone application label is `glyphteck`. use `glyphteck_bitcoin::DEFAULT_APPLICATION` in rust or omit `application` in javascript. a custom label changes where the store finds objects and how the wallet derives inscription reveal keys. it leaves ordinary bip86 paths unchanged. record the label alongside the backup. use separate secret keys for separate trust domains.

wallet operations separate preparation from authorization. present the saved terms for review, then approve that exact operation. after an uncertain relay, resume the saved operation instead of constructing another payment. preserve the journal and encrypted file data through confirmation and any reorg. inscription-aware spending also requires a complete index of the assets at risk.

## rust

from the repository root, run the offline example with `cargo run --manifest-path l1/Cargo.toml --locked --example payment`. for a local consumer beside this checkout, declare the library in its Cargo.toml.

```toml
[dependencies]
glyphteck-bitcoin = { path = "../pq-shielded-btc/l1" }
```

the synchronous host implements the [chain](src/wallet/chain.rs) and [storage](src/wallet/storage.rs) traits. asynchronous hosts can drive the same [session](src/wallet.rs) one typed effect at a time, including through the [esplora adapter](src/wallet/esplora.rs). the [native guide](WALLET.md) describes durability, network binding, payment scope and recovery.

## javascript

from the repository root, install the wasm target and the cli version matching [the lockfile](Cargo.lock). these commands assume cargo's default target directory.

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.128
# macos needs an archiver that indexes wasm objects for libsecp256k1.
if [ "$(uname -s)" = Darwin ]; then
  rustup component add llvm-tools-preview
  export AR_wasm32_unknown_unknown="$(rustc --print target-libdir)/../bin/llvm-ar"
fi
cargo build --manifest-path l1/Cargo.toml --locked --release --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir l1/pkg --out-name glyphteck_bitcoin \
  l1/target/wasm32-unknown-unknown/release/glyphteck_bitcoin.wasm
node l1/examples/disposable.mjs
```

for development, omit `--release` and use the wasm under `debug/`. a browser host can generate a separate `--target web` package and initialize it before passing its namespace to `createBitcoinL1`. a host with an existing wasm build can link the rust library and pass its initialized bindings directly. [javascript guide](js/README.md)

## review an invoice offline

the [stock participant](../INVOICE.md) and the [portable reader](src/bitcoin_invoice.rs) share one [wire format and amount policy](invoice/src/lib.rs). keep the original message confidential. the hex contains the ordered payments and destination. authenticate its sender and bind the expected issuer and invoice id to that exact message before review.

use `glyphteck_bitcoin::bitcoin_invoice::review(&request)` with a typed `Request` in rust. in javascript call `bitcoinInventoryRule('shieldedInvoice', request)` on the object returned by `createBitcoinL1`. the json object has exactly four string fields.

| field | value |
| --- | --- |
| `network` | `REGTEST` |
| `issuer` | compressed channel public key, 66 lowercase hex characters |
| `invoiceId` | authenticated invoice digest, 64 lowercase hex characters |
| `invoice` | canonical postcard bytes in lowercase hex, at most 4,096 bytes before encoding |

the result contains `network`, `issuer`, `invoiceId`, ordered `paymentsSats`, `totalSats` and the complete `payoutScript` in hex. [generate a disposable request and expected result](../INVOICE.md#check-the-two-roles) with the stock writer.

the reader checks the digest, issuer, delivery key encoding, payment limits and collection minimum. it cannot establish who controls a key, whether a channel is funded, whether a payment arrived or whether an exit is still available. review has no access to account state and authorizes nothing.

## single-deposit escrow

the [javascript wallet](js/README.md#escrow-host) can bind a REGTEST agreement to authenticated participants. [rust](src/bitcoin_escrow/mod.rs) owns script construction, consent, exact reviewed spends, verification and recovery. the plain native wallet can inspect deposit operations. escrow recovery requires a host that can verify retained account proofs locally.

## checks

```sh
cargo test --locked --manifest-path l1/Cargo.toml --workspace
node --test l1/tests/*.mjs
```

the node checks require the matching nodejs bindings. [the fork checks](../BITCOIN.md) exercise a real isolated daemon. these checks use no personal data, live payments or mainnet funding.
