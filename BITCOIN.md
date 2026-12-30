# bitcoin core and the l1 sdk

[bitcoin/](bitcoin/) is an editable source fork of [bitcoin core 32.1](https://github.com/bitcoin/bitcoin/releases/tag/v32.1). it includes the daemon, cli, wallet, optional gui and upstream tests. the node keeps upstream bitcoin consensus, networks, address formats, relay policy and rpc. the [l1 sdk](l1/) connects over ordinary core rpc. no other application or account is required.

the [stock payment experiment](README.md#replay-the-public-round) can use this daemon on isolated regtest. the [research node](research/README.md) starts from a separate pinned SHRINCSnet source with Hashstone. it has experimental proof rules and a distinct executable restricted to disconnected regtest. ordinary taproot payments do not receive those properties.

for wallet work, start with the [offline payment](l1/WALLET.md#try-a-payment-offline) or [javascript example](l1/js/README.md#offline-use). the [wallet checks](CONTRIBUTING.md#ordinary-bitcoin-checks) run separately from the node build. [escrow](BOUNDARIES.md#l1-wallet-and-escrow) requires a REGTEST account host. keep evaluation disconnected and use disposable keys.

## build the node

install the upstream prerequisites for [macos](bitcoin/doc/build-osx.md), [unix](bitcoin/doc/build-unix.md) or [windows](bitcoin/doc/build-windows.md). from the repository root, build the single-process daemon with the descriptor wallet, [external signer support](bitcoin/doc/external-signer.md) and command-line tools. the standard build below needs no proof system. add `-DWITH_ZMQ=ON` at configure time for [event notifications](bitcoin/doc/zmq.md) if libzmq is installed.

```sh
cmake -S bitcoin -B target/bitcoin -DCMAKE_BUILD_TYPE=Release -DENABLE_WALLET=ON -DENABLE_IPC=OFF \
  -DENABLE_EXTERNAL_SIGNER=ON -DBUILD_TESTS=OFF -DBUILD_WALLET_TOOL=ON -DBUILD_TX=ON -DBUILD_UTIL=ON
cmake --build target/bitcoin --parallel 1 --target bitcoind bitcoin bitcoin-cli bitcoin-wallet bitcoin-tx bitcoin-util
export PATH="$PWD/target/bitcoin/bin:$PATH"
bitcoind -version
```

`bitcoin node` runs the daemon, `bitcoin rpc` calls the rpc client and `bitcoin wallet` runs the offline wallet utility. `bitcoin-tx` manipulates transactions and `bitcoin-util` provides low-level utilities. use `cmake --install target/bitcoin --prefix "$PWD/target/bitcoin-install"` for a local install directory with the binaries, manuals and example profile. keep the external libraries required by your build installed.

this profile builds the runtime tools and omits the upstream unit test executable. run the [interoperability checks](#check-interoperability) explicitly. to work on core itself, configure with `-DBUILD_TESTS=ON` and build `test_bitcoin` as well before installing.

the node builds directly from `bitcoin/` without a nested git repository, sdk or prover. the displayed version includes the core base and the enclosing project's tag or revision. a source archive uses the commit embedded by `git archive` when available and shows `-unk` when revision metadata is absent. the fork keeps the development build warning. the [upstream guides](bitcoin/doc/README.md) cover the gui, tests and other tools.

## connect a node

the [l1 profile](bitcoin/contrib/glyphteck/l1.conf) enables transaction and basic block filter indexes and keeps full block and undo history. a daemon install includes this example under `share/bitcoin/examples/`. installing leaves existing settings alone. the sdk supports mainnet and regtest. use a matching data directory, endpoint and cookie file for the selected chain.

for a separate, disconnected regtest node, start with an empty directory. run the following in the foreground and use a second terminal in the same project directory for the cli.

```sh
mkdir -p target/l1-regtest
target/bitcoin/bin/bitcoind -regtest -networkactive=0 -listen=0 -dbcache=32 -par=1 \
  -datadir="$PWD/target/l1-regtest" -conf="$PWD/bitcoin/contrib/glyphteck/l1.conf"
```

```sh
target/bitcoin/bin/bitcoin-cli -regtest -datadir="$PWD/target/l1-regtest" \
  generatetoaddress 1 bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3xueyj
target/bitcoin/bin/bitcoin-cli -regtest -datadir="$PWD/target/l1-regtest" getindexinfo
```

the sdk pins genesis and block one. the node wallet is optional for discovery. add `-disablewallet` at startup to use only the indexes. keep this directory for as long as the wallet uses this chain. the first reward above goes to the [test framework's unspendable address](bitcoin/test/functional/test_framework/address.py). wait for both indexes to reach the active tip. keep [rpc and its cookie](bitcoin/doc/JSON-RPC-interface.md#security) private.

after generating the [public sdk bindings](l1/README.md#javascript), a node.js module at the project root can read that local chain.

```js
import { resolve } from 'node:path';
import { createBitcoinL1 } from './l1/js/index.js';
import { createNodeBitcoinProviders } from './l1/js/node.js';
import wasm from './l1/pkg/glyphteck_bitcoin.js';

const providers = createNodeBitcoinProviders({
    REGTEST: {
        type: 'core-rpc',
        url: 'http://127.0.0.1:18443',
        cookieFile: resolve('target/l1-regtest/regtest/.cookie'),
    },
});
const chain = createBitcoinL1(wasm).createBitcoinChain({ network: 'REGTEST', providers });
try {
    console.log(await chain.identity(), await chain.checkpoint());
} finally {
    chain.close();
}
```

stop the example node with `target/bitcoin/bin/bitcoin-cli -regtest -datadir="$PWD/target/l1-regtest" stop`. the index profile enables discovery without importing wallet keys into core. ordinary sdk spends also require a synchronized inscription index on that chain through `ordUrl`. without evidence the wallet keeps those outputs classified as unknown.

## check interoperability

start with [the node build](#build-the-node). the manual node in [the connection example](#connect-a-node) can stay stopped. these explicit targets run on temporary disconnected chains. both select the daemon built above. no user wallet, existing node or payment credentials are needed.

use the complete project checkout or source archive for these checks. the targets read sibling sdk and fixture files. generate [the node.js bindings](l1/README.md#javascript) before the l1 check. source archives omit `l1/pkg/`. the stock replay compiles the rust verifier on first use. it can take several minutes. both commands below limit parallel work.

```sh
cmake --build target/bitcoin --parallel 1 --target check-glyphteck-l1
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 cmake --build target/bitcoin --parallel 1 --target check-glyphteck-stock
```

- [l1](bitcoin/contrib/glyphteck/l1.py) needs wallet support, python 3.10+ at configure time, node.js and the sdk bindings. the [sdk](bitcoin/contrib/glyphteck/l1.mjs) derives a taproot address, checks maturity and signs a payment to a new core descriptor wallet. the node checks policy, fees and receipt. the sdk follows the payment through confirmation, removal, reconfirmation and a restart. the recipient signs a [PSBT](bitcoin/doc/psbt.md) and checks acceptance without sending it.
- the signing test selects the first block reward mined on its own empty chain. it also checks rejection of the wrong network and confirms the sdk reports unknown inscription status without an indexer. it exercises the low-level signer. the ordinary wallet’s funding checks still require the index evidence described above.
- [stock](bitcoin/contrib/glyphteck/CMakeLists.txt) uses cargo and the [public receipt](RECEIPT.md) fixture. it validates the published blocks and checks the payments through the [standalone rust reader](reader/README.md) and its independent l1 reconciliation. it creates no new proofs.

## upstream provenance and updates

the initial source import matches all 3,020 blobs and executable modes in the [upstream commit](https://github.com/bitcoin/bitcoin/commit/f0de87f040621468b956f01f526a43a010310501). the [official release archive](https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS) expands two git placeholders. both were restored from the pinned commit before comparing the tree. retain [COPYING](bitcoin/COPYING) and all third-party notices.

| reference | value |
| --- | --- |
| annotated tag | `v32.1` · `94f59fa45ea443882655625f4a647608274453e2` |
| commit | `f0de87f040621468b956f01f526a43a010310501` |
| git tree | `1313745f06073f35509a64c6804dbd24e2835986` |
| `bitcoin-32.1.tar.gz` sha256 | `a5f2f61e32cf7f790641c9ec306a3c88ca7b5a556946956b1f35ffd7e27813f9` |

verify the [release checksums](https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS) against the [detached signatures](https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS.asc) before comparing the archive. follow [bitcoin core’s verification guide](https://bitcoincore.org/en/download/) and confirm signer fingerprints independently.

the project tracks the fork as source in its own git history. to review the committed delta from the repository root, fetch just the pinned tag objects and compare the two trees.

```sh
git fetch --depth=1 --no-tags --no-write-fetch-head https://github.com/bitcoin/bitcoin.git refs/tags/v32.1
git diff --stat 1313745f06073f35509a64c6804dbd24e2835986 HEAD:bitcoin
```

the fork changes the build identity, reporting link and release status, registers the [sdk integration](bitcoin/contrib/glyphteck/) and keeps upstream files visible through three nested ignore lists. follow [project reporting](SECURITY.md) for fork-specific issues.

the [upstream readme](bitcoin/README.md), contribution workflow and release scripts describe the bitcoin core repository. its history and subtree checks assume a standalone git root. use the pinned tree comparison here for this nested source tree. upstream github workflows stay under `bitcoin/.github/`, outside this project's workflow directory.

to refresh the base, fetch the next signed release in the same way and verify its tag with trusted upstream keys. compare that commit's tree with the pinned tree above. use the reviewed upstream diff to update the existing `bitcoin/` directory in place. for example, with the verified new tree hash in `new_tree`, inspect any conflicts before applying the same diff without `--check`.

```sh
old_tree=1313745f06073f35509a64c6804dbd24e2835986
git diff --binary "$old_tree" "$new_tree" | git apply --check --directory=bitcoin -
```

review all remaining differences against the new upstream tree, including path additions, file modes and ignored upstream files. update the pin and run upstream validation and both interoperability targets before a release.
