# bitcoin l1 for javascript

the [entry point](index.js) binds an initialized wasm-bindgen module. importing it opens no wallet, starts no process and makes no network request. the package has no default explorer. the host chooses a provider and keeps its authentication local.

## offline use

follow [the javascript build instructions](../README.md#javascript) to generate `l1/pkg/glyphteck_bitcoin.js`. from `l1`, run `node examples/disposable.mjs` to derive a regtest taproot address without using a node or a remote service. the example discards its keys on exit. never fund it.

```js
import wasm from './pkg/glyphteck_bitcoin.js';
import { createBitcoinL1 } from './js/index.js';

const sdk = createBitcoinL1(wasm);
const transaction = `0100000001${'00'.repeat(32)}ffffffff020101ffffffff010000000000000000036a01ff00000000`;
const { data } = sdk.extractBitcoinData({ transaction });
console.log(data[0].protocol); // op_return
```

the package entry point is `@glyphteck/bitcoin-l1`. the javascript package ships the host code. supply bindings built from the matching rust version. a browser can initialize a web-target wasm module and pass its namespace to the same factory. the browser entry point has no node imports.

an embedded wallet can set its [application label](../README.md) with `createBitcoinL1(wasm, { application: 'example' })`. use the same label in every process that opens the store or signs an inscription. changing it can make existing records and pending reveals inaccessible.

## connect to bitcoin core

for local RPC, configure an unpruned, synced node with the transaction index, basic block filter index, descriptor activity RPCs and a chain containing block one. keep the cookie path absolute. only send credentials to your own trusted RPC endpoint.

```js
import { createNodeBitcoinProviders, decodeBitcoinContent } from './js/node.js';

const providers = createNodeBitcoinProviders({
    REGTEST: {
        type: 'core-rpc',
        url: 'http://127.0.0.1:18443/',
        cookieFile: '/absolute/path/to/regtest/.cookie',
    },
});
const chain = sdk.createBitcoinChain({ network: 'REGTEST', providers });
try {
    const identity = await chain.identity();
    const tip = await chain.checkpoint();
    console.log(identity.network, tip.height);
} finally {
    chain.close();
}

const reader = sdk.createBitcoinDataReader({ providers, decodeBitcoinContent });
try {
    const block = await reader.read({ network: 'REGTEST', height: 1 });
    console.log(block.chain.genesisHash);
} finally {
    reader.close();
}
```

the supported direct wallet networks are `MAINNET` and `REGTEST`. a configured core provider never switches to a public explorer after a failure. for an explorer, pass `esplora: network => endpoint` to `createBitcoinL1` and supply the matching recursive ord index through `ord: network => ordEndpoint`. use `ordUrl` on the individual core provider for its index. observers can learn the addresses and outputs they serve. an unclassified output remains ineligible for ordinary spending.

## durable wallets

use the same application label on every device. `createBitcoinL1(wasm)` uses the standalone label `glyphteck`. if an integration sets `createBitcoinL1(wasm, { application })`, preserve that exact string with the backup. it determines the storage locator and pending inscription keys. bip86 addresses alone cannot identify the right label.

the [storage example](../tests/javascript.mjs) opens a disposable wallet, writes its encrypted manifest, closes the session and reopens it. for real storage, back up the complete ciphertext store along with a dedicated random 32-byte master key and stable namespace. the key alone cannot recreate wallet entropy. authorize reads and mutations at your backend, protect against rollback and keep the master key local.

```js
const store = sdk.createBitcoinStore({ masterSeed, uid, objects });
const owner = sdk.createBitcoinWallets({ uid, store, providers });
const wallet = sdk.createBitcoinWalletActions(run => run(owner, 'REGTEST'));
try {
    const created = await wallet.createWallet({ name: 'demo' });
    const balances = await wallet.balance({ walletId: created.id });
} finally {
    await owner.close();
    store.close();
}
```

the `objects` port takes opaque references with `id`, `readKey` and `writeKey`. keep capability keys private.

- `read(reference)` returns `{ bytes: Uint8Array, version: string }` or `null` for an absent object. throw for unavailable storage.
- `write(reference, bytes, version)` creates only if absent when version is `null`. otherwise match the exact version atomically. issue a fresh nonempty version for each successful write.
- `remove(reference, version)` deletes only the matching version. reject definite version conflicts on writes and removals with `error.code = 'OBJECT_CONFLICT'`. other errors trigger the wallet's uncertain-outcome handling.

use `wallets()` to reopen existing wallets. `address` reserves a receive index. `utxos`, `balance` and `inscriptions` read chain state. `preparePayment`, `prepareInscriptionTransfer` and `preparePublication` create reviews. after explicit approval pass that same review to `sendPayment`, `sendInscriptionTransfer` or `publish`. inspect `operation(id)` after interruption and use `resume(id)` for a signed operation. see the [wallet lifecycle](../WALLET.md#send-and-recover).

## escrow host

for a single disconnected REGTEST agreement, supply a stable application label and the following host functions to `createBitcoinWallets`. an identity service cannot spend the deposit.

- `escrowChat(chatId)` reads current authenticated membership and returns `{ chatId, selfChatPK, members: [{ chatPK, chatSigningPK }] }`. require canonical 32-byte lowercase hex identities and signing pins. reject a stale account, pending invitation or unavailable roster.
- `signEscrowProof(commitment)` attests the current member's participant record, consent or funding reference. return a lowercase hex proof. allow only the three scoped application domains. `verifyEscrowProof(pin, proof, commitment)` checks the exact bytes against the authenticated pin locally and returns a boolean. keep signing secrets inside the host. never trust a pin selected by an incoming packet.

each nonpayer calls `escrowParticipant` for a fresh key. the payer calls `offerEscrow` with a named payee and optionally an arbiter. `acceptEscrow` returns each signer's consent. the payer supplies all consents and explicit ordinary inputs to `prepareEscrowFunding` and approves the unchanged review through `fundEscrow`. `escrow({ escrowId })` returns a signed funding reference that others import with `escrow({ escrowId, funding })`.

`prepareEscrowSettlement` reviews a release, refund or timeout. `approveEscrowSettlement` issues an irrevocable signature. `settleEscrow` combines the local signature and one other signature, or only the payer's for timeout. the cooperative threshold is two, including when an arbiter is present. the block height opens payer recovery without invalidating existing cooperative signatures. the wallet checks payouts and fees. the script cannot enforce the parties' private service conditions.

the wallet and account both sign consent and the payer's funding reference. the reference and signed deposit become durable together before relay. preserve the encrypted store for `escrows({})` and post-chat recovery. inspect deposit operations before resuming signed funding. retry verifies retained proofs with the earlier pins and needs no new account signature or chat lookup. after an interrupted settlement, invoke the same action with the same agreement id to recover the retained bytes. wait for a verified, confirmed spend. distinct deposits cannot provide atomic pooled settlement.

## additional hosts

- [store](store.js) exposes `createBitcoinStore(bindings, options, maxObjectBytes, application)` for hosts that unlock the encrypted store separately from the rest of the wallet.
- [node](node.js) exports RPC cookie handling, bounded content decoding and publication file reads. `readBitcoinVault` explicitly invokes the separate regtest reader on a local history path. see the [experimental boundaries](../../BOUNDARIES.md).

use the node subpath for operating system access. after generating bindings, run `node --test tests/javascript.mjs tests/vault.mjs` for the javascript checks.
