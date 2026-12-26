// Disposable local example only. Nothing persists after exit. Never fund it.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createBitcoinL1 } from '../js/index.js';
import wasm from '../pkg/glyphteck_bitcoin.js';

const sdk = createBitcoinL1(wasm);
const network = 'REGTEST';
const entropy = randomBytes(16);
let keys;
try {
    keys = await sdk.createBitcoinKeys(entropy, network);
    const wallet = sdk.createBitcoinWallet({ network, keys });
    assert.match(wallet.address().address, /^bcrt1p/u);
    console.log('derived a regtest taproot address offline');
} finally {
    entropy.fill(0);
    keys?.close();
}
