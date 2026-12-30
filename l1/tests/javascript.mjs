import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createBitcoinPublicationFiles } from '../js/node.js';
import { createBitcoinL1 } from '../js/index.js';
import wasm from '../pkg/glyphteck_bitcoin.js';

test('binding the SDK does not touch the wasm module, providers or wallet', () => {
    const unexpected = () => assert.fail('premature access');
    const sdk = createBitcoinL1(new Proxy({}, { get: unexpected }), { esplora: unexpected });
    sdk.createBitcoinDataReader().close();
    sdk.createBitcoinWalletActions(unexpected);
});

test('reopening a custom application recovers its own publication key and manifest', async () => {
    const open = async application => {
        const sdk = createBitcoinL1(wasm, { application });
        const keys = await sdk.createBitcoinKeys(new Uint8Array(16), 'REGTEST');
        let locator;
        const store = sdk.createBitcoinStore({
            masterSeed: new Uint8Array(32).fill(13), uid: 'account',
            objects: { async read({ id }) { locator = id; return null; } },
        });
        try {
            await store.read();
            return { addressKey: keys.walletPK, publication: keys.inscriptionKeys.publicKey('12'.repeat(16)), locator };
        } finally { keys.close(); store.close(); }
    };
    const example = await open('example');
    const standard = await open();
    assert.deepEqual(await open('example'), example);
    assert.equal(example.locator, '25e2d176762aeb4d2d5de145a7aa702df9d42cbf768a8a863701220395507e5e');
    assert.notEqual(example.locator, standard.locator);
    assert.equal(example.addressKey, standard.addressKey);
    assert.notEqual(example.publication, standard.publication);
    await assert.rejects(open(''), /application/u);
    await assert.rejects(open(null), /application/u);
});

test('a local transaction decodes without configuring a node', () => {
    const sdk = createBitcoinL1(wasm);
    const transaction = `0100000001${'00'.repeat(32)}ffffffff020101ffffffff010000000000000000036a01ff00000000`;
    const [entry] = sdk.extractBitcoinData({ transaction }).data;
    assert.equal(entry.protocol, 'op_return');
    assert.deepEqual(entry.bytes, Uint8Array.of(255));
    assert.throws(() => sdk.createBitcoinChain({ network: 'MAINNET' }), /explorer endpoint required/u);
});

test('invoice review reads bounded text once without entering wallet or chain code', () => {
    const { bitcoinInventoryRule } = createBitcoinL1(wasm);
    const inspect = request => bitcoinInventoryRule('shieldedInvoice', request);
    const pins = { network: 'REGTEST', issuer: '02'.repeat(33), invoiceId: '00'.repeat(32) };
    let reads = 0;
    assert.throws(() => inspect({ ...pins, get invoice() { reads += 1; return '00'; } }), /invalid invoice encoding/u);
    assert.equal(reads, 1);
    assert.throws(() => inspect({ ...pins, network: 'MAINNET', invoice: '00' }), /regtest invoice/u);
    assert.throws(() => inspect({ ...pins, invoice: '00'.repeat(16_384) }), /invalid invoice request/u);
    assert.throws(() => inspect({ ...pins, invoice: '00', paymentsSats: undefined }), /invalid invoice request/u);
    const nested = { get invoice() { assert.fail('nested input read'); } };
    assert.throws(() => inspect({ ...pins, invoice: nested }), /invalid invoice request/u);
    assert.throws(() => inspect([...Object.values(pins), '00']), /invalid invoice request/u);
});

test('the public wallet can create, close and restore from a versioned ciphertext port', async () => {
    const sdk = createBitcoinL1(wasm);
    const uid = 'disposable';
    const masterSeed = randomBytes(32);
    const records = new Map();
    let revision = 0;
    function compare(id, version) {
        if ((records.get(id)?.version ?? null) !== version) {
            throw Object.assign(new Error('record changed'), { code: 'OBJECT_CONFLICT' });
        }
    }
    // A single-process, disposable backend. Real deployments must also
    // authorize reads/writes, persist versions and prevent rollback.
    const objects = {
        async read({ id }) { return structuredClone(records.get(id) ?? null); },
        async write({ id }, bytes, version) {
            compare(id, version);
            records.set(id, { bytes: bytes.slice(), version: String(++revision) });
        },
        async remove({ id }, version) { compare(id, version); records.delete(id); },
    };
    async function withWallets(run) {
        const store = sdk.createBitcoinStore({ masterSeed, uid, objects });
        const wallets = sdk.createBitcoinWallets({ uid, store });
        try { return await run(wallets, 'REGTEST'); }
        finally { await wallets.close(); store.close(); }
    }
    const wallet = sdk.createBitcoinWalletActions(withWallets);
    try {
        const created = await wallet.createWallet({ name: 'local example wallet' });
        assert.equal(created.kind, 'bip86');
        assert.deepEqual(await wallet.wallets(), [created]);
        assert.equal(records.size, 1);
        for (const { bytes } of records.values()) {
            assert.ok(!new TextDecoder().decode(bytes).includes(created.name));
        }
    } finally { masterSeed.fill(0); }
});

test('publication bytes are captured before waiting for access', async () => {
    const sdk = createBitcoinL1(wasm);
    const wallet = sdk.createBitcoinWalletActions(async run => {
        await Promise.resolve();
        return run({ preparePublication: input => input }, 'REGTEST');
    });
    const bytes = new Uint8Array([1, 2, 3]);
    const preparing = wallet.preparePublication({
        walletId: 'local', bytes,
        get contentType() { bytes.fill(9); return 'application/octet-stream'; },
        maxFeeSats: 1000,
    });
    bytes.fill(0);
    const request = await preparing;
    assert.equal(request.network, 'REGTEST');
    assert.deepEqual(request.bytes, new Uint8Array([1, 2, 3]));
});

test('BIP86 receive and change vectors derive through the standalone keys', async () => {
    const sdk = createBitcoinL1(wasm);
    const keys = await sdk.createBitcoinKeys(new Uint8Array(16), 'MAINNET');
    try {
        assert.equal(keys.publicKey().slice(2), 'cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115');
        assert.equal(keys.publicKey({ change: 1, index: 0 }).slice(2), '399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef');
        const wallet = sdk.createBitcoinWallet({ network: 'MAINNET', keys });
        let reads = 0;
        const ref = { change: 0, get index() { return reads++; } };
        const derived = wallet.address(ref);
        assert.equal(reads, 1);
        assert.equal(derived.publicKey, keys.walletPK);
        assert.deepEqual(derived.keyRef, { change: 0, index: 0 });
        assert.ok(Object.isFrozen(derived.keyRef));
        assert.ok(!Object.isFrozen(ref));
        reads = 0;
        keys.signTaproot(new Uint8Array(32), ref);
        assert.equal(reads, 1);
    } finally { keys.close(); }
    assert.throws(() => keys.publicKey(), /locked/u);
});

test('the node publication port uses the wallet byte limit and canonical transport encoding', async () => {
    const files = createBitcoinPublicationFiles(createBitcoinL1(wasm));
    const { bytes, contentType } = await files.read(fileURLToPath(import.meta.url), { mimeTypes: { '.mjs': 'text/javascript' } });
    assert.equal(contentType, 'text/javascript');
    assert.ok(bytes.length > 0);
    assert.deepEqual(files.decodeBase64('AP8='), Uint8Array.of(0, 255));
    assert.throws(() => files.decodeBase64('AP8'), /invalid bitcoin publication bytes/u);
});
