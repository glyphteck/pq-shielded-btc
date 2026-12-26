// Copyright (c) 2026 Glyphteck Corp
// Distributed under the MIT software license, see the accompanying file COPYING.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createBitcoinL1 } from '../../../l1/js/index.js';
import { createNodeBitcoinProviders } from '../../../l1/js/node.js';
import wasm from '../../../l1/pkg/glyphteck_bitcoin.js';

const sdk = createBitcoinL1(wasm);
const network = 'REGTEST';
const changeRef = { change: 1, index: 0 };

async function pay(wallet, chain, rpc, expected) {
    // This low-level signing check selects only the coinbase we just mined
    // on the clean test chain. It never assigns a classification to a UTXO.
    const { txid, transaction, valueSats, destination } = expected;
    const amountSats = Math.floor(valueSats / 2);
    const plan = wallet.prepare({
        operationId: randomBytes(16).toString('hex'),
        utxos: [{ txid, outputIndex: 0, rawTransaction: transaction, keyRef: wallet.address().keyRef }],
        destination, amountSats, feeRate: 2, maxFeeSats: 1000, changeRef,
    });
    assert.equal(plan.destination, destination);
    assert.equal(plan.amountSats, amountSats);
    assert.equal(plan.inputSats, valueSats);
    assert.equal(plan.changeSats + amountSats + plan.feeSats, valueSats);
    assert.ok(plan.changeSats > 0 && plan.feeSats <= 1000);
    const signed = wallet.sign(plan);
    assert.deepEqual(wallet.verify(signed.hex, plan), signed);
    const [policy] = await rpc('testmempoolaccept', [[signed.hex]]);
    assert.equal(policy.allowed, true);
    assert.equal(policy.txid, signed.txid);
    assert.equal(policy.vsize, signed.vbytes);
    assert.equal(sdk.bitcoinInventoryRule('coreAmount', { value: policy.fees.base }), signed.feeSats);
    assert.equal(await chain.broadcast(signed.hex), signed.txid);
    assert.equal(await chain.rawTransaction(signed.txid), signed.hex);
    return { txid: signed.txid, destination, amountSats, feeSats: signed.feeSats, changeSats: signed.changeSats };
}

async function checkPayment(wallet, chain, payment, block) {
    const { txid, destination, amountSats, changeSats } = payment;
    const confirmed = Boolean(block);
    const [spent, received, change, summary] = await Promise.all([
        chain.unspent(wallet.address().address), chain.unspent(destination),
        chain.unspent(wallet.address(changeRef).address), chain.addressSummary(wallet.address().address),
    ]);
    assert.deepEqual(spent, []);
    assert.deepEqual(received, [{ txid, vout: 0, valueSats: amountSats, confirmed, mature: true }]);
    assert.deepEqual(change, [{ txid, vout: 1, valueSats: changeSats, confirmed, mature: true }]);
    assert.deepEqual(summary, { used: true, chainTxCount: confirmed ? 2 : 1, mempoolTxCount: confirmed ? 0 : 1 });
    assert.deepEqual(await chain.transactionStatus(txid), { confirmed, ...block });
}

async function observe(wallet, expected) {
    const { url, cookieFile, anchor, address, txid, script, valueSats, mature } = expected;
    assert.equal(wallet.address().address, address);
    assert.equal(wallet.address().script, script);
    const providers = createNodeBitcoinProviders({ REGTEST: { type: 'core-rpc', url, cookieFile } });
    const { rpc } = providers.REGTEST;
    const chain = sdk.createBitcoinChain({ network, providers });
    try {
        const identity = await chain.identity();
        assert.equal(identity.genesisHash, expected.genesis);
        assert.equal(identity.anchor.blockHash, anchor);
        const tip = await chain.checkpoint();
        assert.equal(tip.height, expected.height);
        assert.equal(tip.blockHash, expected.tip);
        assert.equal(await chain.rawTransaction(txid), expected.transaction);
        assert.deepEqual(await chain.transactionStatus(txid), { confirmed: true, height: 1, blockHash: anchor });
        if (expected.payment) {
            await checkPayment(wallet, chain, expected.payment, expected.block);
            return;
        }
        assert.deepEqual(await chain.addressSummary(address), { used: true, chainTxCount: 1, mempoolTxCount: 0 });
        assert.deepEqual(await chain.unspent(address), [{ txid, vout: 0, valueSats, confirmed: true, mature }]);
        const [result] = await chain.classifyOutputs([{ txid, outputIndex: 0, script, valueSats, confirmed: true }]);
        assert.equal(result.assetClassification, 'unknown');
        if (expected.destination) {
            assert.equal(mature, true);
            const payment = await pay(wallet, chain, rpc, expected);
            await checkPayment(wallet, chain, payment, null);
            return payment;
        }
    } finally {
        chain.close();
    }

    const mismatch = sdk.createBitcoinCoreChain({ network: 'MAINNET', rpc });
    try {
        await assert.rejects(mismatch.identity(), /bitcoin core network mismatch/);
    } finally {
        mismatch.close();
    }
}

// Public test entropy. Every invocation reopens the same disposable key.
const keys = await sdk.createBitcoinKeys(new Uint8Array(16), network);
try {
    const wallet = sdk.createBitcoinWallet({ network, keys });
    if (process.argv[2] === 'receive') {
        const { publicKey, address } = wallet.address();
        console.log(JSON.stringify({ publicKey, address }));
    } else {
        const payment = await observe(wallet, JSON.parse(readFileSync(0, 'utf8')));
        if (payment) console.log(JSON.stringify(payment));
    }
} finally {
    keys.close();
}
