import { readResponse, toHex } from './bytes.js';
import { chainAdmissionFor } from './admission.js';
import { BITCOIN_GENESIS, bitcoinChainIdentity, bitcoinEndpoint } from './identity.js';

const TXID = /^[a-f0-9]{64}$/u;
const MAX_MONEY_SATS = 2_100_000_000_000_000;
const transactionId = value => {
    if (typeof value !== 'string' || !TXID.test(value)) throw new Error('invalid bitcoin transaction id');
    return value;
};
const changed = () => Object.assign(new Error('bitcoin request owner changed'), { code: 'BITCOIN_REQUEST_CHANGED' });
const decoder = new TextDecoder('utf-8', { fatal: true });

// One Esplora transport for direct wallets and recovery. Discovery, unspentness
// and chain placement are public-indexer observations, not SPV/full-node proof.
// Requests disclose their addresses/outpoints to that selected public provider.
export function createWalletChain(runtime, { network, fetcher = globalThis.fetch, isCurrent: ownerCurrent = () => true, admission }) {
    const { bitcoinInventoryRule, esplora } = runtime;
    if (!Object.hasOwn(BITCOIN_GENESIS, network)) throw new Error('unsupported bitcoin network');
    const endpoint = bitcoinEndpoint(esplora?.(network), 'explorer');
    admission ||= chainAdmissionFor(new URL(endpoint).origin);
    let closed = false;
    const activeRequests = new Set();
    const isCurrent = () => !closed && ownerCurrent();
    function addressResource(address) {
        if (typeof address !== 'string' || address.length > 90) throw new Error('invalid bitcoin address');
        const { script } = bitcoinInventoryRule('destination', { network, address });
        return { script, path: `/address/${encodeURIComponent(address)}` };
    }
    async function request(path, options, consume) {
        const dispatch = async () => {
            if (!isCurrent()) throw changed();
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 15_000);
            const active = { controller, finish: () => { clearTimeout(timeout); activeRequests.delete(active); } };
            activeRequests.add(active);
            try {
                const response = await fetcher(`${endpoint}${path}`, { ...options, signal: controller.signal,
                    credentials: 'omit', redirect: 'error', cache: 'no-store' });
                return { response, finish: active.finish, abort: () => controller.abort() };
            } catch (error) { active.finish(); if (!isCurrent()) throw changed(); throw error; }
        };
        const packet = await admission[(options.method || 'GET') === 'GET' ? 'read' : 'send'](dispatch, { isCurrent });
        try {
            if (!isCurrent()) throw changed();
            const result = await consume(packet.response);
            if (!isCurrent()) throw changed();
            return result;
        } catch (error) {
            packet.abort();
            try { await packet.response.body?.cancel(); } catch { /* A consumed or locked body is already owned by its reader. */ }
            if (!isCurrent()) throw changed();
            throw error;
        } finally { packet.finish(); }
    }
    const text = async (response, limit) => decoder.decode(await readResponse(response, limit)).trim();
    const json = (path, options = {}) => request(path, options, async response => {
        if (response.status !== 200) throw new Error(`bitcoin service unavailable (${response.status})`);
        return JSON.parse(await text(response, 4_000_000));
    });
    async function readHash(path, error) {
        return request(path, {}, async response => {
            if (response.status !== 200) throw new Error(error);
            return transactionId(await text(response, 128));
        });
    }
    async function readBlock(hash) {
        transactionId(hash);
        const block = await json(`/block/${hash}`);
        if (block?.id !== hash || !Number.isSafeInteger(block.height) || block.height < 0) throw new Error('invalid bitcoin block');
        return block;
    }
    const medianTime = block => {
        if (!Number.isSafeInteger(block.mediantime) || block.mediantime < 0) throw new Error('invalid bitcoin median time');
        return block.mediantime;
    };
    function historyEntry(value, confirmed) {
        transactionId(value?.txid);
        if (value.status?.confirmed !== confirmed) throw new Error('invalid bitcoin address history status');
        if (!confirmed) return { txid: value.txid, confirmed: false };
        if (!Number.isSafeInteger(value.status.block_height) || value.status.block_height < 0) throw new Error('invalid bitcoin address history height');
        return { txid: value.txid, confirmed: true, height: value.status.block_height, blockHash: transactionId(value.status.block_hash) };
    }
    function historyPage(values, confirmed, limit, cursor = null) {
        if (!Array.isArray(values) || values.length > limit) throw new Error('invalid bitcoin address history page');
        const entries = values.map(value => historyEntry(value, confirmed));
        const ids = new Set(entries.map(entry => entry.txid));
        if (ids.size !== entries.length || cursor && ids.has(cursor)) throw new Error('bitcoin address history cursor repeated');
        return entries;
    }
    async function transactionHex(txid) {
        return request(`/tx/${transactionId(txid)}/hex`, {}, async response => {
            if (response.status !== 200) throw new Error('bitcoin funding transaction unavailable');
            return text(response, 8_000_000);
        });
    }
    async function checkpoint() {
        const blockHash = await readHash('/blocks/tip/hash', 'bitcoin tip unavailable');
        const block = await readBlock(blockHash);
        return { height: block.height, blockHash };
    }
    async function maturity(coinbase, status, tip = checkpoint) {
        const observation = { coinbase, status };
        const result = bitcoinInventoryRule('maturity', observation);
        if (result === 'checkpoint') return bitcoinInventoryRule('maturity', { ...observation, tip: await tip() });
        return result;
    }
    return Object.freeze({
        async identity() {
            const genesis = await readHash('/block-height/0', 'bitcoin genesis unavailable');
            const anchor = await readHash('/block-height/1', 'bitcoin chain anchor unavailable');
            return bitcoinChainIdentity(runtime, network, genesis, anchor);
        },
        async blockHash(height) {
            if (!Number.isSafeInteger(height) || height < 0 || height > 0x7fffffff) throw new Error('invalid bitcoin block height');
            return readHash(`/block-height/${height}`, 'bitcoin block unavailable');
        },
        async rawBlock(blockHash) {
            transactionId(blockHash);
            return request(`/block/${blockHash}/raw`, {}, async response => {
                if (response.status !== 200) throw new Error('bitcoin raw block unavailable');
                const bytes = await readResponse(response, 4_000_000);
                if (bytes.length < 81) throw new Error('invalid bitcoin raw block');
                if (bitcoinInventoryRule('wireHeader', { hex: toHex(bytes.subarray(0, 80)) }) !== blockHash) throw new Error('bitcoin block hash mismatch');
                return toHex(bytes);
            });
        },
        checkpoint,
        async tip() {
            const block = await readBlock(await readHash('/blocks/tip/hash', 'bitcoin tip unavailable'));
            return { height: block.height, medianTime: medianTime(block) };
        },
        async medianTimeBefore(height) {
            if (!Number.isSafeInteger(height) || height < 1) throw new Error('invalid bitcoin block height');
            const hash = await readHash(`/block-height/${height - 1}`, 'bitcoin block unavailable');
            const block = await readBlock(hash);
            if (block.height !== height - 1) throw new Error('invalid bitcoin block height');
            return medianTime(block);
        },
        async feeRate() {
            const fees = await json('/v1/fees/recommended');
            return bitcoinInventoryRule('feeQuote', { recommended: fees });
        },
        async addressSummary(address) {
            const summary = await json(addressResource(address).path);
            const chainTxCount = summary?.chain_stats?.tx_count, mempoolTxCount = summary?.mempool_stats?.tx_count;
            if (summary?.address !== address) throw new Error('invalid bitcoin address summary');
            return bitcoinInventoryRule('addressSummary', { chainTxCount, mempoolTxCount });
        },
        async addressTransactions(address, { lastSeenTxid = null } = {}) {
            const path = addressResource(address).path + '/txs/chain' + (lastSeenTxid == null ? '' : `/${transactionId(lastSeenTxid)}`);
            const transactions = historyPage(await json(path), true, 25, lastSeenTxid);
            return { transactions, nextCursor: transactions.length === 25 ? transactions.at(-1).txid : null, complete: transactions.length < 25 };
        },
        async addressMempool(address) {
            const transactions = historyPage(await json(addressResource(address).path + '/txs/mempool'), false, 50);
            // Esplora provides no mempool pagination. Exactly 50 entries may be
            // a truncated response and cannot certify complete address history.
            return { transactions, complete: transactions.length < 50 };
        },
        async unspent(address) {
            const { path, script } = addressResource(address);
            const outputs = await json(path + '/utxo');
            if (!Array.isArray(outputs) || outputs.length > 10_000) throw new Error('invalid bitcoin fee funding outputs');
            const seen = new Set(), claims = new Map();
            for (const output of outputs) {
                transactionId(output.txid);
                const identity = `${output.txid}:${output.vout}`;
                if (!Number.isSafeInteger(output.vout) || output.vout < 0 || output.vout > 0xffffffff || !Number.isSafeInteger(output.value) ||
                    output.value <= 0 || output.value > MAX_MONEY_SATS || typeof output.status?.confirmed !== 'boolean' || seen.has(identity)) throw new Error('invalid bitcoin fee funding output');
                seen.add(identity);
                if (!claims.has(output.txid)) claims.set(output.txid, []);
                claims.get(output.txid).push({ vout: output.vout, value: output.value });
            }
            const verified = new Map(), result = [];
            let tip;
            for (const output of outputs) {
                const { txid } = output;
                if (!verified.has(txid)) {
                    const hex = await transactionHex(txid);
                    const coinbase = bitcoinInventoryRule('fundingOutputs', { txid, hex, script, outputs: claims.get(txid) });
                    if (typeof coinbase !== 'boolean') throw new Error('invalid bitcoin funding output');
                    verified.set(txid, coinbase);
                }
                const coinbase = verified.get(txid);
                const mature = await maturity(coinbase, output.status, () => tip ||= checkpoint());
                result.push({ txid: output.txid, vout: output.vout, valueSats: output.value, confirmed: output.status.confirmed, mature });
            }
            return result;
        },
        async broadcastPackage(hexes) {
            const transactions = bitcoinInventoryRule('wirePackage', hexes);
            const ids = transactions.map(tx => tx.id);
            const result = await json('/txs/package', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(transactions.map(tx => tx.hex)) });
            const entries = Object.values(result?.['tx-results'] ?? {});
            if (result?.package_msg !== 'success' || entries.length !== ids.length ||
                ids.some(id => !entries.some(entry => entry?.txid === id && !entry.error && !Object.hasOwn(entry, 'other-wtxid')))) {
                throw new Error('bitcoin package not accepted; signed transactions retained');
            }
            return ids;
        },
        async rawTransaction(txid) {
            const hex = await transactionHex(txid);
            if (bitcoinInventoryRule('wireTransaction', { hex }).id !== txid) throw new Error('bitcoin funding transaction mismatch');
            return hex;
        },
        async transactionStatus(txid) {
            // The standalone status route can report unconfirmed for an
            // unknown id. The transaction resource establishes existence.
            return request(`/tx/${transactionId(txid)}`, {}, async response => {
                if (response.status === 404) {
                    // An interrupted response cannot establish absence for a relay retry.
                    if (response.body) await readResponse(response, 4_000_000);
                    return null;
                }
                if (response.status !== 200) throw new Error(`bitcoin transaction status unavailable (${response.status})`);
                const transaction = JSON.parse(await text(response, 4_000_000)), status = transaction?.status;
                if (transaction?.txid !== txid || typeof status?.confirmed !== 'boolean') throw new Error('invalid bitcoin transaction status');
                if (!status.confirmed) return { confirmed: false };
                // The exact block record owns height. The cached status height can be stale.
                const blockHash = transactionId(status.block_hash), block = await readBlock(blockHash);
                return { confirmed: true, height: block.height, blockHash };
            });
        },
        async output(txid, outputIndex) {
            transactionId(txid);
            if (!Number.isSafeInteger(outputIndex) || outputIndex < 0 || outputIndex > 0xffffffff) throw new Error('invalid recovery output index');
            const [tx, spends] = await Promise.all([json(`/tx/${txid}`), json(`/tx/${txid}/outspends`)]);
            const spend = Array.isArray(spends) && spends[outputIndex];
            if (tx?.txid !== txid || typeof tx.status?.confirmed !== 'boolean' || typeof spend?.spent !== 'boolean' || !Number.isSafeInteger(tx.vout?.[outputIndex]?.value)) throw new Error('invalid recovery output response');
            const mature = await maturity(bitcoinInventoryRule('inputCoinbase', tx.vin), tx.status);
            return { confirmed: tx.status.confirmed, mature, spent: spend.spent, valueSats: tx.vout[outputIndex].value,
                ...(tx.vout[outputIndex].scriptpubkey ? { script: tx.vout[outputIndex].scriptpubkey } : {}),
                ...(spend.spent ? { spendingTxid: Object.hasOwn(spend, 'txid') ? transactionId(spend.txid) : null } : {}) };
        },
        async broadcast(hex) {
            const { id: expected } = bitcoinInventoryRule('wireTransaction', { hex });
            return request('/tx', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: hex }, async response => {
                if (response.status !== 200) throw new Error(`bitcoin broadcast unconfirmed (${response.status}); signed transaction retained`);
                const actual = transactionId(await text(response, 128));
                if (actual !== expected) throw new Error('bitcoin broadcast returned another transaction id');
                return actual;
            });
        },
        close() {
            closed = true;
            for (const active of activeRequests) { active.controller.abort(); active.finish(); }
        },
    });
}
