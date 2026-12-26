import { BITCOIN_GENESIS, bitcoinChainIdentity } from './identity.js';

const HASH = /^[a-f0-9]{64}$/u;
const HEX = /^(?:[a-f0-9]{2})+$/u;
const hash = value => {
    if (typeof value !== 'string' || !HASH.test(value)) throw new Error('invalid bitcoin core hash');
    return value;
};
const index = value => {
    if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) throw new Error('invalid bitcoin core output index');
    return value;
};
function raw(rule, hex, expected, outputIndex) {
    const tx = rule('wireTransaction', { hex, outputIndex });
    if (expected && tx.id !== expected) throw new Error('bitcoin core transaction bytes changed');
    return tx;
}
const changed = () => Object.assign(new Error('bitcoin core request owner changed'), { code: 'BITCOIN_REQUEST_CHANGED' });

// Native, wallet-free Core 29+ discovery. Core needs txindex, the basic block
// filter index and unpruned history/undo. Only public scripts reach this port;
// wallet entropy, descriptors with private keys and signing stay at their owner.
export function createBitcoinCoreChain(runtime, { network, rpc, isCurrent = () => true }) {
    const { bitcoinInventoryRule: rule, runBitcoinInventory } = runtime;
    const sats = value => rule('coreAmount', { value });
    if (!Object.hasOwn(BITCOIN_GENESIS, network)) throw new Error('unsupported bitcoin core network');
    if (typeof rpc !== 'function') throw new Error('bitcoin core rpc port required');
    let identity, identityTask, stateTask, scanTail = Promise.resolve(), scheduled = false, closed = false;
    let cacheTip = null, confirmedCache = new Map(), mempoolSequence = null, mempoolCache = new Map();
    const pending = new Map();
    const current = () => { if (closed || !isCurrent()) throw changed(); };
    async function call(method, params = []) {
        current();
        const result = await rpc(method, params, { isCurrent: () => !closed && isCurrent() });
        current();
        return result;
    }
    function chainInfo(value) {
        if (value?.chain !== (network === 'MAINNET' ? 'main' : 'regtest')) throw new Error('bitcoin core network mismatch');
        if (value.pruned !== false || !Number.isSafeInteger(value.blocks) || value.blocks < 1) throw new Error('bitcoin core requires unpruned history and block 1');
        return { height: value.blocks, blockHash: hash(value.bestblockhash) };
    }
    async function admit() {
        if (!identityTask) identityTask = (async () => {
            chainInfo(await call('getblockchaininfo'));
            const genesisHash = hash(await call('getblockhash', [0]));
            identity = bitcoinChainIdentity(runtime, network, genesisHash, hash(await call('getblockhash', [1])));
            return identity;
        })().catch(error => { identityTask = null; throw error; });
        return identityTask;
    }
    function state() {
        if (!stateTask) stateTask = (async () => {
            await admit();
            const [info, anchor, mempool] = await Promise.all([
                call('getblockchaininfo'), call('getblockhash', [1]), call('getrawmempool', [false, true]),
            ]);
            const tip = chainInfo(info);
            if (hash(anchor) !== identity.anchor.blockHash) throw new Error('bitcoin core chain anchor changed');
            if (!Array.isArray(mempool?.txids) || mempool.txids.length > 1_000_000 ||
                !Number.isSafeInteger(mempool.mempool_sequence) || mempool.mempool_sequence < 0) throw new Error('invalid bitcoin core mempool sequence');
            return { ...tip, sequence: mempool.mempool_sequence };
        })().finally(() => { stateTask = null; });
        return stateTask;
    }
    function sameTip(a, b) {
        if (a.height !== b.height || a.blockHash !== b.blockHash) throw new Error('bitcoin core chain changed during observation');
    }
    function sameState(a, b) {
        sameTip(a, b);
        if (a.sequence !== b.sequence) throw new Error('bitcoin core mempool changed during observation');
    }
    function scriptOf(address) {
        if (typeof address !== 'string' || address.length > 90) throw new Error('invalid bitcoin core address');
        return rule('destination', { network, address }).script;
    }
    async function indexed(tip) {
        const indexes = await call('getindexinfo');
        for (const name of ['txindex', 'basic block filter index']) {
            const value = indexes?.[name];
            if (value?.synced !== true || !Number.isSafeInteger(value.best_block_height) || value.best_block_height < tip.height) {
                throw new Error(`bitcoin core ${name} is not ready`);
            }
        }
    }
    function events(value, scripts, confirmed, tip, blocks = []) {
        if (!Array.isArray(value?.activity) || value.activity.length > 100_000) throw new Error('invalid bitcoin core descriptor activity');
        const result = new Map(scripts.map(script => [script, []])), seen = new Set(), blockSet = new Set(blocks);
        for (const event of value.activity) {
            if (event?.type !== 'receive' && event?.type !== 'spend') throw new Error('invalid bitcoin core activity type');
            const receiving = event.type === 'receive', script = (receiving ? event.output_spk : event.prevout_spk)?.hex;
            if (!result.has(script)) throw new Error('bitcoin core activity script changed');
            const txid = hash(receiving ? event.txid : event.spend_txid), vout = index(receiving ? event.vout : event.spend_vin);
            const entry = { type: event.type, txid, vout, script, valueSats: sats(event.amount), confirmed };
            if (confirmed) {
                if (!Number.isSafeInteger(event.height) || event.height < 0 || event.height > tip.height || !blockSet.has(hash(event.blockhash))) {
                    throw new Error('invalid bitcoin core activity placement');
                }
                entry.height = event.height; entry.blockHash = event.blockhash;
            } else if (Object.hasOwn(event, 'height') || Object.hasOwn(event, 'blockhash')) throw new Error('confirmed bitcoin core activity in mempool response');
            if (!receiving) { entry.prevoutTxid = hash(event.prevout_txid); entry.prevoutVout = index(event.prevout_vout); }
            const key = `${event.type}:${txid}:${vout}`;
            if (seen.has(key)) throw new Error('duplicate bitcoin core activity');
            seen.add(key); result.get(script).push(entry);
        }
        return result;
    }
    async function scan(scripts) {
        const before = await state();
        if (cacheTip !== before.blockHash) {
            cacheTip = before.blockHash; confirmedCache = new Map(); mempoolCache = new Map(); mempoolSequence = null;
        }
        const missing = scripts.filter(script => !confirmedCache.has(script));
        if (missing.length) {
            await indexed(before);
            const descriptors = missing.map(script => `raw(${script})`);
            const scanned = await call('scanblocks', ['start', descriptors, 0, before.height, 'basic', { filter_false_positives: true }]);
            if (scanned?.completed !== true || scanned.from_height !== 0 || scanned.to_height !== before.height ||
                !Array.isArray(scanned.relevant_blocks) || scanned.relevant_blocks.length > before.height + 1) throw new Error('incomplete bitcoin core block scan');
            const blocks = scanned.relevant_blocks.map(hash);
            if (new Set(blocks).size !== blocks.length) throw new Error('duplicate bitcoin core scan block');
            const activity = events(await call('getdescriptoractivity', [blocks, descriptors, false]), missing, true, before, blocks);
            sameTip(before, await state());
            for (const [script, entries] of activity) confirmedCache.set(script, entries);
            if (confirmedCache.size > 20_000) throw new Error('bitcoin core discovery script limit reached');
        }
        for (let attempt = 0; attempt < 3; attempt++) {
            const start = await state(); sameTip(before, start);
            if (mempoolSequence !== start.sequence) { mempoolCache = new Map(); mempoolSequence = start.sequence; }
            const unknown = scripts.filter(script => !mempoolCache.has(script));
            const activity = unknown.length ? events(await call('getdescriptoractivity', [[], unknown.map(script => `raw(${script})`), true]), unknown, false, start) : new Map();
            const after = await state(); sameTip(before, after);
            if (after.sequence !== start.sequence) continue;
            for (const [script, entries] of activity) mempoolCache.set(script, entries);
            return new Map(scripts.map(script => [script, { snapshot: after, events: [...confirmedCache.get(script), ...mempoolCache.get(script)] }]));
        }
        throw new Error('bitcoin core mempool did not stabilize');
    }
    function flush() {
        scheduled = false;
        const batch = [...pending.entries()].slice(0, 128);
        for (const [script] of batch) pending.delete(script);
        const work = scanTail.then(() => scan(batch.map(([script]) => script)));
        scanTail = work.then(() => {}, () => {});
        void work.then(result => {
            for (const [script, waiters] of batch) for (const waiter of waiters) waiter.resolve(result.get(script));
        }, error => { for (const [, waiters] of batch) for (const waiter of waiters) waiter.reject(error); });
        if (pending.size) { scheduled = true; queueMicrotask(flush); }
    }
    function activity(script) {
        current();
        return new Promise((resolve, reject) => {
            if (!pending.has(script)) pending.set(script, []);
            pending.get(script).push({ resolve, reject });
            if (!scheduled) { scheduled = true; queueMicrotask(flush); }
        });
    }
    async function transaction(txid, verbose = false) {
        hash(txid); await state();
        return call('getrawtransaction', [txid, verbose]);
    }
    async function status(txid, expectedHex) {
        hash(txid); await state();
        let value;
        try { value = await call('getrawtransaction', [txid, true]); }
        catch (error) { if ((error?.rpcCode ?? error?.code) === -5) return null; throw error; }
        const hex = value?.hex;
        if (value?.txid !== txid || typeof hex !== 'string') throw new Error('invalid bitcoin core transaction response');
        raw(rule, hex, txid);
        if (expectedHex !== undefined && hex !== expectedHex) throw new Error('bitcoin core transaction bytes changed');
        if (!Object.hasOwn(value, 'blockhash')) return { confirmed: false };
        const blockHash = hash(value.blockhash), header = await call('getblockheader', [blockHash]);
        if (header?.hash !== blockHash || !Number.isSafeInteger(header.height) || header.height < 0 || !Number.isSafeInteger(header.confirmations)) throw new Error('invalid bitcoin core block header');
        if (header.confirmations < 1) return null;
        if (await call('getblockhash', [header.height]) !== blockHash) throw new Error('bitcoin core transaction placement changed');
        return { confirmed: true, height: header.height, blockHash };
    }
    async function confirmedTransaction(tx, hex) {
        return rule('coreConfirmedBroadcast', { confirmed: (await status(tx.id, hex))?.confirmed });
    }
    async function medianTimeAt(height, blockHash) {
        const header = await call('getblockheader', [blockHash]);
        if (header?.hash !== blockHash || header.height !== height || !Number.isSafeInteger(header.confirmations)
            || header.confirmations < 1) throw new Error('invalid bitcoin core block header');
        if (!Number.isSafeInteger(header.mediantime) || header.mediantime < 0) throw new Error('invalid bitcoin core median time');
        if (hash(await call('getblockhash', [height])) !== blockHash) throw new Error('bitcoin core block placement changed');
        return header.mediantime;
    }
    return Object.freeze({
        async identity() { await state(); return identity; },
        async blockHash(height) {
            if (!Number.isSafeInteger(height) || height < 0 || height > 0x7fffffff) throw new Error('invalid bitcoin core block height');
            await state();
            return hash(await call('getblockhash', [height]));
        },
        async rawBlock(blockHash) {
            hash(blockHash); await state();
            const hex = await call('getblock', [blockHash, 0]);
            if (typeof hex !== 'string' || hex.length < 162 || hex.length > 8_000_000 || !HEX.test(hex)) throw new Error('invalid bitcoin core raw block');
            if (rule('wireHeader', { hex: hex.slice(0, 160) }) !== blockHash) throw new Error('bitcoin core block hash mismatch');
            return hex;
        },
        async checkpoint() {
            const value = await state();
            return { height: value.height, blockHash: value.blockHash, mempoolSequence: value.sequence };
        },
        async tip() {
            const value = await state();
            return { height: value.height, medianTime: await medianTimeAt(value.height, value.blockHash) };
        },
        async medianTimeBefore(height) {
            if (!Number.isSafeInteger(height) || height < 1 || height > 0x80000000) throw new Error('invalid bitcoin core block height');
            await state();
            const blockHash = hash(await call('getblockhash', [height - 1]));
            return medianTimeAt(height - 1, blockHash);
        },
        async feeRate() {
            await state();
            const result = await call('estimatesmartfee', rule('feeTarget', {}));
            if (!Number.isFinite(result?.feerate) || result.feerate <= 0) throw new Error('bitcoin core fee estimate unavailable; supply an explicit fee rate');
            return rule('feeQuote', { satsPerKvB: sats(result.feerate) });
        },
        async addressSummary(address) {
            const value = await activity(scriptOf(address));
            return rule('coreAddressSummary', value.events);
        },
        async unspent(address) {
            const script = scriptOf(address), value = await activity(script);
            const received = rule('coreUnspent', value.events);
            const result = [];
            for (const entry of received) {
                const output = await call('gettxout', [entry.txid, entry.vout, true]);
                if (!output || hash(output.bestblock) !== value.snapshot.blockHash || output.scriptPubKey?.hex !== script ||
                    sats(output.value) !== entry.valueSats || !Number.isSafeInteger(output.confirmations) || output.confirmations < 0 ||
                    typeof output.coinbase !== 'boolean') throw new Error('bitcoin core unspent output changed');
                const row = rule('coreUnspentOutput', { entry, coinbase: output.coinbase, confirmations: output.confirmations });
                if (row) result.push(row);
            }
            sameState(value.snapshot, await state());
            return result;
        },
        async rawTransaction(txid) { const hex = await transaction(txid); raw(rule, hex, txid); return hex; },
        transactionStatus: status,
        async output(txid, outputIndex) {
            index(outputIndex);
            const { output, coinbase } = raw(rule, await transaction(txid), txid, outputIndex);
            const value = await activity(output.script);
            return rule('coreOutput', { txid, outputIndex, ...output, coinbase, tip: value.snapshot, events: value.events });
        },
        async broadcast(hex) {
            const tx = raw(rule, hex); await state();
            let sendError;
            const effects = {
                async send() {
                    try { return { returned: await call('sendrawtransaction', [hex]) ?? null }; }
                    catch (error) { sendError = error; return { code: error?.rpcCode ?? error?.code }; }
                },
                status: () => status(tx.id, hex),
                throw() { throw sendError; },
            };
            return runBitcoinInventory('coreBroadcast', { txid: tx.id }, method => effects[method]());
        },
        async broadcastPackage(hexes) {
            const transactions = rule('wirePackage', hexes);
            hexes = transactions.map(tx => tx.hex);
            const ids = transactions.map(tx => tx.id);
            const witnesses = transactions.map(tx => tx.witnessId);
            await state();
            let result;
            try { result = await call('submitpackage', [hexes]); }
            catch (error) {
                if (!rule('coreKnownBroadcast', { code: error?.rpcCode ?? error?.code })) throw error;
                for (let i = 0; i < transactions.length; i++) if (!await confirmedTransaction(transactions[i], hexes[i])) throw error;
                return ids;
            }
            const entries = result?.['tx-results'];
            const reject = () => { throw new Error('bitcoin core package not accepted; signed transactions retained'); };
            if (typeof result?.package_msg !== 'string' || !entries || typeof entries !== 'object' || Array.isArray(entries)
                || Object.keys(entries).length !== transactions.length || Object.keys(entries).some(key => !witnesses.includes(key))) reject();
            let alreadyConfirmed = false;
            for (let i = 0; i < transactions.length; i++) {
                const entry = entries[witnesses[i]];
                if (entry?.txid !== ids[i] || Object.hasOwn(entry, 'other-wtxid')) reject();
                if (Object.hasOwn(entry, 'error')) {
                    if (entry.error !== 'txn-already-known' || !await confirmedTransaction(transactions[i], hexes[i])) reject();
                    alreadyConfirmed = true;
                }
            }
            if (result.package_msg !== 'success' && !alreadyConfirmed) reject();
            return ids;
        },
        close() {
            closed = true; confirmedCache.clear(); mempoolCache.clear();
            for (const waiters of pending.values()) for (const waiter of waiters) waiter.reject(changed());
            pending.clear();
        },
    });
}
