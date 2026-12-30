import { escrowRequests, escrowReviews } from './actions.js';
import { fromHex, toHex } from './bytes.js';
import { bitcoinSignature } from './engine.js';

function frozen(value, seen = new WeakSet()) {
    if (value && typeof value === 'object' && !seen.has(value)) {
        seen.add(value);
        if (!Object.isFrozen(value)) {
            for (const child of Object.values(value)) frozen(child, seen);
            Object.freeze(value);
        }
    }
    return value;
}
const failure = (code, message) => Object.assign(new Error(message), { code: `bitcoin/${code}` });
// One remotely committed manifest owns wallets, reservations and signed work.
// Immutable encrypted blobs carry bytes; local caches have no spending authority.
export function createBitcoinWallets(runtime, {
    escrowChat, signEscrowProof, verifyEscrowProof,
    uid, store, createKeys = runtime.createBitcoinKeys, createWallet = runtime.createBitcoinWallet,
    createChain, providers, fetcher, admission, isCurrent = () => true,
}) {
    const { bitcoinInventoryRule, runBitcoinInventory, createWorkYield } = runtime;
    let closed = false;
    const openedKeys = new Set();
    const chains = new Map();
    function chainFor(network) {
        if (createChain) return createChain(network);
        if (!chains.has(network)) {
            chains.set(network, runtime.createBitcoinChain({
                network, providers, fetcher, admission: admission?.(network),
                isCurrent: () => !closed && isCurrent(),
            }));
        }
        return chains.get(network);
    }
    const running = new Map();
    const valid = () => { if (closed || !isCurrent()) throw failure('changed', 'bitcoin wallet session changed'); };
    function closeKeys(keys) { openedKeys.delete(keys); keys.close(); }
    async function openKeys(entropyHex, network) {
        valid();
        const entropy = fromHex(entropyHex);
        let keys;
        try {
            keys = await createKeys(entropy, network); valid();
            openedKeys.add(keys);
            return keys;
        } catch (error) { keys?.close(); throw error; }
        finally { entropy.fill(0); }
    }
    async function inventoryCommand(command, input, ports = {}) {
        let keys, broadcastError;
        const yieldWork = createWorkYield();
        function release() { if (keys) { closeKeys(keys); keys = null; } }
        const effects = {
            async escrowChat(chatId) {
                if (!escrowChat || !signEscrowProof || !verifyEscrowProof || !runtime.application) {
                    throw failure('escrow', 'escrow identity unavailable');
                }
                return { ...await escrowChat(chatId), application: runtime.application };
            },
            signEscrowProof: commitment => signEscrowProof(commitment),
            verifyEscrowProof: (pin, proof, commitment) => verifyEscrowProof(pin, proof, commitment),
            read: () => store.read(),
            useChain(network) { ports.chain = chainFor(network); },
            async openKeys(entropy, network) {
                keys = await openKeys(entropy, network);
                ports.bitcoin = createWallet({ network, keys });
                return keys.walletPK;
            },
            closeKeys: release,
            randomHex(length) {
                const bytes = globalThis.crypto.getRandomValues(new Uint8Array(length));
                try { return toHex(bytes); } finally { bytes.fill(0); }
            },
            now: Date.now,
            address: ref => ports.bitcoin.address(ref),
            addressSummaries: refs => Promise.all(refs.map(async ref => {
                const derived = ports.bitcoin.address(ref);
                return { derived, usage: await ports.chain.addressSummary(derived.address) };
            })),
            unspentBatch: addresses => Promise.all(addresses.map(address => ports.chain.unspent(address))),
            classifyOutputs: outputs => typeof ports.chain.classifyOutputs === 'function' ? ports.chain.classifyOutputs(outputs) : 'unavailable',
            readDocument: store.readDocument,
            blobHex: async descriptor => toHex(await store.readBlob(descriptor)),
            putDocument: store.putDocument,
            putHex: hex => store.putBlob(fromHex(hex)),
            outputs: points => Promise.all(points.map(({ txid, outputIndex }) => ports.chain.output(txid, outputIndex))),
            yieldWork,
            signPayment: (digest, ref) => bitcoinSignature(keys, 'signTaproot', digest, ref),
            publicKey: id => keys.inscriptionKeys.publicKey(id),
            signReveal: (digest, id) => bitcoinSignature(keys.inscriptionKeys, 'signScriptPath', digest, id),
            resume: id => resume(id, input),
            async broadcastAttempt(hex) {
                try { return { txid: await ports.chain.broadcast(hex) }; }
                catch (error) { broadcastError = error; return {}; }
            },
            throwBroadcastError() { throw broadcastError; },
        };
        try {
            valid();
            return await runBitcoinInventory(command, { ...input, uid }, async (method, args, mutate) => {
                valid();
                let value;
                if (method === 'update') value = await store.update(next => { valid(); return mutate(next); }, args[0]);
                else if (Object.hasOwn(effects, method)) value = await effects[method](...args);
                else value = await ports.chain[method](...args);
                valid();
                return value;
            });
        } finally { release(); }
    }
    function paymentScope({ walletId, network } = {}) {
        const bound = {};
        if (walletId !== undefined) bound.walletId = walletId;
        if (network !== undefined) bound.network = network;
        return bound;
    }
    function resume(operationId, scope) {
        const bound = paymentScope(scope);
        const key = JSON.stringify([operationId, bound]);
        if (!running.has(key)) {
            const task = command('resume', { operationId, ...bound }).finally(() => running.delete(key));
            running.set(key, task);
        }
        return running.get(key);
    }
    const command = async (method, input) => frozen(await inventoryCommand(method, input));
    const owner = {
        wallets: () => inventoryCommand('wallets').then(wallets => wallets.map(wallet => frozen(wallet))),
        savingsWallet: ({ create = false } = {}) => command('savingsWallet', { create }),
        inventory: ({ walletId, network }) => command('inventory', { walletId, network }),
        createWallet: ({ name } = {}) => command('createWallet', { name }),
        renameWallet: (walletId, name) => command('renameWallet', { walletId, name }),
        address: ({ walletId, network }) => command('address', { walletId, network }),
        utxos: ({ walletId, network }) => command('utxos', { walletId, network }),
        inscriptions: ({ walletId, network }) => command('inscriptions', { walletId, network }),
        balance: ({ walletId, network }) => command('balance', { walletId, network }),
        preparePayment: request => command('preparePayment', { request }),
        prepareInscriptionTransfer: request => command('prepareInscriptionTransfer', { request }),
        preparePublication(input) {
            const { bytes, ...fields } = input ?? {};
            bitcoinInventoryRule('publicationBytes', bytes instanceof Uint8Array);
            bitcoinInventoryRule('payloadSize', bytes.byteLength);
            return command('preparePublication', { request: { ...fields, dataHex: toHex(bytes) } });
        },
        ...Object.fromEntries(escrowRequests.map(method => [method, request => command(method, { request })])),
        ...Object.fromEntries(escrowReviews.map(method => [method, review => command(method, { review })])),
        sendPayment: (review, scope) => command('sendPayment', { review, ...paymentScope(scope) }),
        sendInscriptionTransfer: review => command('sendInscriptionTransfer', { review }),
        publish: review => command('publish', { review }),
        resume,
        operation: (operationId, scope) => command('operation', { operationId, ...paymentScope(scope) }),
        operations: input => command('operations', input),
        cancelOperation: (operationId, scope) => command('cancelOperation', { operationId, ...paymentScope(scope) }),
        inspectForDeletion: ({ retirement } = {}) => command('inspectForDeletion', { retirement }),
        prepareRetirement: ({ expectedRevision } = {}) => command('prepareRetirement', { expectedRevision }),
        markRetirementDispatched: retirement => command('markRetirementDispatched', { retirement }),
        async releaseRetirement(retirement) { await command('releaseRetirement', { retirement }); },
        cancelRetirement: () => command('cancelRetirement'),
        burnWallet: walletId => inventoryCommand('burnWallet', { walletId }),
        close() {
            closed = true;
            for (const keys of openedKeys) keys.close();
            openedKeys.clear();
            for (const chain of chains.values()) chain.close();
            chains.clear();
            return Promise.allSettled([...running.values()]);
        },
    };
    return Object.freeze(owner);
}
