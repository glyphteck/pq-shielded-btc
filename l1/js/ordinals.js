import { readResponse } from './bytes.js';
import { chainAdmissionFor } from './admission.js';
import { bitcoinEndpoint } from './identity.js';

const BUDGET_MS = 120_000;
const decoder = new TextDecoder('utf-8', { fatal: true });
const changed = () => Object.assign(new Error('bitcoin request owner changed'), { code: 'BITCOIN_REQUEST_CHANGED' });
const unavailable = () => new Error('bitcoin ordinal inventory unavailable');
export function bitcoinOrdinalsUrl(value) {
    return value === undefined ? null : bitcoinEndpoint(value, 'ord');
}

// Recursive ord endpoints remain available when its optional JSON API is off.
// /r/utxo exists only for indexed unspent entries, and inscriptions:null means
// inscription indexing is disabled. A canonical DB checkpoint bounds each
// observation; Bitcoin source bytes independently bind its value and script.
// This observes inscriptions, not other token protocols or rare-sat value.
export function createOrdinalsClassifier({ bitcoinInventoryRule, runBitcoinInventory }, { network, chain, url, fetcher = globalThis.fetch,
    isCurrent: ownerCurrent = () => true, admission, now = Date.now }) {
    const endpoint = bitcoinOrdinalsUrl(url);
    bitcoinInventoryRule('ordinalNetwork', network ?? null);
    if (endpoint) admission ||= chainAdmissionFor(new URL(endpoint).origin);
    let closed = false;
    const active = new Set();
    const current = () => { if (closed || !ownerCurrent()) throw changed(); };
    async function json(path, deadline, { limit = 1_000_000 } = {}) {
        const ready = () => { current(); if (now() >= deadline) throw unavailable(); };
        ready();
        const dispatch = async () => {
            ready();
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), Math.min(15_000, deadline - now()));
            const request = { controller, finish() { clearTimeout(timer); active.delete(request); } };
            active.add(request);
            try {
                const response = await fetcher(`${endpoint}${path}`, { method: 'GET', headers: { Accept: 'application/json' },
                    signal: controller.signal, credentials: 'omit', redirect: 'error', cache: 'no-store' });
                return { response, finish: request.finish, abort: () => controller.abort() };
            } catch (error) { request.finish(); throw error; }
        };
        const packet = await admission.read(dispatch, { isCurrent: () => !closed && ownerCurrent() && now() < deadline });
        try {
            ready();
            if (packet.response.status !== 200) throw unavailable();
            const result = JSON.parse(decoder.decode(await readResponse(packet.response, limit)));
            ready(); return result;
        } catch (error) {
            packet.abort();
            try { await packet.response.body?.cancel(); } catch { /* The bounded reader may already own the body. */ }
            throw error;
        } finally { packet.finish(); }
    }
    return Object.freeze({
        async classifyOutputs(outputs) {
            current();
            const deadline = now() + BUDGET_MS;
            return runBitcoinInventory('ordinalCoverage', { outputs, configured: Boolean(endpoint) }, async (method, args) => {
                current();
                try {
                    if (now() >= deadline) throw unavailable();
                    const result = method === 'json' ? await json(args[0], deadline, { limit: args[1] }) : await chain[method](...args);
                    current(); if (now() >= deadline) throw unavailable();
                    return method === 'transactionStatus' ? { value: result } : result;
                } catch { current(); return null; }
            });
        },
        close() { closed = true; for (const request of active) { request.controller.abort(); request.finish(); } }
    });
}
