import { readResponse } from './bytes.js';

const changed = () => Object.assign(new Error('bitcoin core owner changed'), { code: 'BITCOIN_REQUEST_CHANGED' });
const failed = (method, rpcCode) => Object.assign(new Error('bitcoin core rpc failed'), {
    code: 'BITCOIN_CORE_RPC', method, ...(Number.isInteger(rpcCode) ? { rpcCode } : {}),
});

// Authentication belongs to the host. Neither cookies nor RPC errors containing
// transaction data become wallet state or diagnostic text. Never retry a POST.
export function createBitcoinCoreRpc({ url, authorization, fetcher = globalThis.fetch, isCurrent = () => true }) {
    const endpoint = new URL(url);
    if (!['http:', 'https:'].includes(endpoint.protocol) || endpoint.username || endpoint.password || endpoint.hash || endpoint.search
        || typeof authorization !== 'function' || typeof fetcher !== 'function') throw new Error('bitcoin core rpc transport required');
    let sequence = 0;
    return async (method, params = [], owner = {}) => {
        const current = () => isCurrent() && (!owner.isCurrent || owner.isCurrent());
        if (!/^[a-z][a-z0-9]*$/u.test(method) || !Array.isArray(params)) throw new Error('bitcoin core rpc request required');
        if (!current()) throw changed();
        const credential = await authorization();
        if (!current()) throw changed();
        if (typeof credential !== 'string' || !/^Basic [A-Za-z0-9+/]+=*$/u.test(credential)) throw new Error('bitcoin core authentication unavailable');
        const id = `bitcoin-core-${++sequence}`, controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), ['scanblocks', 'getdescriptoractivity'].includes(method) ? 120_000 : 15_000);
        let response;
        try {
            response = await fetcher(endpoint.href, { method: 'POST', credentials: 'omit', redirect: 'error', signal: controller.signal,
                headers: { 'Content-Type': 'application/json', Authorization: credential }, body: JSON.stringify({ jsonrpc: '2.0', id, method, params }) });
            if (!current()) throw changed();
            const bytes = await readResponse(response, 40_000_000);
            if (!current()) throw changed();
            let value;
            try { value = JSON.parse(new TextDecoder().decode(bytes)); } catch { throw failed(method); }
            if (!value || typeof value !== 'object' || Array.isArray(value) || value.jsonrpc !== '2.0' || value.id !== id
                || (!Object.hasOwn(value, 'result') && !value.error) || (Object.hasOwn(value, 'result') && value.error)) throw failed(method);
            if (value.error) throw failed(method, value.error.code);
            if (!response.ok) throw failed(method);
            return value.result;
        } catch (error) {
            controller.abort();
            try { await response?.body?.cancel(); } catch { /* A consumed body has already released its reader. */ }
            throw error;
        } finally { clearTimeout(timer); }
    };
}
