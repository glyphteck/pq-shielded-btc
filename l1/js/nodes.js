import { Buffer } from 'node:buffer';
import { open } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { createBitcoinCoreRpc } from './rpc.js';
import { BITCOIN_GENESIS } from './identity.js';
import { bitcoinOrdinalsUrl } from './ordinals.js';

export function createNodeBitcoinProviders(providers = {}) {
    return Object.freeze(Object.fromEntries(Object.entries(providers).map(([network, provider]) => {
        const cookieFile = provider?.cookieFile;
        if (!Object.hasOwn(BITCOIN_GENESIS, network) || provider?.type !== 'core-rpc' ||
            typeof cookieFile !== 'string' || !isAbsolute(cookieFile)) throw new Error('bitcoin core provider configuration required');
        const ordUrl = bitcoinOrdinalsUrl(provider.ordUrl);
        const rpc = createBitcoinCoreRpc({ url: provider.url, fetcher: provider.fetcher, authorization: async () => {
            const file = await open(cookieFile, 'r');
            try {
                const bytes = Buffer.alloc(4097);
                try {
                    const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
                    const cookie = bytes.subarray(0, bytesRead).toString('utf8').trim();
                    if (bytesRead > 4096 || !/^[^:\s]+:[^\s]+$/u.test(cookie)) throw new Error('bitcoin core authentication unavailable');
                    return `Basic ${Buffer.from(cookie).toString('base64')}`;
                } finally { bytes.fill(0); }
            } finally { await file.close(); }
        } });
        return [network, Object.freeze({ type: 'core-rpc', rpc, ...(ordUrl === null ? {} : { ordUrl }) })];
    })));
}
