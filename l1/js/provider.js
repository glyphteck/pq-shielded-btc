import { createBitcoinCoreChain } from './core.js';
import { createWalletChain } from './esplora.js';
import { createOrdinalsClassifier } from './ordinals.js';

// Resolve the network once so the transport and its index use one provider.
// A configured Core failure never switches the caller to a public explorer.
function openTransport(runtime, { network, providers, ...options }) {
    if (providers == null || !Object.hasOwn(providers, network)) {
        return { network, options, chain: createWalletChain(runtime, { ...options, network }) };
    }
    const provider = providers[network];
    const rpc = provider?.type === 'core-rpc' && provider.rpc;
    if (typeof rpc !== 'function') throw new Error('bitcoin core rpc provider required');
    const chain = createBitcoinCoreChain(runtime, { network, rpc, isCurrent: options.isCurrent });
    return { network, options, chain, provider };
}

export function createBitcoinChainTransport(runtime, config) {
    return openTransport(runtime, config).chain;
}

export function createBitcoinChain(runtime, config) {
    const { network, options, chain, provider } = openTransport(runtime, config);
    const ordinals = createOrdinalsClassifier(runtime, { network, chain,
        url: provider ? provider.ordUrl : runtime.ord?.(network),
        fetcher: options.fetcher, isCurrent: options.isCurrent });
    return Object.freeze({ ...chain, classifyOutputs: ordinals.classifyOutputs,
        close() { ordinals.close(); chain.close(); } });
}
