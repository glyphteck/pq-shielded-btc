import genesis from '../bitcoingenesis.json' with { type: 'json' };

export const BITCOIN_GENESIS = Object.freeze(genesis);

export function bitcoinEndpoint(value, service) {
    if (typeof value !== 'string' || !value.length) throw new Error(`bitcoin ${service} endpoint required`);
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
        throw new Error(`invalid bitcoin ${service} endpoint`);
    }
    return url.toString().replace(/\/+$/u, '');
}

export function bitcoinChainIdentity({ bitcoinInventoryRule }, network, genesisHash, anchorHash) {
    const identity = bitcoinInventoryRule('providerIdentity', { network, genesisHash, anchorHash });
    Object.freeze(identity.anchor);
    return Object.freeze(identity);
}
