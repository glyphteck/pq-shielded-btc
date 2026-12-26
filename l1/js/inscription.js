import { bitcoinSignerPort } from './wallet.js';

export function createBitcoinInscription(runtime, { network, keys }) {
    const { execute } = bitcoinSignerPort(runtime, network, keys, true);
    return Object.freeze({
        prepare: plan => execute('revealPrepare', { plan }),
        sign: (plan, source) => execute('revealSign', { plan, source }),
        verify: (hex, plan, source) => execute('revealVerify', { hex, plan, source }),
        findFunding: (plan, hex, txid) => execute('revealFunding', { plan, hex, txid }),
    });
}
