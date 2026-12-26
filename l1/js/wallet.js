import { bitcoinSignature } from './engine.js';

function frozen(value) {
    if (value && typeof value === 'object' && !Object.isFrozen(value)) {
        Object.values(value).forEach(frozen);
        Object.freeze(value);
    }
    return value;
}

// Only scoped key calls cross this port.
export function bitcoinSignerPort({ bitcoinInventoryRule, runBitcoinSigner }, network, keys, inscription = false) {
    const signer = inscription ? 'signScriptPath' : 'signTaproot';
    const walletPK = keys?.walletPK;
    bitcoinInventoryRule('signerOwner', { network, keyNetwork: keys?.network, walletPK, inscription,
        available: typeof keys?.publicKey === 'function' && typeof keys?.[signer] === 'function' });
    function current() {
        bitcoinInventoryRule('signerCurrent', { network, walletPK, keyNetwork: keys.network, keyPK: keys.walletPK, inscription,
            derived: inscription ? undefined : keys.publicKey({ change: 0, index: 0 }) });
    }
    function address(ref = { change: 0, index: 0 }) {
        const keyRef = Object.freeze(bitcoinInventoryRule('keyRef', ref));
        const publicKey = keys.publicKey(keyRef);
        return { keyRef, publicKey, ...bitcoinInventoryRule('keyAddress', { network, publicKey }) };
    }
    const effects = {
        address, publicKey: ref => keys.publicKey(ref),
        [inscription ? 'signReveal' : 'signPayment'](digest, ref) {
            return bitcoinSignature(keys, signer, digest, ref);
        },
    };
    return {
        address(ref) { current(); return frozen(address(ref)); },
        execute(command, input) {
            current();
            return frozen(runBitcoinSigner(command, { network, walletPK, ...input }, effects));
        },
    };
}

export function createBitcoinWallet(runtime, { network, keys }) {
    const { address, execute } = bitcoinSignerPort(runtime, network, keys);
    return Object.freeze({ address,
        inputCandidates: utxos => execute('paymentCandidates', { utxos }),
        prepare: input => execute('paymentPrepare', { input }),
        inscriptionTransfer: input => execute('transferPrepare', { input }),
        sign: plan => execute('paymentSign', { plan }),
        verify: (hex, plan) => execute('paymentVerify', { hex, plan }),
        spends: (hex, source) => Object.freeze(runtime.bitcoinInventoryRule('spends', { hex, source })),
    });
}
