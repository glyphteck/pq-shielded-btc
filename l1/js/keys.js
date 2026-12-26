import { toHex } from './bytes.js';

export async function createBitcoinKeys({ bitcoinInventoryRule, openBitcoinKeys }, entropy, network) {
    if (!(entropy instanceof Uint8Array) || typeof network !== 'string') throw new Error('bitcoin wallet entropy and network required');
    const input = Uint8Array.from(entropy);
    let keys;
    try { keys = openBitcoinKeys(input, network); } finally { input.fill(0); }
    function current() {
        if (!keys) throw new Error('bitcoin wallet locked');
        return keys;
    }
    const publicKey = (ref = { change: 0, index: 0 }) => {
        current();
        const { change, index } = bitcoinInventoryRule('keyRef', ref);
        return toHex(current().address_key(change, index));
    };
    const signature = (digest, change, index, id) => {
        const owner = current();
        if (!(digest instanceof Uint8Array) || digest.length !== 32) throw new Error('invalid bitcoin signing digest');
        return owner.signature(change, index, id, digest);
    };
    let walletPK;
    try { walletPK = publicKey(); } catch (error) { keys.free(); throw error; }
    return Object.freeze({ network, walletPK, publicKey,
        inscriptionKeys: Object.freeze({ network, walletPK,
            publicKey(id) {
                const owner = current();
                bitcoinInventoryRule('revealKeyId', id);
                return toHex(owner.reveal_key(id));
            },
            signScriptPath(digest, id) {
                current();
                bitcoinInventoryRule('revealKeyId', id);
                return signature(digest, 0, 0, id);
            },
        }),
        signTaproot(digest, ref) {
            current();
            const { change, index } = bitcoinInventoryRule('keyRef', ref);
            return signature(digest, change, index);
        },
        close() { keys?.free(); keys = null; },
    });
}
