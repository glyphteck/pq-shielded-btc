import { runBitcoinInventory, runBitcoinSigner } from './engine.js';
import { createBitcoinKeys } from './keys.js';
import { createBitcoinWallet } from './wallet.js';
import { createBitcoinInscription } from './inscription.js';
import { createBitcoinWalletActions } from './actions.js';
import { createBitcoinWallets } from './wallets.js';
import { createBitcoinStore } from './store.js';
import { createBitcoinChain, createBitcoinChainTransport } from './provider.js';
import { createBitcoinCoreChain } from './core.js';
import { createWalletChain } from './esplora.js';
import { createOrdinalsClassifier } from './ordinals.js';
import { createBitcoinDataReader } from './reader.js';

export { BITCOIN_WALLET_METHODS } from './actions.js';
export { BITCOIN_GENESIS } from './identity.js';
export { createChainAdmission, chainAdmissionFor } from './admission.js';
export { createBitcoinCoreRpc } from './rpc.js';
export { bitcoinOrdinalsUrl } from './ordinals.js';

function createTimerYield() {
    let started = Date.now();
    return async () => {
        const elapsed = Date.now() - started;
        if (elapsed >= 0 && elapsed < 8) return;
        await new Promise(resolve => setTimeout(resolve, 0));
        started = Date.now();
    };
}

// The host supplies a wasm-bindgen module. Binding this factory neither reads
// the module's exports nor opens a wallet, reads a cookie or queries a provider.
export function createBitcoinL1(bindings, {
    esplora, ord, createWorkYield = createTimerYield, maxObjectBytes, application,
} = {}) {
    if (application !== undefined && typeof application !== 'string') throw new Error('invalid bitcoin application');
    const runtime = Object.freeze({
        esplora, ord, createWorkYield, application,
        bitcoinInventoryRule: (command, input) => bindings.bitcoin_inventory_rule(command, input),
        runBitcoinInventory: (command, input, dispatch) => runBitcoinInventory(bindings, command, input, dispatch),
        runBitcoinSigner: (command, input, effects) => runBitcoinSigner(bindings, command, input, effects),
        openBitcoinKeys: (entropy, network) => new bindings.BitcoinKeys(entropy, network, application),
        openBitcoinRead: (input, decoder) => new bindings.BitcoinRead(input, decoder),
        createBitcoinKeys: (entropy, network) => createBitcoinKeys(runtime, entropy, network),
        createBitcoinWallet: options => createBitcoinWallet(runtime, options),
        createBitcoinChain: options => createBitcoinChain(runtime, options),
    });
    return Object.freeze({
        bitcoinInventoryRule: runtime.bitcoinInventoryRule,
        bitcoinContentHash: text => bindings.bitcoinContentHash(new TextEncoder().encode(text)),
        createBitcoinWalletActions: withWallets => createBitcoinWalletActions(bindings, withWallets),
        bitcoinRequestNetwork: (network, session, configured) => bindings.bitcoin_request_network(network, session, configured),
        extractBitcoinData(input) { return bindings.bitcoin_extract(input, arguments.length); },
        createBitcoinDataReader: options => createBitcoinDataReader(runtime, options),
        openBitcoinKeys: runtime.openBitcoinKeys,
        createBitcoinKeys: runtime.createBitcoinKeys,
        createBitcoinWallet: runtime.createBitcoinWallet,
        createBitcoinInscription: options => createBitcoinInscription(runtime, options),
        createBitcoinStore: options => createBitcoinStore(bindings, options, maxObjectBytes, application),
        createBitcoinWallets: options => createBitcoinWallets(runtime, options),
        createBitcoinChain: runtime.createBitcoinChain,
        createBitcoinChainTransport: options => createBitcoinChainTransport(runtime, options),
        createBitcoinCoreChain: options => createBitcoinCoreChain(runtime, options),
        createWalletChain: options => createWalletChain(runtime, options),
        createOrdinalsClassifier: options => createOrdinalsClassifier(runtime, options),
    });
}
