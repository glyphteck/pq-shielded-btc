// Validate supplied options and capture file bytes before an asynchronous key
// unlock. Approval calls pass the original review to the durable journal.
const networked = [
    'address', 'balance', 'utxos', 'inscriptions',
    'preparePayment', 'prepareInscriptionTransfer', 'preparePublication',
];
export const escrowRequests = Object.freeze([
    'escrowParticipant', 'offerEscrow', 'acceptEscrow', 'escrows', 'escrow',
    'prepareEscrowFunding', 'prepareEscrowSettlement', 'settleEscrow',
]);
export const escrowReviews = Object.freeze(['fundEscrow', 'approveEscrowSettlement']);
const options = ['createWallet', 'operations', ...escrowRequests, ...escrowReviews];
export const BITCOIN_WALLET_METHODS = Object.freeze([
    ...networked, ...options, 'wallets', 'renameWallet', 'burnWallet', 'sendPayment',
    'sendInscriptionTransfer', 'publish', 'resume', 'operation', 'cancelOperation', 'cancelRetirement',
]);

export function createBitcoinWalletActions(bindings, withWallets) {
    return Object.freeze(Object.fromEntries(BITCOIN_WALLET_METHODS.map(method => {
        if (networked.includes(method)) {
            return [method, async input => {
                const admitted = bindings.bitcoin_sdk_input(method, input);
                return withWallets((wallets, network) => wallets[method]({
                    ...admitted, network: bindings.bitcoin_request_network(admitted.network, network, undefined),
                }));
            }];
        }
        if (options.includes(method)) {
            return [method, async input => {
                const admitted = bindings.bitcoin_sdk_input(method, input);
                return withWallets(wallets => wallets[method](admitted));
            }];
        }
        return [method, (...args) => withWallets(wallets => wallets[method](...args))];
    })));
}
