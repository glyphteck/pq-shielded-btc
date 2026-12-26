import { toHex, fromHex } from './bytes.js';

export async function runBitcoinInventory(bindings, command, input, dispatch) {
    const { BitcoinInventory } = bindings;
    const owner = new BitcoinInventory(command, input);
    try {
        const mutate = state => owner.mutate(state, Date.now());
        let response;
        for (;;) {
            const request = owner.next(response);
            if (request.method === 'done') return request.value;
            const observed = await dispatch(request.method, request.args, mutate);
            response = observed ?? null;
        }
    } finally { owner.free(); }
}

export function runBitcoinSigner(bindings, command, input, effects) {
    const { BitcoinInventory } = bindings;
    const owner = new BitcoinInventory(command, input);
    try {
        let response;
        for (;;) {
            const request = owner.next(response);
            if (request.method === 'done') return request.value;
            response = effects[request.method](...request.args);
        }
    } finally { owner.free(); }
}

export function bitcoinSignature(keys, method, digest, ref) {
    const signature = keys[method](fromHex(digest), ref);
    return signature instanceof Uint8Array ? toHex(signature) : null;
}
