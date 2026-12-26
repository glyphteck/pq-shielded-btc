export function createBitcoinDataReader(runtime, {
    providers, fetcher, decodeBitcoinContent, isCurrent = () => true, createChain = runtime.createBitcoinChain,
} = {}) {
    let closed = false;
    const chains = new Map();
    const active = () => !closed && isCurrent();
    const current = () => { if (!active()) throw new Error('bitcoin data reader closed'); };
    return Object.freeze({
        async read(input) {
            current();
            const read = runtime.openBitcoinRead(input, decodeBitcoinContent);
            try {
                const network = read.network;
                if (!chains.has(network)) chains.set(network, createChain({ network, providers, fetcher, isCurrent: active }));
                const chain = chains.get(network);
                for (;;) {
                    const step = read.request();
                    if (step.method === 'done') { current(); return step.value; }
                    const value = step.method === 'decode'
                        ? await decodeBitcoinContent(...step.args, { isCurrent: active })
                        : await chain[step.method](...step.args);
                    current();
                    read.accept(value);
                }
            } finally { read.free(); }
        },
        close() { closed = true; for (const chain of chains.values()) chain.close(); chains.clear(); },
    });
}
