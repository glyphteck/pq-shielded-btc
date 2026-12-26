const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Canonical key order also applies to numeric-looking operation IDs. A
// JSON.stringify replacer that constructs a new object would re-order them.
function manifestJson(value) {
    if (value === null || typeof value === 'string' || typeof value === 'boolean' || Number.isFinite(value)) {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) return '[' + value.map(manifestJson).join(',') + ']';
    if (typeof value !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
        throw error('INVALID', 'bitcoin manifest requires plain json');
    }
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + manifestJson(value[key])).join(',') + '}';
}

const error = (code, message) => Object.assign(new Error(message), { code: `BITCOIN_STORE_${code}` });
function immutable(value) {
    if (value && typeof value === 'object' && !Object.isFrozen(value)) {
        for (const child of Object.values(value)) immutable(child);
        Object.freeze(value);
    }
    return value;
}
function parse(bytes) {
    try { return JSON.parse(decoder.decode(bytes)); } finally { bytes.fill(0); }
}

// The account serializes effects and revokes both handles on lock. Rust owns
// every decision about object identity, revisions, authentication and retries.
export function createBitcoinStore(bindings, { masterSeed, uid, objects, isCurrent = () => true }, maxObjectBytes = 1024 * 1024, application) {
    if ((application !== undefined && typeof application !== 'string') ||
        !(masterSeed instanceof Uint8Array) || typeof uid !== 'string' || typeof isCurrent !== 'function' ||
        !Number.isSafeInteger(maxObjectBytes) || maxObjectBytes < 1 || maxObjectBytes > 0xffffffff) {
        throw error('INVALID', 'bitcoin store identity required');
    }
    const input = Uint8Array.from(masterSeed);
    const { BitcoinStore } = bindings;
    let owner, operation, tail = Promise.resolve();
    try { owner = new BitcoinStore(input, uid, maxObjectBytes, application); } finally { input.fill(0); }
    function current() {
        if (!owner || !isCurrent()) throw error('CLOSED', 'bitcoin store account is locked or changed');
    }
    function release() { operation?.free(); operation = null; }
    async function execute(command, mutate) {
        current();
        operation = owner.start(command);
        let reply, failure;
        try {
            for (;;) {
                current();
                const { method, reference, bytes, version, value } = operation.next(reply);
                reply?.mutated?.fill(0);
                if (method === 'done') return value;
                if (method === 'mutate') {
                    const next = mutate(parse(bytes));
                    if (next?.then) throw error('INVALID', 'bitcoin manifest mutator must be synchronous and pure');
                    reply = { mutated: encoder.encode(manifestJson(next)) };
                    continue;
                }
                if (typeof objects?.[method] !== 'function') throw error('UNAVAILABLE', 'bitcoin object storage unavailable');
                try {
                    if (method === 'read') {
                        const stored = await objects.read(reference);
                        if (stored !== null && !(stored?.bytes instanceof Uint8Array)) throw error('INVALID', 'invalid encrypted bitcoin object');
                        reply = { read: stored };
                    } else {
                        if (method === 'write') await objects.write(reference, bytes, version);
                        else if (method === 'remove') await objects.remove(reference, version);
                        else throw error('INVALID', 'unknown bitcoin storage request');
                        reply = 'applied';
                    }
                    failure = null;
                } catch (cause) {
                    current();
                    if (method === 'read' && !failure) throw cause;
                    failure = cause;
                    reply = cause?.code === 'OBJECT_CONFLICT' ? 'conflict' : 'unknown';
                }
            }
        } catch (cause) {
            if (failure && cause?.code === 'BITCOIN_STORE_OUTCOME_UNKNOWN') cause.cause = failure;
            throw cause;
        } finally { reply?.mutated?.fill(0); release(); }
    }
    function dispatch(command, mutate) {
        const work = tail.then(() => execute(command, mutate));
        tail = work.catch(() => {});
        return work;
    }
    return Object.freeze({
        read: async () => immutable(parse(await dispatch('read'))),
        async update(mutate, { expectedRevision } = {}) {
            current();
            if (typeof mutate !== 'function') throw error('INVALID', 'bitcoin manifest mutator required');
            if (expectedRevision === null) throw error('INVALID', 'bitcoin manifest expected revision is invalid');
            return immutable(parse(await dispatch({ update: expectedRevision }, mutate)));
        },
        async putBlob(bytes) {
            current();
            if (!(bytes instanceof Uint8Array)) throw error('INVALID', 'bitcoin blob bytes required');
            const copy = Uint8Array.from(bytes);
            try { return immutable(await dispatch({ putBlob: copy })); } finally { copy.fill(0); }
        },
        readBlob: value => dispatch({ readBlob: value }),
        removeBlob: value => dispatch({ removeBlob: value }),
        async putDocument(value) {
            const bytes = encoder.encode(JSON.stringify(value));
            try { return immutable(await dispatch({ putDocument: bytes })); } finally { bytes.fill(0); }
        },
        readDocument: async value => parse(await dispatch({ readDocument: value })),
        close() { release(); owner?.free(); owner = null; },
    });
}
