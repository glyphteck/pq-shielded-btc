const START_INTERVAL_MS = 1000;
const READ_BUDGET_MS = 120_000;
const MAX_READ_ATTEMPTS = 3;
const shared = new Map();
const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const changed = () => Object.assign(new Error('bitcoin request owner changed'), { code: 'BITCOIN_REQUEST_CHANGED' });
const limited = retryAt => Object.assign(new Error('bitcoin provider rate limit; retained work can be resumed'), {
    code: 'BITCOIN_RATE_LIMITED', status: 429, retryAt,
});

function retryTime(value, now) {
    if (typeof value !== 'string' || !value.trim()) return 0;
    if (/^\d+$/u.test(value.trim())) return Math.min(Number.MAX_SAFE_INTEGER, now + Number(value.trim()) * 1000);
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : 0;
}

// Only admission metadata is shared. No address, response, account or completed
// balance is cached. Clock ports let tests exercise the same production policy.
export function createChainAdmission({ now = Date.now, sleep = delay, random = Math.random } = {}) {
    let tail = Promise.resolve(), nextStart = 0, cooldown = 0, consecutiveLimits = 0;
    const current = ({ isCurrent = () => true, signal } = {}) => {
        if (signal?.aborted || !isCurrent()) throw changed();
    };
    const observe = response => {
        if (response.status !== 429) { consecutiveLimits = 0; return; }
        consecutiveLimits++;
        const backoff = Math.min(120_000, 30_000 * 2 ** Math.min(consecutiveLimits - 1, 2));
        cooldown = Math.max(cooldown, retryTime(response.headers?.get('retry-after'), now()), now() + backoff + Math.floor(random() * 1000));
    };
    const discard = async packet => {
        try { await packet.response.body?.cancel(); }
        catch { /* No failed response body may become wallet data. */ }
        finally { packet.finish(); }
    };
    async function waitUntilReady(options, deadline) {
        for (;;) {
            current(options);
            const remaining = deadline - now();
            if (remaining <= 0 || cooldown > deadline) throw limited(Math.max(cooldown, nextStart));
            const wait = Math.max(cooldown, nextStart) - now();
            if (wait <= 0) return;
            // Check retirement/lock while waiting, including a long server
            // Retry-After. An expired queue never dispatches a stale request.
            await sleep(Math.min(wait, remaining, 1000));
        }
    }
    function enqueue(task, options, deadline) {
        const work = tail.then(async () => {
            await waitUntilReady(options, deadline); current(options);
            nextStart = now() + START_INTERVAL_MS;
            const packet = await task();
            observe(packet.response);
            return packet;
        });
        // Release after fetch headers, before the caller consumes the response.
        // A status consumer can therefore make its nested block request.
        tail = work.then(() => {}, () => {});
        return work;
    }
    return Object.freeze({
        async read(task, options = {}) {
            current(options);
            const deadline = now() + READ_BUDGET_MS;
            for (let attempt = 0; attempt < MAX_READ_ATTEMPTS; attempt++) {
                const packet = await enqueue(task, options, deadline);
                if (packet.response.status !== 429) return packet;
                await discard(packet);
                if (attempt === MAX_READ_ATTEMPTS - 1 || cooldown >= deadline) throw limited(cooldown);
            }
            throw limited(cooldown);
        },
        async send(task, options = {}) {
            current(options);
            if (cooldown > now()) throw limited(cooldown);
            // Broadcast authority stays at the caller: never queue or retry a
            // POST. Its traffic still delays subsequent scheduled reads.
            nextStart = Math.max(nextStart, now() + START_INTERVAL_MS);
            const packet = await task(); observe(packet.response);
            if (packet.response.status === 429) { await discard(packet); throw limited(cooldown); }
            return packet;
        },
    });
}

export function chainAdmissionFor(origin) {
    if (!shared.has(origin)) shared.set(origin, createChainAdmission());
    return shared.get(origin);
}
