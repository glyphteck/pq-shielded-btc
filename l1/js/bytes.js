// Retain the alphabet, never a wallet's entropy or a transaction.
let pairs;
export function toHex(bytes) {
    const table = pairs ??= Array.from({ length: 256 }, (_, b) => b.toString(16).padStart(2, '0'));
    let result = '';
    for (let i = 0; i < bytes.length; i++) result += table[bytes[i]];
    return result;
}

export function fromHex(text) {
    if (typeof text !== 'string' || text.length % 2 || /[^a-f0-9]/iu.test(text)) throw new Error('invalid hex');
    const bytes = new Uint8Array(text.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
    return bytes;
}

// Enforce each RPC/Esplora/ord limit against the decoded response stream,
// independent of Content-Length and HTTP compression.
export async function readResponse(response, limit) {
    if (!response.body) throw new Error('bitcoin response body missing');
    const reader = response.body.getReader();
    const parts = [];
    let length = 0;
    try {
        for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            length += value.byteLength;
            if (length > limit) throw new Error('bitcoin response too large');
            if (value.byteLength) parts.push(value);
        }
    } catch (error) {
        await reader.cancel().catch(() => {});
        throw error;
    } finally { reader.releaseLock(); }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const part of parts) { bytes.set(part, offset); offset += part.byteLength; }
    return bytes;
}
