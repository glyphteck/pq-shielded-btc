import { brotliDecompress, gunzip, inflate } from 'node:zlib';

export const MAX_BITCOIN_CONTENT_BYTES = 4_000_000;
export const MAX_DECODED_BITCOIN_CONTENT_BYTES = 32 * 1024 * 1024;
export const MAX_BITCOIN_CONTENT_ENCODING_LAYERS = 4;

const TOKEN = /^[!#$%&'*+.^_`|~0-9a-z-]+$/iu;
const DECODERS = Object.freeze({ br: brotliDecompress, gzip: gunzip, deflate: inflate });
const encodingError = () => Object.assign(new Error('bitcoin content encoding unsupported or invalid'), { code: 'bitcoin/content-encoding' });
const limitError = () => Object.assign(new Error('bitcoin content exceeds its decoding budget'), { code: 'bitcoin/content-limit' });
const changed = () => Object.assign(new Error('bitcoin content owner changed'), { code: 'BITCOIN_REQUEST_CHANGED' });

function encodings(value) {
    if (value === undefined || value === null || value === '') return [];
    if (typeof value !== 'string' || value.length > 1024) throw encodingError();
    const layers = value.split(',').map(token => token.replace(/^[ \t]+|[ \t]+$/gu, '').toLowerCase());
    if (layers.length === 1 && layers[0] === '') return [];
    if (layers.length > MAX_BITCOIN_CONTENT_ENCODING_LAYERS) throw limitError();
    if (layers.some(token => !TOKEN.test(token) || token !== 'identity' && !Object.hasOwn(DECODERS, token))) throw encodingError();
    return layers.reverse();
}

// Node's strict finish flush rejects truncated streams. Its consumed input count
// also detects otherwise tolerated suffixes, including gzip's zero padding.
// HTTP lists describe application order, so decoding walks them in reverse.
export async function decodeBitcoinContent(bytes, encoding, { isCurrent = () => true } = {}) {
    if (!(bytes instanceof Uint8Array) || typeof isCurrent !== 'function') throw encodingError();
    if (bytes.byteLength > MAX_BITCOIN_CONTENT_BYTES) throw limitError();
    const current = () => { if (!isCurrent()) throw changed(); };
    current();
    const layers = encodings(encoding);
    let content = Uint8Array.from(bytes), produced = 0;
    try {
        for (const layer of layers) {
            current();
            if (layer === 'identity') continue;
            let decoded;
            try {
                decoded = await new Promise((resolve, reject) => DECODERS[layer](content, {
                    info: true, maxOutputLength: Math.max(1, MAX_DECODED_BITCOIN_CONTENT_BYTES - produced),
                }, (error, value) => error ? reject(error) : resolve(value)));
                current();
                if (!(decoded?.buffer instanceof Uint8Array) || decoded.engine?.bytesWritten !== content.byteLength) throw encodingError();
                produced += decoded.buffer.byteLength;
                if (produced > MAX_DECODED_BITCOIN_CONTENT_BYTES) throw limitError();
                const next = Uint8Array.from(decoded.buffer);
                content.fill(0); content = next;
            } catch (error) {
                current();
                if (error?.code === 'ERR_BUFFER_TOO_LARGE') throw limitError();
                if (['BITCOIN_REQUEST_CHANGED', 'bitcoin/content-limit', 'bitcoin/content-encoding'].includes(error?.code)) throw error;
                throw encodingError();
            } finally { decoded?.buffer?.fill(0); }
        }
        current();
        const result = content; content = null;
        return result;
    } finally { content?.fill(0); }
}
