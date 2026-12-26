import { Buffer } from 'node:buffer';
import { open } from 'node:fs/promises';
import { extname } from 'node:path';

// Admission and the byte limit come from the same Rust rules as the wallet.
// Always bound the read, even if the file grows between stat and read.
export function createBitcoinPublicationFiles({ bitcoinInventoryRule }) {
    return Object.freeze({
        async read(path, { contentType, mimeTypes = {} } = {}) {
            const file = await open(path, 'r');
            try {
                const metadata = await file.stat();
                const observation = { file: metadata.isFile(), size: metadata.size, contentType, extension: extname(path), mimeTypes };
                const type = bitcoinInventoryRule('publicationFile', observation);
                const bytes = new Uint8Array(bitcoinInventoryRule('publicationLimit', {}) + 1);
                let size = 0;
                while (size < bytes.length) {
                    const read = await file.read(bytes, size, bytes.length - size, size);
                    if (!read.bytesRead) break;
                    size += read.bytesRead;
                }
                bitcoinInventoryRule('publicationFile', { ...observation, size });
                return { contentType: type, bytes: bytes.slice(0, size) };
            } finally { await file.close(); }
        },
        decodeBase64(value) {
            if (typeof value !== 'string') throw new Error('invalid bitcoin publication bytes');
            bitcoinInventoryRule('payloadSize', Buffer.byteLength(value, 'base64'));
            const bytes = Buffer.from(value, 'base64');
            if (bytes.toString('base64') !== value) throw new Error('invalid bitcoin publication bytes');
            return new Uint8Array(bytes);
        },
    });
}
