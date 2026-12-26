import { execFile } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { promisify } from 'node:util';
import { BITCOIN_GENESIS } from './identity.js';

const execute = promisify(execFile);

// Host-only, disconnected regtest. The standalone reader owns proof verification
// and block reconciliation. A caller cannot select a command, node or network.
export async function readBitcoinVault(historyPath) {
    if (typeof historyPath !== 'string' || !isAbsolute(historyPath)) throw new Error('absolute public vault history path required');
    const { stdout } = await execute('glyphteck-bitcoin-reader', [historyPath], {
        env: { PATH: process.env.PATH }, encoding: 'utf8', maxBuffer: 256 * 1024,
    });
    return vaultReport(stdout);
}

export function vaultReport(stdout) {
    const report = JSON.parse(stdout);
    const history = report?.history;
    const settlement = report?.settlement;
    if (history?.network !== 'REGTEST' || history.genesisHash !== BITCOIN_GENESIS.REGTEST
        || ![history.firstBlock, history.tip, report.noteRoot].every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash))
        || ![history.blocks, history.spends, history.publications].every(count => Number.isSafeInteger(count) && count > 0)
        || ![report.commitments, report.backingSats, report.backingOutputs, report.liveOutputs, report.liveSats,
            report.vbytes, report.minerSats, report.publisherNetSats].every(value => Number.isSafeInteger(value) && value >= 0)
        || ![settlement?.height, settlement?.transfers, settlement?.transcript_bytes, settlement?.envelope_bytes,
            settlement?.proof_bytes, settlement?.vbytes, settlement?.miner_sats, settlement?.publisher_sats]
            .every(value => Number.isSafeInteger(value) && value > 0)
        || settlement.height > history.blocks || settlement.miner_sats > report.minerSats || settlement.vbytes > report.vbytes
        || settlement.proof_bytes > settlement.envelope_bytes || settlement.envelope_bytes > settlement.transcript_bytes
        || !Array.isArray(settlement.payouts) || !settlement.payouts.length
        || !settlement.payouts.every(coin => typeof coin?.point === 'string' && /^[0-9a-f]{64}:(0|[1-9]\d*)$/u.test(coin.point)
            && Number.isSafeInteger(coin.output?.value) && coin.output.value > 0
            && typeof coin.output.script_pubkey === 'string' && /^0020[0-9a-f]{64}$/u.test(coin.output.script_pubkey))) {
        throw new Error('invalid regtest vault report');
    }
    return report;
}
