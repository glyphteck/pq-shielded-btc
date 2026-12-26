import { test } from 'node:test';
import assert from 'node:assert/strict';
import { BITCOIN_GENESIS } from '../js/identity.js';
import { vaultReport } from '../js/vault.js';

test('a vault report describes verified public backing separately from any account balance', () => {
    const history = { network: 'REGTEST', genesisHash: BITCOIN_GENESIS.REGTEST, firstBlock: '01'.repeat(32),
        blocks: 3, tip: '03'.repeat(32), spends: 2, publications: 1 };
    const settlement = { height: 2, transfers: 1, transcript_bytes: 140, envelope_bytes: 120, proof_bytes: 100,
        vbytes: 180, miner_sats: 90, publisher_sats: 25,
        payouts: [{ point: '05'.repeat(32) + ':0', output: { value: 500, script_pubkey: '0020' + '06'.repeat(32) } }] };
    const report = { history, noteRoot: '04'.repeat(32), commitments: 1, backingSats: 0, backingOutputs: 0,
        liveOutputs: 2, liveSats: 700, vbytes: 200, minerSats: 100, publisherNetSats: 20, settlement };
    assert.deepEqual(vaultReport(JSON.stringify(report)), report);
    const [payout] = settlement.payouts;
    for (const change of [{ history: { ...history, network: 'MAINNET' } }, { history: { ...history, genesisHash: BITCOIN_GENESIS.MAINNET } },
        { history: { ...history, publications: 0 } }, { noteRoot: '' }, { backingSats: -1 }, { settlement: null },
        { settlement: { ...settlement, payouts: [] } }, { settlement: { ...settlement, payouts: [{}] } },
        { settlement: { ...settlement, payouts: [{ ...payout, point: payout.point + '0' }] } },
        { settlement: { ...settlement, payouts: [{ ...payout, output: { ...payout.output, script_pubkey: '0020' } }] } },
        { settlement: { ...settlement, height: history.blocks + 1 } }, { settlement: { ...settlement, proof_bytes: 125 } }]) {
        assert.throws(() => vaultReport(JSON.stringify({ ...report, ...change })), /invalid regtest vault report/u);
    }
});
