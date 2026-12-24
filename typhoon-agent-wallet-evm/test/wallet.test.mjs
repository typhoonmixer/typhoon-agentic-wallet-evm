import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import * as t from '../scripts/wallet.mjs'
import * as v from '../vendor/veil/index.js'

const policy = {
  expiry: 0,
  windowBlocks: 100,
  maxTransactions: 3,
  allowWithdraw: false,
  recipients: [t.address(3)],
  tokens: [{ address: t.address(1), perTx: 11, perWindow: 20 }],
}
const k = v.randomFelt()

test('encrypted policy opens locally and rejects changed commitment, ciphertext or key', () => {
  const p = t.encodePolicy(policy)
  const hash = t.policyHash(p)
  const enc = t.encryptPolicy(p, k)
  assert.deepEqual(t.decryptPolicy(enc, k, hash), p)
  assert.throws(() => t.decryptPolicy(enc, k + 1n, hash))
  assert.throws(() => t.decryptPolicy(enc, k, hash + 1n))
  enc[20] ^= 2
  assert.throws(() => t.decryptPolicy(enc, k, hash))
})
test('rejects duplicate tokens, invalid periods and unsafe JS numbers', () => {
  assert.throws(() => t.encodePolicy({ ...policy, tokens: [...policy.tokens, ...policy.tokens] }))
  assert.throws(() => t.encodePolicy({ ...policy, windowBlocks: 0 }))
  assert.throws(() => t.encodePolicy({ ...policy, expiry: Number.MAX_SAFE_INTEGER + 1 }))
})
test('one token base unit survives decimal conversion', () => {
  for (const decimals of [0, 6, 8, 18])
    for (const amount of [1n, 1000000n, 12345000n, 2n ** 128n - 1n])
      assert.equal(t.units(t.format(amount, decimals), decimals), amount)
  for (const s of ['1e5', '-5', '0', '0.001', '0x2', '1.']) assert.throws(() => t.units(s, 2))
})
test('address validation checks malformed, zero and mixed-case checksum errors', () => {
  assert.equal(t.checkAddress(t.address(10)), 10n)
  for (const s of ['0x123', t.address(0), '0x002522Fb553A55A7E1335601A978dac43432c400'])
    assert.throws(() => t.checkAddress(s))
})
test('expiry, count, allowlist and caps are enforced together', () => {
  const p = t.encodePolicy(policy)
  const l = t.limits(p, [201n, 2n, 1n, 15n, 0n, 0n, 0n, 0n, 0n, 0n, 0n], 260n)
  assert.equal(l.rules[0].next, 5n)
  assert.equal(l.resetBlock, 300n)
  t.preflight(l, 3, 1n, 3n, 5n)
  assert.throws(() => t.preflight(l, 3, 1n, 3n, 6n), /TY_WINDOW/)
  assert.throws(() => t.preflight(l, 3, 1n, 4n, 1n), /TY_RECIPIENT/)
  assert.throws(() => t.preflight(l, 3, 1n, 3n, 12n), /TY_PER_TX/)
  assert.throws(() => t.preflight(l, 4, 1n, 3n, 1n), /TY_WITHDRAW/)
  assert.throws(() => t.preflight(l, 3, 2n, 3n, 1n), /TY_TOKEN/)
  assert.throws(() => t.preflight({ ...l, expired: true }, 3, 1n, 3n, 1n), /TY_EXPIRED/)
  assert.throws(() => t.preflight({ ...l, remainingTransactions: 0n }, 3, 1n, 3n, 1n), /TY_COUNT/)
})
test('registration does not call RPC or expose the viewing key as public calldata', async () => {
  const signer = v.privateKeySigner(v.randomFelt())
  const request = await t.requestFor(
    { signer, chain: 1n, vault: 42n, pool: 52n, role: 0n, seq: 1n, k, reader: { block: 23n } },
    1,
  )
  assert.equal(request.block, 23)
  // the pool's own derive, signed through Veil's account opt-in as the vault's agent
  assert.equal(request.calldata.slice(0, 10), v.functionSelector(v.deriveSignature('register_viewing_key')))
  const call = v.decodeDerive(request.calldata)
  assert.equal(call.name, 'register_viewing_key')
  assert.equal(call.params.user, 42n)
  assert.equal(call.signature[0], t.ACCOUNT_AUTH)
  assert.equal(call.signature[1], 0n)
  assert.equal(call.signature.length, 7)
  assert.ok(
    !t.createVaultCall(signer.address, k, t.encodePolicy(policy)).includes(v.bytesToHex(v.word(k))),
  )
})
test('an agent never signs a withdrawal', async () => {
  const signer = v.privateKeySigner(v.randomFelt())
  await assert.rejects(
    t.requestFor({ signer, chain: 1n, vault: 42n, pool: 52n, role: 0n, seq: 1n, k, reader: { block: 23n }, registered: true }, 4, 1n, 2n, 3n),
    /TY_PRIVATE_ONLY/,
  )
})
test('a guarded transfer statement must carry exactly the registry record at this sequence', () => {
  const d = { pool: '0x' + '52'.padStart(40, '0'), vault: '0x' + '2a'.padStart(40, '0'), registryTyphoon: '0x' + '77'.padStart(40, '0'), typhoonProgram: '0x99' }
  const transfer = Array(21).fill(0n)
  const nulls = [1n, 5n]
  const record = [t.DOMAIN, 42n, 3n, 9n, ...Array(11).fill(1n)]
  const payload = [...transfer, ...nulls, 0x77n, 100n, 15n, 0n, ...record]
  const st = { pool: d.pool, facts: [0, 0, 0x99, 0, 100, 0, 0, 1, 0].map(String), payload: payload.map(String) }
  t.checkStatement(d, 3, 3n, st)
  assert.throws(() => t.checkStatement(d, 3, 4n, st), /Unexpected proven action/)
  const other = { ...st, payload: [...transfer, ...nulls, 0x78n, 100n, 15n, 0n, ...record].map(String) }
  assert.throws(() => t.checkStatement(d, 3, 3n, other), /Unexpected proven action/)
  const appended = { ...st, payload: [...transfer, ...nulls, 0x77n, 100n, 15n, 1n, ...record, 5n].map(String) }
  assert.throws(() => t.checkStatement(d, 3, 3n, appended), /Unexpected proven action/)
  assert.throws(() => t.checkStatement(d, 3, 3n, { ...st, facts: [0, 0, 0x98, 0, 100, 0, 0, 1, 0].map(String) }), /Unexpected proof/)
})
test('no setup, world-readable setup and unknown flags fail without submitting', () => {
  const dir = mkdtempSync(tmpdir() + '/typhoon-skill-')
  const file = dir + '/setup.secret.json'
  const run = (...args) =>
    spawnSync(process.execPath, ['scripts/typhoon-evm.mjs', ...args], {
      encoding: 'utf8',
      env: { TYPHOON_EVM_SETUP: file, PATH: process.env.PATH },
    })
  try {
    assert.match(run('status').stderr, /Missing private/)
    writeFileSync(file, '{}', { mode: 0o644 })
    if (process.platform !== 'win32') assert.match(run('limits').stderr, /private user-owned/)
    assert.equal(run('balance', t.address(1), '--send').status, 1)
    assert.equal(run('transfer', '--unexpected-flag').status, 1)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('zero cap is zero, and spending follows the asset through rule changes',()=>{
  const rule={address:t.address(2),perTx:0,perWindow:0}
  const p=t.encodePolicy({...policy,tokens:[rule,...policy.tokens]})
  const limits=t.limits(p,[201n,1n,1n,19n,0n,0n,0n,0n,0n,0n,0n],250n)
  assert.equal(limits.rules[0].next,0n)
  assert.equal(limits.rules[1].next,1n)
  assert.throws(()=>t.preflight(limits,3,2n,3n,1n),/TY_PER_TX/)
  assert.throws(()=>t.encodePolicy({...policy,tokens:[{...rule,perTx:1}]}))
})
