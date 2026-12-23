import test from 'node:test'
import assert from 'node:assert/strict'
import * as v from '../vendor/veil/index.js'
import { relayBody } from '../scripts/bnb.mjs'
test('relay only receives public settlement fields and a signature', async () => {
  const publicData = {
    chain_id: 97,
    pool: '0x1234',
    facts: [],
    payload: [],
    envelope: '0x1234',
  }
  const input = {
    ...publicData,
    viewingKey: 'private',
    policy: 'private',
    calldata: 'private',
    agentKey: 'private',
  }
  const signer = v.privateKeySigner('0x' + '01'.repeat(32))
  const data = await relayBody(input, signer)
  assert.deepEqual(data.statement, publicData)
  assert.match(data.signature, /^0x[0-9a-f]{130}$/)
  assert(!JSON.stringify(data).includes('private'))
})
