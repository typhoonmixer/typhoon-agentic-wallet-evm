// Exercise signing with Anvil's independent typed-data encoder on its local test keys.
import assert from 'node:assert/strict'
import * as v from '../typhoon-agentic-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agentic-wallet-evm/scripts/wallet.mjs'

export async function checkOwnerActions({ req, send, registry, rpc }) {
  assert.equal(BigInt(await req('eth_chainId')), 31337n)
  const [, , , key] = await req('eth_accounts')
  const { w, ws, bytes } = t
  const wordHex = (x) => '0x' + BigInt(x).toString(16).padStart(64, '0')
  const byteArg = (hex) => bytes(v.hexToBytes(hex))
  const sign = async (target, primaryType, fields, message) => {
    const asFields = (map) => Object.entries(map).map(([name, type]) => ({ name, type }))
    const data = {
      domain: { name: 'Typhoon', version: '1', chainId: 31337, verifyingContract: target },
      primaryType,
      types: {
        EIP712Domain: asFields({
          name: 'string',
          version: 'string',
          chainId: 'uint256',
          verifyingContract: 'address',
        }),
        [primaryType]: asFields(fields),
      },
      message,
    }
    return byteArg(await req('eth_signTypedData_v4', key, JSON.stringify(data)))
  }
  const config = {
    owner: key,
    linkedWallet: t.address(0),
    agent: t.address(63),
    viewingCommitment: wordHex(11),
    policyCommitment: wordHex(12),
    name: [1, 2, 3, 4, 5, 6, 7, 8].map(wordHex),
  }
  const encrypted = '0x' + '34'.repeat(36 * 32 + 28)
  const createSig = await sign(
    registry,
    'CreateVault',
    {
      owner: 'address',
      linkedWallet: 'address',
      agent: 'address',
      viewingCommitment: 'bytes32',
      policyCommitment: 'bytes32',
      name: 'bytes32[8]',
      encrypted: 'bytes',
      nonce: 'uint256',
    },
    { ...config, encrypted, nonce: 0 },
  )
  const create = v.encodeCall(
    'createVaultSigned((address,address,address,bytes32,bytes32,bytes32[8]),bytes,bytes)',
    [...Object.values(config).flat().map(w), byteArg(encrypted), createSig],
  )
  const receipt = await send(registry, create)
  const vault = t.address(receipt.logs.at(-1).topics[1])
  const read = async (method) => (await t.read(rpc, vault, method))[0]
  assert.equal(await read('owner()'), BigInt(key))
  assert.equal(await read('linkedWallet()'), 0n)
  const pause = await sign(
    vault,
    'SetPaused',
    { paused: 'bool', nonce: 'uint256' },
    { paused: true, nonce: 0 },
  )
  await send(vault, v.encodeCall('setPausedSigned(bool,bytes)', [w(1), pause]))
  assert.equal(await read('paused()'), 1n)
  const agent = t.address(81)
  const rotate = await sign(
    vault,
    'SetAgent',
    { agent: 'address', nonce: 'uint256' },
    { agent, nonce: 1 },
  )
  await send(vault, v.encodeCall('rotateAgentSigned(address,bytes)', [w(agent), rotate]))
  assert.equal(await read('agent()'), BigInt(agent))
  const name = config.name.toReversed()
  const rename = await sign(
    vault,
    'SetName',
    { name: 'bytes32[8]', nonce: 'uint256' },
    { name, nonce: 2 },
  )
  await send(vault, v.encodeCall('setNameSigned(bytes32[8],bytes)', [...name.map(w), rename]))
  assert.equal(await read('getName()'), BigInt(name[0]))
  const contacts = [13, 15, 20].map(wordHex)
  const commitment = wordHex(33)
  const policy = await sign(
    registry,
    'SetGuardrails',
    {
      vault: 'address',
      commitment: 'bytes32',
      encrypted: 'bytes',
      contacts: 'bytes32[]',
      version: 'uint64',
    },
    { vault, commitment, encrypted, contacts, version: 1 },
  )
  await send(
    registry,
    v.encodeCall('replacePolicySigned(address,bytes32,bytes,bytes32[],bytes)', [
      w(vault),
      w(commitment),
      byteArg(encrypted),
      ws(contacts.map(BigInt)),
      policy,
    ]),
  )
  assert.equal(await read('ownerNonce()'), 3n)
  assert.equal(await read('guardrailsVersion()'), 2n)
  console.log('Verified EIP-712 creation, pause, rotation, name and policy via a relay')
}
