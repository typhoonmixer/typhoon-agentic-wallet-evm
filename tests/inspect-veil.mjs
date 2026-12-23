// Read-only. Run from any directory. Pin every read to the same Sepolia block.
import * as v from '../typhoon-agent-wallet-evm/vendor/veil/index.js'
import { address, load, read, json } from '../typhoon-agent-wallet-evm/scripts/wallet.mjs'
import assert from 'node:assert/strict'
const path = new URL('../deployments/sepolia-i/', import.meta.url)
const d = load(new URL('deployment.json', path))
const p = load(new URL('program.json', path))
const rpc = v.httpRpc(process.env.TYPHOON_EVM_RPC_URL || 'https://ethereum-sepolia-rpc.publicnode.com')
const chain = BigInt(await rpc.request('eth_chainId', []))
assert.equal(chain, BigInt(d.chain_id))
const tag = process.argv[2] ? v.hex(BigInt(process.argv[2])) : await rpc.request('eth_blockNumber', [])
const query = (sig, args = [], to = d.pool) => read(rpc, to, sig, args, tag)
const [verifier, program, os] = await query('proofConfig()')
assert.equal(verifier, BigInt(d.snip36_verifier))
assert.equal(program, BigInt(p.program_hash))
assert.equal(os, BigInt(p.os_config_hash))
const [direct] = await query('directAccess()')
const [paused] = await query('paused()')
const code = await rpc.batch(
  p.universe.map(({ address }) => ({ method: 'eth_getCode', params: [address, tag] })),
)
for (const [i, c] of code.entries())
  assert.equal(
    '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(c))),
    p.universe[i].code_hash,
    p.universe[i].address,
  )
const rows = []
// Keccak of TestnetToken's deployedBytecode.object from Veil's TestnetMocks.sol.
// Only two assets have named fields in the deployment. Find all instances of
// that same plain ERC-20 runtime in the checked program, regardless of order.
const plainTokenHash = '0x706a50f0f24b36221cf1c025dd0694c265b9903a6afa4e416ae40eb65e59c727'
const plain = new Set(p.universe.filter((c) => c.code_hash === plainTokenHash).map((c) => c.address.toLowerCase()))
for (const token of [d.token1, d.token2]) assert(plain.has(token.toLowerCase()))
for (const token of d.universe.filter((a) => plain.has(a.toLowerCase()))) {
  const [allowed] = await query('allowedTokens(address)', [token])
  const [kind] = await query('tokenKind(address)', [token])
  const [registry, compliance, manager, role, rules, controls] = await query('tokenConfig(address)', [
    token,
  ])
  const [decimals] = await query('decimals()', [], token)
  const [access] = await query('tokenDirectAccess(address)', [token])
  rows.push({
    token,
    decimals,
    allowed: !!allowed,
    kind,
    direct: !!(direct || access),
    registry: address(registry),
    compliance: address(compliance),
    manager: address(manager),
    role,
    rules: address(rules),
    controls: address(controls),
  })
}
console.log(
  json({
    chain,
    block: BigInt(tag),
    pool: d.pool,
    paused: !!paused,
    verifier: address(verifier),
    program: p.program_hash,
    matchedCodeHashes: code.length,
    plainTokenHash,
    tokens: rows,
  }),
)
