// Prepare unsigned owner transactions locally. No owner signing key required.
import { randomBytes } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import * as v from '../../typhoon-agentic-wallet-evm/vendor/veil/index.js'
import * as t from '../../typhoon-agentic-wallet-evm/scripts/wallet.mjs'

const [op, ...args] = process.argv.slice(2)
const usage =
  'owner.mjs prepare BASE.json REGISTRY TYPHOON_PROGRAM OWNER POLICY.json NEW_DIRECTORY | finish DIRECTORY VAULT | policy DIRECTORY POLICY.json'
const save = (dir, name, obj) =>
  writeFileSync(resolve(dir, name), t.json(obj) + '\n', { mode: 0o600, flag: 'wx' })
const url = process.env.TYPHOON_EVM_RPC_URL
async function main() {
  if (op === 'prepare' && args.length === 6) {
    const [base, registryTyphoon, typhoonProgram, vaultOwner, policyFile, dir] = args
    t.checkAddress(vaultOwner)
    const d = t.load(base)
    const policy = t.encodePolicy(t.load(policyFile))
    const registry = t.checkAddress(registryTyphoon)
    if (!url || !/^0x[0-9a-fA-F]{64}$/.test(typhoonProgram))
      throw Error('Set the RPC and expected program hash')
    const rpc = v.httpRpc(url)
    // The pool keeps its verifier and program; Typhoon's compute program is allowed beside it.
    const [verifier, veilProgram] = await t.read(rpc, d.pool, 'proofConfig()')
    const [allowed] = await t.read(rpc, d.pool, 'programAllowed(uint256)', [BigInt(typhoonProgram)])
    const [pool] = await t.read(rpc, registryTyphoon, 'pool()')
    if (
      BigInt(await rpc.request('eth_chainId', [])) !== BigInt(d.chain_id) ||
      pool !== t.checkAddress(d.pool) ||
      allowed !== 1n ||
      verifier !== t.checkAddress(d.snip36_verifier)
    )
      throw Error('Registry, verifier, program or pool mismatch')
    const k = v.randomFelt()
    const agentKey = '0x' + randomBytes(32).toString('hex')
    const agent = v.privateKeySigner(agentKey).address
    mkdirSync(dir, { mode: 0o700 })
    save(dir, 'setup.secret.json', {
      rpcUrl: url,
      viewingKey: v.hex(k),
      agentKey,
      deployment: 'deployment.json',
    })
    save(dir, 'pending.json', {
      ...d,
      registryTyphoon,
      typhoonProgram,
      vaultOwner,
      veilProgram: v.hex(veilProgram),
    })
    save(dir, 'create.json', {
      chainId: d.chain_id,
      to: registryTyphoon,
      from: vaultOwner,
      data: t.createVaultCall(agent, k, policy),
      value: '0x0',
    })
    console.log(
      t.json({
        agent,
        transaction: 'create.json',
        next: 'Sign with the owner wallet. Use the VaultCreated event for finish.',
      }),
    )
    return
  }
  if ((op === 'finish' || op === 'policy') && args.length === 2) {
    const [dir, arg] = args
    const s = t.load(resolve(dir, 'setup.secret.json'))
    const k = BigInt(s.viewingKey)
    if (op === 'finish') {
      t.checkAddress(arg)
      const d = { ...t.load(resolve(dir, 'pending.json')), vault: arg }
      await t.context(v.httpRpc(s.rpcUrl), d, k, v.privateKeySigner(s.agentKey))
      save(dir, 'deployment.json', t.proverManifest(d))
      console.log(t.json({ configured: true, vault: d.vault }))
    } else {
      const d = t.load(resolve(dir, 'deployment.json'))
      const p = t.encodePolicy(t.load(arg))
      const data = v.encodeCall('replacePolicy(address,bytes32,bytes)', [
        t.w(d.vault),
        t.w(t.policyHash(p)),
        t.bytes(t.encryptPolicy(p, k)),
      ])
      console.log(t.json({ chainId: d.chain_id, to: d.registryTyphoon, data, value: '0x0' }))
    }
    return
  }
  throw Error(usage)
}
main().catch((e) => {
  console.error(
    e.message === usage
      ? usage
      : 'Setup failed. Check file paths, policy, RPC, vault and pinned registry. Use a new directory for prepare.',
  )
  process.exitCode = 1
})
