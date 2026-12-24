// Local-only rehearsal. No external RPCs, credentials or testnet transactions.
import { promisify } from 'node:util'
import { spawn, execFile, execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { setTimeout as wait } from 'node:timers/promises'
import assert from 'node:assert/strict'
import { checkOwnerActions } from './owner-actions.mjs'
import * as v from '../typhoon-agentic-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agentic-wallet-evm/scripts/wallet.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const upstream = (process.env.VEIL_SOURCE ?? root + '../../proof2-evm') + '/solidity'
const temp = mkdtempSync(tmpdir() + '/typhoon-local-')
const port = 18000 + Math.floor(Math.random() * 26000)
const url = 'http://127.0.0.1:' + port
const node = spawn(
  'anvil',
  [
    '--host',
    '127.0.0.1',
    '--port',
    String(port),
    '--hardfork',
    'osaka',
    '--chain-id',
    '31337',
    '--gas-limit',
    '60000000',
    '--enable-tx-gas-limit',
    '--silent',
  ],
  { stdio: ['ignore', 'ignore', 'inherit'] },
)
const rpc = v.httpRpc(url)
const { w, bytes } = t
const call = (sig, ...args) => v.encodeCall(sig, args.map(w))
const encode = (args) => v.bytesToHex(v.encodeArgs(args))
const req = (m, ...p) => rpc.request(m, p)
let owner, poseidon
async function send(to, data, from = owner) {
  const tx = { from, data, ...(to ? { to } : {}) }
  const est = await req('eth_estimateGas', tx)
  const hash = await req('eth_sendTransaction', { ...tx, gas: v.hex(BigInt(est)) })
  const receipt = await v.waitForReceipt(
    { request: ({ method, params }) => rpc.request(method, params) },
    hash,
    25,
    15000,
  )
  assert.equal(receipt.status, '0x1')
  return receipt
}
const deployData = async (data) => (await send(null, data)).contractAddress
async function deploy(name, args = [], file = name) {
  const base = name.startsWith('Typhoon') ? root + 'contracts' : upstream
  const a = t.load(base + '/out/' + file + '.sol/' + name + '.json')
  const code = a.bytecode.object.replace(/__\$[a-f0-9]{34}\$__/g, () => poseidon.slice(2))
  return deployData(code + encode(args))
}
async function setup() {
  for (let i = 0; i < 100; i++) {
    if (node.exitCode !== null) throw Error('Anvil did not start')
    try {
      if ((await req('web3_clientVersion')).toLowerCase().includes('anvil')) break
    } catch {}
    await wait(50)
  }
  assert.equal(BigInt(await req('eth_chainId')), 31337n)
  ;[owner] = await req('eth_accounts')
  poseidon = await deploy('PoseidonLib')
  const air = await deploy('CircuitAir')
  const stark = await deploy('StwoVerifier', [w(air)])
  const snip36_verifier = await deploy('Snip36Verifier', [w(stark)])
  const loader = await deploy('Snip36Loader')
  const mods = []
  for (let i = 0; i < 9; i++) {
    const code = readFileSync(upstream + '/yul/VeilDerive' + i + '.hex', 'utf8')
      .trim()
      .slice(2)
    mods.push(
      await deployData(
        '0x61' + (code.length / 2).toString(16).padStart(4, '0') + '80600a5f395ff3' + code,
      ),
    )
  }
  const admin = await deploy('VeilPoolAdmin')
  const dvp = await deploy('VeilPoolDvp')
  const impl = await deploy('VeilPool', [admin, dvp, ...mods].map(w))
  const [os] = await t.read(rpc, snip36_verifier, 'osConfigHash(uint256)', [31337])
  const issuer = await deploy('TestnetIdentityRegistry', [], 'TestnetMocks')
  const controls = await deploy('TestnetControls', [], 'TestnetMocks')
  const token = await deploy(
    'TestnetToken',
    ['Veil Asset', 'VTA'].map((s) => bytes(Buffer.from(s))),
    'TestnetMocks',
  )
  const factory = await deploy('VeilPoolFactory', [owner, impl, snip36_verifier, 1, os].map(w))
  const auditor = v.publicViewingKey(v.randomFelt())
  const rc = await send(
    factory,
    call(
      'createPool(address,uint8,uint256,(uint256,uint256,uint256,uint256,uint256,uint256))',
      token,
      1,
      auditor,
      issuer,
      0,
      0,
      0,
      0,
      controls,
    ),
  )
  const pool = t.address(
    rc.logs.find((l) => l.address.toLowerCase() === factory.toLowerCase() && l.topics.length === 3)
      .topics[2],
  )
  await send(pool, call('setDirectAccess(bool)', 1))
  const universe = [pool, impl, admin, dvp, ...mods, token, issuer, controls]
  const d = { chain_id: 31337, pool, loader, snip36_verifier, universe, token }
  const path = temp + '/deployment.json'
  writeFileSync(path, t.json(d))
  const baseProver = upstream + '/../target/release/examples/chain_program'
  execFileSync(baseProver, [path], {
    env: { PATH: process.env.PATH, VEIL_RPC_URL: url },
    stdio: 'inherit',
  })
  d.veilProgram = t.load(temp + '/program.json').program_hash
  // The pool keeps the real verifier and its own program; Typhoon's compute program is allowed
  // beside it once the registry exists (its runtime is in the program).
  await send(pool, call('setProofConfig((address,uint256,uint256))', snip36_verifier, d.veilProgram, os))
  const registry = await deploy('TyphoonRegistry', [w(pool)])
  d.registryTyphoon = registry
  writeFileSync(path, t.json(d))
  execFileSync(
    root + 'prover/target/release/typhoon-program',
    [path, root + 'contracts/out/TyphoonVault.sol/TyphoonVault.json'],
    { env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: url }, stdio: 'inherit' },
  )
  const preview = t.load(temp + '/typhoon-preview.json')
  d.typhoonProgram = preview.program_hash
  await send(pool, call('setProgramAllowed(uint256,bool)', d.typhoonProgram, 1))
  assert.equal((await t.read(rpc, pool, 'programAllowed(uint256)', [d.typhoonProgram]))[0], 1n)
  assert.deepEqual(await t.read(rpc, pool, 'proofConfig()'), [BigInt(snip36_verifier), BigInt(d.veilProgram), os])
  const agent = v.randomFelt(),
    signer = v.privateKeySigner(agent)
  await req('anvil_setBalance', signer.address, '0x56bc75e2d63100000')
  const [, second, third] = await req('eth_accounts')
  const create = async (account) => {
    const k = v.randomFelt()
    const policy = t.encodePolicy({
      expiry: 0,
      windowBlocks: 86400,
      maxTransactions: 2,
      allowWithdraw: true,
      recipients: null,
      tokens: [{ address: token, perTx: 40, perWindow: 55 }],
    })
    const receipt = await send(registry, t.createVaultCall(signer.address, k, policy), account)
    const vault = t.address(receipt.logs.at(-1).topics[1])
    await send(issuer, call('setVerified(address,bool)', vault, 1))
    return { vault, k }
  }
  const a = await create(owner),
    b = await create(second)
  for (const x of [pool, owner]) await send(issuer, call('setVerified(address,bool)', x, 1))
  d.vault = a.vault
  writeFileSync(path, t.json(d))
  execFileSync(root + 'prover/target/release/typhoon-program', [path], {
    env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: url },
    stdio: 'inherit',
  })
  // a deployed vault gives the program pinned before any vault existed: one for every vault
  const live = t.load(temp + '/typhoon-program.json')
  for (const field of ['program', 'program_hash', 'os_config_hash', 'vk_root'])
    assert.equal(live[field], preview[field], field)
  assert.equal(live.universe.at(-1).address, a.vault)
  assert.equal(live.universe.at(-1).code_hash, preview.universe.at(-1).code_hash)
  assert.equal(live.universe.at(-2).address, registry.toLowerCase())
  console.log('Verified the live compute program equals the preview pinned on the pool')
  const tool = (...args) =>
    execFileSync(process.execPath, [root + 'contracts/script/owner.mjs', ...args], {
      env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: url },
    })
  const dir = temp + '/owner'
  const example = t.load(root + 'contracts/script/policy.example.json')
  example.tokens[0].address = token
  writeFileSync(temp + '/policy.json', t.json(example))
  tool('prepare', path, registry, d.typhoonProgram, third, temp + '/policy.json', dir)
  const proposal = t.load(dir + '/create.json')
  const created = await send(proposal.to, proposal.data, third)
  const fresh = t.address(created.logs.at(-1).topics[1])
  tool('finish', dir, fresh)
  const replace = JSON.parse(tool('policy', dir, temp + '/policy.json'))
  await send(replace.to, replace.data, third)
  assert.equal(t.load(dir + '/deployment.json').vault, fresh)
  await checkOwnerActions({ req, send, registry, rpc })
  if (process.argv.includes('--setup-only'))
    return console.log('OK: owner setup and policy replacement')
  await send(token, call('mint(address,uint256)', a.vault, 100))
  const secret = temp + '/setup.secret.json'
  writeFileSync(
    secret,
    t.json({
      agentKey: '0x' + agent.toString(16).padStart(64, '0'),
      viewingKey: v.hex(a.k),
      rpcUrl: url,
      deployment: path,
    }),
    { mode: 0o600 },
  )
  const cli = (...args) =>
    JSON.parse(
      execFileSync(
        process.execPath,
        [root + 'typhoon-agentic-wallet-evm/scripts/typhoon-evm.mjs', ...args],
        { env: { PATH: process.env.PATH, TYPHOON_EVM_SETUP: secret } },
      ),
    )
  const wallet = v.localWallet(agent, rpc)
  const ctx = (user) => t.context(rpc, { ...d, vault: user.vault }, user.k, signer)
  async function run(user, kind, recipient, amount) {
    console.log('Proving', t.derives[kind])
    d.vault = user.vault
    writeFileSync(path, t.json(t.proverManifest(d)))
    const c = await ctx(user)
    const request = await t.requestFor(
      c,
      kind,
      BigInt(token),
      recipient && BigInt(recipient),
      amount,
    )
    const st = t.prove(url, path, request, d.typhoonProgram)
    await req('evm_mine')
    const plan = await t.plan(rpc, d, kind, c.seq, st)
    const receipts = await v.sendTransactions(wallet, plan.txs, {
      gasMultiplier: 1.05,
      pollMs: 50,
      estimateRetries: 0,
    })
    console.log(
      'Settled',
      t.derives[kind],
      receipts.map((r) => Number(r.gasUsed)),
    )
    // only a guarded transfer writes the record (the registry's privacyInvokeWithComputation)
    assert.equal((await ctx(user)).seq, c.seq + (kind === 3 ? 1n : 0n))
    const last = plan.txs.at(-1)
    await assert.rejects(
      req('eth_call', { to: last.to, data: last.data }, 'latest'),
      [null, /VIEW_KEY_EXISTS/, /NOTE_EXISTS|AUTH_USED/, /AUTH_USED/][kind],
    )
    return { plan, statement: st }
  }
  const balance = async (user) =>
    v.spendableBalance((await ctx(user)).reader, BigInt(user.vault), user.k, BigInt(token))
  writeFileSync(path, t.json(t.proverManifest(d)))
  const mining = setInterval(() => req('evm_mine').catch(() => {}), 2500)
  try {
    const result = await promisify(execFile)(
      process.execPath,
      [root + 'typhoon-agentic-wallet-evm/scripts/typhoon-evm.mjs', 'register', '--send'],
      { env: { PATH: process.env.PATH, TYPHOON_EVM_SETUP: secret } },
    )
    assert.equal(JSON.parse(result.stdout).stage, 'settled')
    console.log('Settled register via CLI')
  } catch (e) {
    console.error(e.stderr?.slice(-1000))
    throw Error('CLI registration failed')
  } finally {
    clearInterval(mining)
  }
  assert.equal(cli('status').registered, true)
  assert.equal(cli('deposit', token, '0.0000000000000001').sent, false)
  await run(a, 2, null, 100n)
  assert.equal(await balance(a), 100n)
  assert.equal((await t.read(rpc, token, 'allowance(address,address)', [a.vault, pool]))[0], 0n)
  await run(b, 1)
  await run(a, 3, b.vault, 35n)
  assert.equal(await balance(b), 35n)
  assert.equal(await balance(a), 65n)
  assert.equal((await ctx(a)).info.rules[0].remaining, 20n)
  // Replace the encrypted policy and widen the block window after paying.
  // No new allowance may be granted, even with a new commitment.
  const changed = t.encodePolicy({
    expiry: 0,
    windowBlocks: 172800,
    maxTransactions: 2,
    allowWithdraw: true,
    recipients: null,
    tokens: [{ address: token, perTx: 40, perWindow: 55 }],
  })
  const replaceData = v.encodeCall('replacePolicy(address,bytes32,bytes)', [
    w(a.vault),
    w(t.policyHash(changed)),
    bytes(t.encryptPolicy(changed, a.k)),
  ])
  await send(registry, replaceData)
  assert.equal((await ctx(a)).info.rules[0].remaining, 20n)
  assert.equal((await ctx(a)).info.remainingTransactions, 1n)
  await send(registry, call('setAgentsPaused(bool)', 1))
  assert.equal((await ctx(a)).paused, true)
  await send(registry, call('setAgentsPaused(bool)', 0))
  assert.equal((await ctx(a)).paused, false)
  console.log('Verified policy replacement, block window carry and registry pause')

  await assert.rejects(t.requestFor(await ctx(a), 4, BigInt(token), BigInt(owner), 1n), /TY_PRIVATE_ONLY/)
  await assert.rejects(
    t.requestFor(await ctx(a), 3, BigInt(token), BigInt(b.vault), 21n),
    /TY_WINDOW/,
  )
  // Confirm that omitting the friendly JS limit check does not weaken the actual check the
  // registry's guardrails derive makes inside the proof.
  const over = await ctx(a)
  over.info.rules[0].remaining = 55n
  d.vault = a.vault
  writeFileSync(path, t.json(t.proverManifest(d)))
  const request = await t.requestFor(over, 3, BigInt(token), BigInt(b.vault), 21n)
  const refusal = spawnSync(root + 'prover/target/release/typhoon-evm-prover', [path], {
    env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: url },
    encoding: 'utf8',
    input: JSON.stringify({ ...request, programHash: d.typhoonProgram }),
  })
  assert.equal(refusal.status, 1)
  assert.match(refusal.stderr, /TY_WINDOW/)
  assert.equal(refusal.stdout, '')
  assert.equal(cli('balance', token).spendable, '0.000000000000000065')
  assert.equal(cli('limits').rules[0].remaining, '0.00000000000000002')
  await run(a, 3, b.vault, 20n)
  assert.equal(await balance(b), 55n)
  assert.equal(await balance(a), 45n)
  assert.equal((await ctx(a)).info.remainingTransactions, 0n)
  await assert.rejects(t.requestFor(await ctx(a), 3, BigInt(token), BigInt(b.vault), 1n), /TY_COUNT/)
  console.log('OK: 2 registrations, shield, 2 guarded transfers, in-proof refusal, counters, replay')
}
try {
  await setup()
} finally {
  node.kill()
  rmSync(temp, { recursive: true, force: true })
}
