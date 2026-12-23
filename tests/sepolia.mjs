// Live, resumable Sepolia test. No native token transfers. Only the new pool can be configured.
import assert from 'node:assert/strict'
import { parseEnv } from 'node:util'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setTimeout as sleep } from 'node:timers/promises'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, statSync } from 'node:fs'
import { execFileSync, spawnSync, spawn } from 'node:child_process'
import * as v from '../typhoon-agent-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agent-wallet-evm/scripts/wallet.mjs'
import { nativeProver } from '../typhoon-agent-wallet-evm/scripts/native.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const veil = process.env.VEIL_SOURCE || join(root, '../../proof2-evm')
const base = t.load(root + 'deployments/sepolia-i/deployment.json')
const baseProgram = t.load(root + 'deployments/sepolia-i/program.json')
const out = root + 'deployments/sepolia-e2e/'
const priv = join(homedir(), '.config/typhoon-agent-wallet-evm/sepolia-e2e/')
const path = out + 'deployment.json'
const journal = out + 'receipts.json'
const chain = 11155111n
const owner = base.deployer.toLowerCase()
const token = base.token1
const unit = 10n ** 18n
const call = (sig, ...args) => v.encodeCall(sig, args.map(t.w))
const hash = (data) => '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(data)))
const write = (file, obj) => {
  writeFileSync(file + '.new', t.json(obj) + '\n', { mode: file.startsWith(priv) ? 0o600 : 0o644 })
  renameSync(file + '.new', file)
}
const state = existsSync(journal) ? t.load(journal) : {}
const pub = 'https://ethereum-sepolia-rpc.publicnode.com'
const publicRpc = v.httpRpc(pub)
let rpc, sk, rpcUrl
const req = (method, ...params) => rpc.request(method, params)
let step = 'preflight'
async function retry(fn, tries = 6) {
  for (let i = 1; ; i++) {
    try {
      return await fn()
    } catch (e) {
      if (i >= tries) throw e
      await sleep(1500)
    }
  }
}
function check(x, s) {
  if (!x) throw new Error('Check failed: ' + s)
}
const cost = () => Object.values(state).reduce((c, x) => c + BigInt(x.feeWei || 0), 0n)
async function submit(tag, to, data, gasLimit) {
  step = tag
  const target = to?.toLowerCase() || '0x'
  check(target !== base.pool.toLowerCase(), 'cannot transact with the original pool')
  let record = state[tag]
  const dataHash = hash(data)
  if (record) {
    check(record.to === target && record.dataHash === dataHash, 'journal mismatch')
    if (record.status === 1) return record
    check(record.status === undefined, 'failed transaction')
  } else {
    const gas = gasLimit
      ? BigInt(gasLimit)
      : await retry(
          async () =>
            (BigInt(await req('eth_estimateGas', { from: owner, ...(to ? { to } : {}), data })) *
              118n) /
            100n,
        )
    const [head, net] = await Promise.all([
      req('eth_getBlockByNumber', 'latest', false),
      req('eth_chainId'),
    ])
    check(BigInt(net) === chain, 'chain id')
    const previous = Object.values(state).at(-1)
    const nonce = await retry(async () => {
      const [pending, latest] = await Promise.all(
        ['pending', 'latest'].map((tag) => req('eth_getTransactionCount', owner, tag)),
      )
      check(BigInt(pending) === BigInt(latest), 'other transaction pending')
      if (previous) check(Number(pending) === previous.nonce + 1, 'nonce sync')
      return pending
    })
    const tip = 1500n
    const maxFee = BigInt(head.baseFeePerGas) * 3n + tip + 500n
    check(
      gas < 115000000n && maxFee <= 100000n && cost() + gas * maxFee < 100000000000000n,
      'Sepolia fee bound',
    )
    const raw = v.signEip1559(
      {
        chainId: chain,
        nonce: BigInt(nonce),
        gas,
        to: target,
        data,
        value: 0n,
        maxPriorityFeePerGas: tip,
        maxFeePerGas: maxFee,
      },
      sk,
    )
    const txHash = hash(raw)
    record = state[tag] = { to: target, dataHash, hash: txHash, nonce: Number(nonce) }
    // An uncertain send can only resume with its original signed bytes and hash.
    write(priv + 'inflight.secret.json', { raw })
    write(journal, state)
  }
  const txHash = record.hash
  let rc = await req('eth_getTransactionReceipt', txHash)
  if (!rc && !(await req('eth_getTransactionByHash', txHash))) {
    const { raw } = t.load(priv + 'inflight.secret.json')
    check(hash(raw) === txHash, 'signed transaction hash')
    await retry(async () => {
      if (await req('eth_getTransactionByHash', txHash)) return
      check((await req('eth_sendRawTransaction', raw)) === txHash, 'node transaction hash')
    }, 10)
    console.log('Sent', tag, txHash)
  }
  for (let i = 0; !rc && i < 105; i++) {
    await sleep(2200)
    rc = await retry(() => req('eth_getTransactionReceipt', txHash))
  }
  check(rc && rc.transactionHash === txHash && rc.from.toLowerCase() === owner, 'receipt missing')
  Object.assign(record, {
    status: Number(rc.status),
    block: Number(rc.blockNumber),
    gasUsed: Number(rc.gasUsed),
    feeWei: String(BigInt(rc.gasUsed) * BigInt(rc.effectiveGasPrice)),
  })
  if (rc.contractAddress) record.contract = rc.contractAddress
  if (tag === 'pool' || tag.startsWith('vault-')) {
    const ev = rc.logs.find(
      (l) => l.address.toLowerCase() === target && l.topics.length === (tag === 'pool' ? 3 : 4),
    )
    if (ev) record.created = t.address(ev.topics[tag === 'pool' ? 2 : 1])
  }
  write(journal, state)
  console.log(
    'Mined',
    tag,
    record.block,
    record.status,
    record.created || record.contract || '',
    'total wei',
    String(cost()),
  )
  check(record.status === 1, 'transaction status')
  return record
}
async function init() {
  check(process.argv[2] === '--broadcast' && process.argv.length === 3, 'requires --broadcast')
  const env = parseEnv(readFileSync(join(veil, 'testnet/sepolia-i/.env'), 'utf8'))
  sk = '0x' + env.VEIL_DEPLOYER_KEY.replace(/^0x/, '')
  check(v.privateKeySigner(sk).address === owner, 'project deployer')
  rpcUrl = process.env.TYPHOON_EVM_RPC_URL || env.VEIL_RPC_URL || pub
  rpc = v.httpRpc(rpcUrl)
  const [id, imp, cfg, orig, funds, code, peer] = await Promise.all([
    req('eth_chainId'),
    t.read(rpc, base.factory, 'implementation()'),
    t.read(rpc, base.factory, 'defaultProofConfig()'),
    t.read(rpc, base.pool, 'proofConfig()'),
    req('eth_getBalance', owner, 'latest'),
    req('eth_getCode', token, 'latest'),
    publicRpc.request('eth_chainId', []),
  ])
  check(
    BigInt(id) === chain && BigInt(peer) === chain && imp[0] === BigInt(base.implementation),
    'Veil factory',
  )
  const expected = [
    BigInt(base.snip36_verifier),
    BigInt(baseProgram.program_hash),
    BigInt(baseProgram.os_config_hash),
  ]
  assert.deepEqual(cfg, expected)
  assert.deepEqual(orig, expected)
  check(BigInt(funds) > 100000000000000n, 'test gas balance')
  check(
    hash(code) === t.load(root + 'deployments/sepolia-i/inspection.json').plainTokenHash,
    'test asset runtime',
  )
  mkdirSync(out, { recursive: true })
  mkdirSync(priv, { mode: 0o700, recursive: true })
  check(!(statSync(priv).mode & 0o077), 'private test folder')
  const secrets = priv + 'test.secret.json'
  if (!existsSync(secrets)) {
    check(!Object.keys(state).length, 'missing original test config')
    const account = () => ({
      agentKey: '0x' + randomBytes(32).toString('hex'),
      viewingKey: v.hex(v.randomFelt()),
    })
    write(secrets, { auditor: v.hex(v.randomFelt()), a: account(), b: account() })
  }
  return t.load(secrets)
}
async function create(s) {
  const issuerCode = t.load(join(veil, 'solidity/out/TestnetMocks.sol/TestnetIdentityRegistry.json'))
    .bytecode.object
  const issuer = (await submit('issuer', null, issuerCode)).contract
  check(issuer && BigInt(issuer) !== BigInt(base.registry), 'independent issuer')
  const auditor = v.publicViewingKey(BigInt(s.auditor))
  const result = await submit(
    'pool',
    base.factory,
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
      base.controls,
    ),
  )
  const pool = result.created
  check(pool && BigInt(pool) !== BigInt(base.pool), 'separate pool')
  await retry(async () =>
    check(
      (await t.read(rpc, base.factory, 'poolOwner(address)', [pool]))[0] === BigInt(owner),
      'pool owner',
    ),
  )
  await submit('direct-access', pool, call('setDirectAccess(bool)', 1))
  const universe = [
    pool,
    base.implementation,
    base.admin,
    base.dvp,
    ...base.modules,
    token,
    issuer,
    base.controls,
  ]
  const d = {
    chain_id: 11155111,
    pool,
    deploy_block: result.block,
    factory: base.factory,
    implementation: base.implementation,
    loader: base.loader,
    snip36_verifier: base.snip36_verifier,
    registry: issuer,
    controls: base.controls,
    token1: token,
    universe,
    vaultOwner: owner,
  }
  if (!existsSync(path)) write(path, d)
  return d
}
function report(e) {
  const msg = String(e.message)
  console.error(
    'Stopped at',
    step,
    'code',
    e.code || '-',
    msg.startsWith('Check failed:')
      ? msg
      : msg
          .replace(/https?:\/\/[^\s]+/g, '[url]')
          .replace(/[a-f0-9]{45,}/gi, '[data]')
          .slice(0, 180),
  )
  process.exitCode = 1
}
async function configure(s, d) {
  const programPath = out + 'program.json'
  if (!existsSync(programPath)) {
    step = 'base program'
    execFileSync(join(veil, 'target/release/examples/chain_program'), [path], {
      env: { PATH: process.env.PATH, VEIL_RPC_URL: pub },
      stdio: 'inherit',
    })
  }
  const p = t.load(programPath)
  check(
    BigInt(p.os_config_hash) === BigInt(baseProgram.os_config_hash) &&
      p.vk_root === baseProgram.vk_root,
    'OS and verifier key',
  )
  d.veilProgram = p.program_hash
  const cfg = (addr) =>
    call('setProofConfig((address,uint256,uint256))', addr, p.program_hash, p.os_config_hash)
  await submit('base-program', d.pool, cfg(base.snip36_verifier))
  const registryCode = t.load(root + 'contracts/out/TyphoonRegistry.sol/TyphoonRegistry.json').bytecode
    .object
  const reg = (
    await submit('typhoon-registry', null, registryCode + v.bytesToHex(v.word(BigInt(d.pool))))
  ).contract
  d.registryTyphoon = reg
  await retry(async () => {
    for (const [field, want] of Object.entries({
      verifier: d.snip36_verifier,
      pool: d.pool,
      veilProgram: p.program_hash,
      osConfig: p.os_config_hash,
      installer: owner,
    })) {
      const [actual] = await t.read(rpc, reg, field + '()')
      check(actual === BigInt(want), field)
    }
  })
  const payout = v.privateKeySigner(s.a.agentKey).address
  const vault = async (name, recipients) => {
    const who = s[name]
    const agent = v.privateKeySigner(who.agentKey).address
    const requestFile = priv + name + '-create.secret.json'
    if (!existsSync(requestFile)) {
      check(!state['vault-' + name], 'missing prior create')
      const policy = t.encodePolicy({
        expiry: 0,
        windowSeconds: 86400,
        maxTransactions: 2,
        allowWithdraw: true,
        recipients,
        tokens: [{ address: token, perTx: 40n * unit, perWindow: 55n * unit }],
      })
      write(requestFile, { data: t.createVaultCall(agent, BigInt(who.viewingKey), policy) })
    }
    const r = await submit('vault-' + name, reg, t.load(requestFile).data)
    check(!!r.created, 'vault event')
    return r.created
  }
  d.recipientVault = await vault('b', [payout])
  d.vault = await vault('a', [payout, d.recipientVault])
  d.publicPayout = payout
  if (!existsSync(out + 'typhoon-program.json')) {
    step = 'Typhoon program'
    write(path, d)
    execFileSync(root + 'prover/target/release/typhoon-program', [path], {
      env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: rpcUrl },
      stdio: 'inherit',
    })
  }
  const ty = t.load(out + 'typhoon-program.json')
  const vaultHash = hash(
    t.load(root + 'contracts/out/TyphoonVault.sol/TyphoonVault.json').deployedBytecode.object,
  )
  check(
    ty.universe.at(-1).code_hash === vaultHash && ty.universe.at(-1).address === d.vault,
    'deployed vault runtime',
  )
  check(hash(await req('eth_getCode', d.recipientVault, 'latest')) === vaultHash, 'recipient runtime')
  assert.deepEqual(ty.universe.slice(0, -1), p.universe)
  d.typhoonProgram = ty.program_hash
  write(path, d)
  await submit('pin', reg, call('pin(uint256)', ty.program_hash))
  await submit('activate', d.pool, cfg(reg))
  for (const [name, address] of Object.entries({
    pool: d.pool,
    a: d.vault,
    b: d.recipientVault,
    payout,
  })) {
    await submit('eligible-' + name, d.registry, call('setVerified(address,bool)', address, 1))
  }
  await submit('mint', token, call('mint(address,uint256)', d.vault, 100n * unit))
  for (const [name, address] of Object.entries({ a: d.vault, b: d.recipientVault })) {
    const dir = priv + name + '/'
    mkdirSync(dir, { mode: 0o700, recursive: true })
    write(dir + 'deployment.json', { ...d, vault: address })
    write(dir + 'setup.secret.json', { ...s[name], rpcUrl: pub, deployment: 'deployment.json' })
  }
  return d
}
async function main() {
  if (existsSync(out + 'result.json')) {
    console.log('Test already completed. Verifying the recorded public transactions.')
    await import('./verify-sepolia.mjs')
    return
  }
  const s = await init()
  const d = await create(s)
  console.log('Isolated Veil pool', d.pool)
  await configure(s, d)
  console.log('Configured', d.vault, d.recipientVault)
  await exercise(s, d)
}
async function exercise(s, d) {
  const vault = (name) => (name === 'a' ? d.vault : d.recipientVault)
  const config = (name) => ({ ...d, vault: vault(name) })
  const ctx = (name) =>
    retry(() =>
      t.context(rpc, config(name), BigInt(s[name].viewingKey), v.privateKeySigner(s[name].agentKey)),
    )
  const balance = async (name) => {
    const x = await ctx(name)
    return v.spendableBalance(x.reader, x.vault, x.k, BigInt(token))
  }
  const actions = [
    ['register-a', 'a', 1],
    ['register-b', 'b', 1],
    ['deposit', 'a', 2, null, 100n],
    ['transfer', 'a', 3, d.recipientVault, 35n],
    ['withdraw', 'a', 4, d.publicPayout, 20n],
  ]
  async function prepare([tag, name, kind, target, qty]) {
    const file = priv + tag + '-plan.secret.json'
    if (existsSync(file)) return t.load(file)
    const c = await ctx(name)
    const recipient = target ? BigInt(target) : undefined
    const amount = qty ? qty * unit : undefined
    const request = await t.requestFor(c, kind, BigInt(token), recipient, amount)
    const statementFile = priv + tag + '-statement.secret.json'
    if (!existsSync(statementFile)) {
      console.log('Building native proof', tag, request.block)
      const st = await new Promise((resolve, reject) => {
        const child = spawn(nativeProver(), [priv + name + '/deployment.json'], {
          env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: rpcUrl },
          stdio: ['pipe', 'pipe', 'inherit'],
        })
        let stdout = ''
        child.stdout.on('data', (b) => (stdout += b))
        child.on('error', reject)
        child.on('close', (code) => {
          if (code !== 0) return reject(new Error('Native proof failed ' + tag))
          try {
            resolve(JSON.parse(stdout))
          } catch {
            reject(new Error('Unexpected prover output'))
          }
        })
        child.stdin.end(JSON.stringify({ ...request, programHash: d.typhoonProgram }))
      })
      write(statementFile, st)
    }
    const st = t.load(statementFile)
    check(BigInt(st.pool) === c.vault && BigInt(st.chain_id) === chain, 'proven vault and chain')
    const plan = await retry(() => t.plan(rpc, config(name), kind, c.seq, st))
    const record = { tag, seq: c.seq, kind, name, ...plan }
    write(file, record)
    return record
  }
  async function settle(action, plan) {
    const [tag, name, kind] = action
    const end = tag + '-settle'
    if (state[end]?.status === 1) return
    check(plan.tag === tag && plan.kind === kind && plan.name === name, 'action')
    const current = await ctx(name)
    if (!state[end]) check(current.seq === BigInt(plan.seq), 'sequence')
    check(current.reader.block <= BigInt(plan.lastBlock), 'expired proof')
    for (const [i, tx] of plan.txs.entries()) {
      const final = i === plan.txs.length - 1
      const prove = i === plan.txs.length - 2
      const op = final ? end : tag + (prove ? '-prove' : '-store-' + i)
      check(BigInt(tx.to) === BigInt(final ? d.registryTyphoon : d.loader), 'loader destination')
      await submit(op, tx.to, tx.data, tx.gas)
    }
    await retry(async () =>
      check((await ctx(name)).seq === BigInt(plan.seq) + 1n, 'sequence advancement'),
    )
    const last = plan.txs.at(-1)
    await assert.rejects(req('eth_call', { to: last.to, data: last.data }, 'latest'), /TY_STALE/)
    console.log('Settled', tag, state[end].hash, 'replay rejected')
  }
  let preparing
  for (let i = 0; i < actions.length; i++) {
    const action = actions[i]
    const tag = action[0]
    if (state[tag + '-settle']?.status === 1) continue
    step = 'prepare ' + tag
    if (tag === 'withdraw') {
      check(
        (await balance('a')) === 65n * unit && (await balance('b')) === 35n * unit,
        'transfer balances',
      )
      const over = await ctx('a')
      check(over.info.rules[0].remaining === 20n * unit, 'withdrawal budget')
      const args = [4, BigInt(token), BigInt(d.publicPayout), 21n * unit]
      await assert.rejects(t.requestFor(over, ...args), /TY_WINDOW/)
      over.info.rules[0].remaining = 55n * unit
      const r = await t.requestFor(over, ...args)
      const refused = spawnSync(nativeProver(), [path], {
        input: JSON.stringify({ ...r, programHash: d.typhoonProgram }),
        encoding: 'utf8',
        env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: rpcUrl },
      })
      check(
        refused.status === 1 && refused.stdout === '' && refused.stderr.includes('TY_WINDOW'),
        'on-chain state limit refusal',
      )
      write(out + 'guardrail.json', {
        block: r.block,
        attemptVTA: '21',
        remainingVTA: '20',
        preflight: 'TY_WINDOW',
        nativeDerive: 'TY_WINDOW',
        broadcast: false,
      })
      console.log('Over-budget withdrawal rejected by both wallet and native derive')
    }
    const plan = preparing ? await preparing : await prepare(action)
    if (plan instanceof Error) throw plan
    preparing = undefined
    // The two registrations are independent. Deposit depends only on A's registration.
    if (i < 2 && !state[actions[i + 1][0] + '-settle'])
      preparing = prepare(actions[i + 1]).catch((e) => e)
    await settle(action, plan)
    if (tag === 'deposit') check((await balance('a')) === 100n * unit, 'deposit balance')
  }
  step = 'final balances'
  const [a, b, info, payout, held, allowance] = await Promise.all([
    balance('a'),
    balance('b'),
    ctx('a'),
    t.read(rpc, token, 'balanceOf(address)', [d.publicPayout]),
    t.read(rpc, token, 'balanceOf(address)', [d.pool]),
    t.read(rpc, token, 'allowance(address,address)', [d.vault, d.pool]),
  ])
  check(
    a === 45n * unit &&
      b === 35n * unit &&
      payout[0] === 20n * unit &&
      held[0] === 80n * unit &&
      allowance[0] === 0n,
    'conservation and allowance',
  )
  check(info.info.remainingTransactions === 0n && info.info.rules[0].remaining === 0n, 'spent budget')
  const results = {
    chainId: Number(chain),
    block: Number(info.reader.block),
    pool: d.pool,
    registry: d.registryTyphoon,
    token,
    agentVault: d.vault,
    recipientVault: d.recipientVault,
    publicPayout: d.publicPayout,
    amountsVTA: {
      deposit: 100,
      transfer: 35,
      withdrawal: 20,
      privateA: t.format(a, 18),
      privateB: t.format(b, 18),
      public: t.format(payout[0], 18),
      pool: t.format(held[0], 18),
    },
    allowanceWei: allowance[0],
    transactions: Object.keys(state).length,
    feeWei: cost(),
    settlements: actions.map(([tag]) => ({ tag, ...state[tag + '-settle'] })),
  }
  write(out + 'result.json', results)
  console.log(
    'PASS',
    results.amountsVTA,
    'transactions',
    results.transactions,
    'fee wei',
    String(cost()),
  )
}
main().catch(report)
