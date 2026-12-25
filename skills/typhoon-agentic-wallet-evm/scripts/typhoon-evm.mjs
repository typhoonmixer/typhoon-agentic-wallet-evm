#!/usr/bin/env node
import { ensureProver, nativeProver, platform } from './native.mjs'
import { statSync, existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { resolve, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const skill = fileURLToPath(new URL('../', import.meta.url))
const help = `typhoon-evm install | status | limits | balance TOKEN
typhoon-evm register [--prove|--send]
typhoon-evm deposit TOKEN AMOUNT [--prove|--send]
typhoon-evm transfer|withdraw TOKEN RECIPIENT AMOUNT [--prove|--send]
TOKEN and RECIPIENT are EVM addresses. AMOUNT is a decimal token amount.
Default is a local preflight. --prove makes a proof locally. --send broadcasts.
Set TYPHOON_EVM_SETUP to the path of your private setup JSON.`
// What to do about each error an agent can act on, printed beside it.
const NEXT = {
  TY_OTHER_REGISTRY:
    'This agent was created on other Typhoon contracts than this skill uses. Ask your owner to create a new agent in the dashboard and to give you its setup file.',
  TY_PAYER_EXPOSED:
    "Set \"sponsor\": true in the setup file so Typhoon's paymaster sends the payment. Without it, add a \"gasKey\" for a funded account that is not the agent's.",
  TY_SLOT_USED:
    'Another payment of this vault settled first, so this one did not. Run status and balance, then send again only if it is still due.',
  TY_AGENTS_PAUSED: 'Typhoon has stopped all agents for now. Nothing was sent. Tell your owner and try again later.',
  TY_PAUSED: 'Your owner paused this agent. Nothing was sent. Ask them to resume it.',
  RELAY_BUSY: "Typhoon's paymaster is busy with other agents. Nothing was sent. Wait a minute, then run the same command again.",
  TY_SETUP_UNFINISHED:
    'The vault cannot pay yet. Run `node scripts/typhoon-evm.mjs register --send`: it does only what is left of the setup. That shows the vault on-chain, so wait a few minutes before paying: a payment right behind it would be easy to connect with it.',
  TY_TOKEN_CHANNEL:
    'This vault never shielded this token, and the change of a payment needs that. Shield any amount of it with `deposit`, wait a few minutes, then pay.',
}
const SETUP = 'Run `node scripts/typhoon-evm.mjs register --send`: it finishes the setup, and can be run again safely.'

async function main(argv) {
  const [action, ...args] = argv
  if (!action || action === '--help') return { usage: help }
  if (action === 'install' && !args.length) {
    const run = spawnSync(
      'npm',
      ['ci', '--ignore-scripts', '--omit=dev', '--no-audit', '--no-fund'],
      {
        cwd: skill,
        stdio: 'inherit',
        // npm is npm.cmd on Windows, which only a shell runs.
        shell: process.platform === 'win32',
      },
    )
    if (run.status !== 0) throw Error('Locked package installation failed')
    // The prover: kept if already in bin/, else the build for this OS is downloaded (pinned SHA-256).
    const prover = await ensureProver()
    // No published build for this machine: a source checkout builds its own.
    if (!prover.ready && !existsSync(nativeProver())) {
      const build = spawnSync('bash', ['scripts/build.sh'], {
        cwd: join(skill, '../prover'),
        stdio: 'inherit',
      })
      if (build.status !== 0) throw Error(`No published prover for ${platform}, and the source build failed`)
    }
    if (!existsSync(nativeProver())) throw Error('Missing native prover')
    return { installed: true, prover: { platform, downloaded: prover.downloaded ?? false } }
  }
  const mode = ['--send', '--prove'].includes(args.at(-1))
    ? args.pop()
    : '--check'
  const commands = {
    status: 0,
    limits: 0,
    balance: 1,
    register: 0,
    deposit: 2,
    transfer: 3,
    withdraw: 3,
  }
  if (
    !Object.hasOwn(commands, action) ||
    args.length !== commands[action] ||
    (['status', 'limits', 'balance'].includes(action) && mode !== '--check')
  )
    throw Error(help)
  const config = resolve(
    process.env.TYPHOON_EVM_SETUP ||
      join(homedir(), '.config/typhoon-agentic-wallet-evm/setup.secret.json'),
  )
  if (!existsSync(config)) throw Error('Missing private Typhoon EVM setup')
  const st = statSync(config)
  if (
    !st.isFile() ||
    (process.platform !== 'win32' &&
      (st.mode & 0o077 || st.uid !== process.getuid()))
  )
    throw Error('Setup must be a private user-owned file (0600)')
  if (!existsSync(join(skill, 'node_modules/@scure/starknet')))
    throw Error('Install the locked wallet dependencies first')
  const t = await import('./wallet.mjs')
  const v = await import('../vendor/veil/index.js')
  let setup
  try {
    setup = t.load(config)
  } catch {
    throw Error('Invalid setup file')
  }
  const { rpcUrl, viewingKey, agentKey, deployment } = setup
  if (
    !/^0x[0-9a-fA-F]{64}$/.test(agentKey) ||
    !/^0x[0-9a-fA-F]{1,64}$/.test(viewingKey)
  )
    throw Error('Invalid key format')
  if (
    !/^https:\/\//.test(rpcUrl) &&
    !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(rpcUrl + '/')
  )
    throw Error('Use HTTPS for remote RPCs')
  let path = resolve(dirname(config), deployment)
  let d
  if (deployment === 'bnb-testnet.json' && !t.load(join(skill, deployment)).typhoonProgram)
    throw Error('Typhoon is not deployed on BNB testnet yet.')
  if (deployment === 'bnb-testnet.json') {
    const base = t.load(join(skill, deployment))
    t.checkAddress(setup.vaultOwner)
    if (!setup.vault && /^0x[0-9a-f]{64}$/i.test(setup.creationTx)) {
      const rpc = v.httpRpc(rpcUrl)
      const receipt = await rpc.request('eth_getTransactionReceipt', [
        setup.creationTx,
      ])
      const created =
        '0x' +
        v.bytesToHex(
          v.keccak256(
            new TextEncoder().encode('VaultCreated(address,address,address)'),
          ),
        )
      const log = receipt?.logs.find(
        (l) =>
          l.address.toLowerCase() === base.registryTyphoon &&
          l.topics[0] === created &&
          BigInt(l.topics[2]) === BigInt(setup.vaultOwner) &&
          BigInt(l.topics[3]) === BigInt(v.privateKeySigner(agentKey).address),
      )
      if (!log || Number(receipt.status) !== 1)
        throw Error('BNB_CREATION_UNCONFIRMED')
      setup.vault = t.address(log.topics[1])
    }
    t.checkAddress(setup.vault)
    // the prover's view: the pool's universe, then the registry and this vault (compute program)
    d = t.proverManifest({ ...base, vault: setup.vault, vaultOwner: setup.vaultOwner })
    path = resolve(dirname(config), 'bnb-' + d.vault + '.json')
    if (!existsSync(path)) {
      const { writeFileSync } = await import('node:fs')
      writeFileSync(path, t.json(d), { flag: 'wx', mode: 0o600 })
    }
    const known = t.load(path)
    if (known.registryTyphoon !== d.registryTyphoon) throw Error('TY_OTHER_REGISTRY')
    if (t.json(known) !== t.json(d)) throw Error('BNB_MANIFEST_MISMATCH')
  } else d = t.load(path)
  if (!d.vault || !d.registryTyphoon || !d.typhoonProgram)
    throw Error('Typhoon is not configured on this Veil deployment')
  t.checkAddress(d.loader)
  const k = v.viewingKeyScalar(BigInt(viewingKey))
  const rpc = v.httpRpc(rpcUrl)
  const signer = v.privateKeySigner(agentKey)
  const ctx = await t.context(rpc, d, k, signer)
  const { reader, index, info, vault, registered, chain, paused } = ctx
  if (action === 'withdraw') throw Error('TY_PRIVATE_ONLY')
  const base = {
    chain,
    vault: d.vault,
    payments: index,
    paused,
    registered,
    block: reader.block,
  }
  // The token this deployment pays in: setting the vault up also opens its own channel for it.
  const main = d.token1 ? t.checkAddress(d.token1) : undefined
  if (action === 'status') {
    const [poolPaused] = await t.read(rpc, d.pool, 'paused()', [], reader.tag)
    const ready = registered && (!main || (await t.ownTokenOpen(ctx, main)))
    return {
      ...base,
      ready,
      ...(ready ? {} : { next: SETUP }),
      pool: d.pool,
      poolPaused: !!poolPaused,
      agent: signer.address,
      gasBalanceWei: BigInt(
        await rpc.request('eth_getBalance', [signer.address, reader.tag]),
      ),
    }
  }
  const precision = async (token) => {
    const [n] = await t.read(
      rpc,
      t.address(token),
      'decimals()',
      [],
      reader.tag,
    )
    if (n === undefined || n > 255n) throw Error('Unsupported token decimals')
    return Number(n)
  }
  if (action === 'limits') {
    const rules = await Promise.all(
      info.rules.map(async (rule) => {
        const decimals = await precision(rule.token)
        const value = (x) => (x === null ? null : t.format(x, decimals))
        return {
          token: rule.token,
          decimals,
          perTx: value(rule.perTx),
          perWindow: value(rule.perWindow),
          spent: value(rule.spent),
          remaining: value(rule.remaining),
          next: paused ? '0' : value(rule.next),
        }
      }),
    )
    return { ...base, ...info, rules }
  }
  const token = args.length ? t.checkAddress(args[0]) : undefined
  const decimals = token ? await precision(token) : undefined
  if (action === 'balance') {
    const balance = registered
      ? await v.spendableBalance(reader, vault, k, token)
      : 0n
    const [funds] = await t.read(
      rpc,
      t.address(token),
      'balanceOf(address)',
      [vault],
      reader.tag,
    )
    return {
      ...base,
      token: t.address(token),
      spendable: t.format(balance, decimals),
      publicBalance: t.format(funds, decimals),
    }
  }
  const kind = { register: 1, deposit: 2, transfer: 3, withdraw: 4 }[action]
  const recipient = kind > 2 ? t.checkAddress(args[1]) : undefined
  const amount = token ? t.units(args.at(-1), decimals) : undefined
  if (kind === 2) {
    const [balance] = await t.read(
      rpc,
      t.address(token),
      'balanceOf(address)',
      [vault],
      reader.tag,
    )
    if (amount > balance) throw Error('Insufficient public vault balance')
  }
  if (token) {
    const [allowed] = await t.read(
      rpc,
      d.pool,
      'allowedTokens(address)',
      [token],
      reader.tag,
    )
    if (!allowed) throw Error('TOKEN_NOT_ALLOWED')
  }
  // Who sends it is public. The agent's address is too, as its vault's agent, so a payment it sent
  // itself would name the payer: without the paymaster, a payment needs an account of its own.
  const relayed = chain === 97n && setup.sponsor !== false
  const gasKey = setup.gasKey ?? agentKey
  if (!/^0x[0-9a-fA-F]{64}$/.test(gasKey)) throw Error('Invalid key format')
  if (kind === 3 && mode === '--send' && !relayed && v.privateKeySigner(gasKey).address === signer.address)
    throw Error('TY_PAYER_EXPOSED')
  // What this command proves, in order. The change of a payment returns to the vault's own channel for
  // its token, which only a shield of its own opens: being funded privately never does. So the setup
  // ends with a shield of 1 wei. It names the vault, as registering did, so it is made then and never
  // just before a payment.
  const steps = kind === 1 && registered ? [] : [kind]
  if (kind === 1 && main && !(registered && (await t.ownTokenOpen(ctx, main)))) steps.push(2)
  if (!steps.length) return { ...base, ready: true, alreadyRegistered: true }
  const requestOf = (c, step) =>
    kind === 1 && step === 2 ? t.requestFor(c, 2, main, undefined, 1n) : t.requestFor(c, step, token, recipient, amount)
  const request = await requestOf(ctx, steps[0])
  if (kind === 3 && !(await t.ownTokenOpen(ctx, token)))
    throw Error(token === main ? 'TY_SETUP_UNFINISHED' : 'TY_TOKEN_CHANNEL')
  const summary = {
    ...base,
    action,
    token: token ? t.address(token) : undefined,
    amount: args.at(-1),
    recipient: recipient ? t.address(recipient) : undefined,
  }
  if (mode === '--check') return { ...summary, proofs: steps.length, stage: 'preflight', sent: false }
  // Before proving: the prover in bin/, downloaded for this OS if it isn't there yet.
  await ensureProver()
  const prove = (req) =>
    t.prove(
      process.env.TYPHOON_EVM_PROOF_RPC_URL ||
        (chain === 97n ? 'https://api.zan.top/bsc-testnet' : rpcUrl),
      path,
      req,
      d.typhoonProgram,
    )
  if (mode === '--prove')
    return {
      ...summary,
      stage: 'proved',
      sent: false,
      // with a second proof to make, only the first: the other needs it settled
      proved: t.derives[steps[0]],
      proofBlock: prove(request).block_number,
    }
  const settle = async (c, step, req) => {
    const statement = prove(req)
    if (relayed) {
      const { sponsored } = await import('./bnb.mjs')
      return sponsored(rpc, d, statement, signer, c.slot, step)
    }
    const plan = await t.plan(rpc, d, step, c.slot, statement)
    if (step === 3 && (await t.read(rpc, d.registryTyphoon, 'record(uint256)', [c.slot]))[0]) throw Error('TY_SLOT_USED')
    const wallet = v.localWallet(gasKey, rpc)
    // Verify chain at signing time too. A dedicated gas account should hold
    // only the native token budget the owner intends to risk on fees.
    const requestWallet = wallet.request.bind(wallet)
    wallet.request = async (r) => {
      if (
        r.method === 'eth_sendTransaction' &&
        BigInt(await rpc.request('eth_chainId', [])) !== chain
      )
        throw Error('Wrong chain')
      return requestWallet(r)
    }
    const txs = [...plan.txs]
    // The 1 wei the setup shields; the paymaster gives it otherwise.
    if (kind === 1 && step === 2) {
      const call = (sig, ...args) => ({ to: t.address(main), data: v.encodeCall(sig, args.map(t.w)), gas: 90000n })
      const [held] = await t.read(rpc, t.address(main), 'balanceOf(address)', [vault])
      if (!held) txs.unshift({ ...call('deposit()'), value: 1n }, call('transfer(address,uint256)', vault, 1n))
    }
    const receipts = await v.sendTransactions(wallet, txs, {
      onLog: (line) => console.error(line),
    })
    return receipts.at(-1).hash
  }
  // The state after the registration, once the node shows it.
  const afterRegistering = async () => {
    for (let i = 0; i < 40; i++) {
      const c = await t.context(rpc, d, k, signer)
      if (c.registered) return c
      await new Promise((r) => setTimeout(r, 750))
    }
    throw Error('The node does not show the last transaction yet')
  }
  let c = ctx
  let transactionHash
  for (const [i, step] of steps.entries()) {
    try {
      if (i) c = await afterRegistering()
      transactionHash = await settle(c, step, i ? await requestOf(c, step) : request)
    } catch (e) {
      if (kind !== 1 || (!i && !registered)) throw e
      console.error(String(e.message).replace(/[a-f0-9]{45,}/gi, '[redacted]').slice(0, 200))
      throw Error('TY_SETUP_UNFINISHED')
    }
  }
  return { ...summary, ...(kind === 1 ? { registered: true, ready: true } : {}), stage: 'settled', sent: true, transactionHash }
}

try {
  const result = await main(process.argv.slice(2))
  console.log(
    JSON.stringify({ ok: true, ...result }, (_, x) =>
      typeof x === 'bigint' ? x.toString() : x,
    ),
  )
} catch (e) {
  // Do not echo a provider response, setup file or calldata on failure.
  const message = String(e.message)
  const code = message.match(/\b(?:TY_[A-Z_]+|[A-Z]{2,}_[A-Z_]+)\b/)?.[0]
  const safe = /^[A-Za-z][a-zA-Z0-9 .,()/-]{0,110}$/.test(message)
  console.error(
    JSON.stringify({
      ok: false,
      error:
        code ??
        (safe
          ? message
          : 'Wallet operation failed. Check configuration, RPC, Veil eligibility and transaction receipts.'),
      ...(NEXT[code] ? { next: NEXT[code] } : {}),
    }),
  )
  process.exitCode = 1
}
