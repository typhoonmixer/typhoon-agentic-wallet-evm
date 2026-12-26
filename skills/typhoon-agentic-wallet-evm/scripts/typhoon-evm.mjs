#!/usr/bin/env node
import { ensureProver, nativeProver, platform } from './native.mjs'
import { tradeApprovalLink } from './trading.mjs'
import { statSync, existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { resolve, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const skill = fileURLToPath(new URL('../', import.meta.url))
const help = `typhoon-evm install | status | limits | balance TOKEN
typhoon-evm register [--prove|--send]
typhoon-evm open TOKEN [--prove|--send]
typhoon-evm deposit TOKEN AMOUNT [--prove|--send]
typhoon-evm transfer|withdraw TOKEN RECIPIENT AMOUNT [--prove|--send]
typhoon-evm prices [--send]
typhoon-evm buy TOKEN DOLLARS [--min-out AMOUNT] [--prove|--send]
typhoon-evm sell TOKEN AMOUNT|all [--min-out DOLLARS] [--prove|--send]
TOKEN is an EVM address or one of this deployment's symbols (status lists them). RECIPIENT is an
EVM address. AMOUNT is a decimal token amount, DOLLARS a decimal amount of the dollar token.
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
    'The change of a payment or trade in this token has no private place to return to yet. Run `node scripts/typhoon-evm.mjs open TOKEN --send` with this token once (it costs you nothing), wait a few minutes, then run your command again.',
  TY_PRICE_STALE:
    'Typhoon could not get fresh prices yet. Nothing was sent. Run `node scripts/typhoon-evm.mjs prices --send`, wait a minute, then run your command again.',
  INSUFFICIENT_BALANCE: 'The private balance does not cover this. Run balance with the token to see what you can spend, and tell your owner if they should add funds.',
  TY_APPROVAL_REQUIRED: 'Send your owner the approvalLink. Once they say they approved, run the same command again.',
  TY_TRADING_UNAVAILABLE: 'Your owner has not turned trading on. Ask them to set the trading rules in the dashboard (Guardrails, Trading).',
  TY_TRADING_ONLY: 'Your owner lets this agent only trade: no payment or withdrawal. Tell them if they expected one; they can change it in the dashboard (Guardrails, Trading).',
  TY_STOP_HIT: 'A position has hit its stop. Run limits: the position with stopHit must be sold first. Sell all of it with `sell TOKEN all --send`, then go on.',
  TY_TOKEN_NOT_TRADABLE: 'Your owner does not let you buy this token. Run limits to see trading.tokens.',
  TY_TOKEN_NOT_PRICED: 'Typhoon has no price for this token, so a dollar limit cannot be checked. Ask your owner to set a limit of its own for it, or use another token.',
  TY_PROOF_SIZE: 'This needs more of the vault’s notes than one proof can take. Nothing was sent. Do it in parts: run the same command for half the amount, then for the rest.',
  TY_MARKET_TOO_NEW: 'Your owner’s rules compare this token’s price with its past (an hour ago, or its last full day), and Typhoon has not followed this market that long yet. Nothing was sent. Refreshing prices does not help: try again later, or pick another token.',
  TY_LATE_ENTRY: 'The price rose more in the last hour than your owner allows before a buy. Do not chase it: wait, or pick another token.',
  TY_LOW_LIQUIDITY: 'The market of this token is thinner than your owner allows. Do not buy it now.',
  TY_MIN_OUT_TOO_LOW: 'The market would pay less than your owner’s slippage rule allows (or than your --min-out). Trade a smaller amount, or wait a few minutes and run it again without --min-out.',
  TY_AVERAGING_DOWN: 'Your owner does not let you add to this position now. Wait until it is worth more than it cost, or sell it.',
  TY_MAX_POSITIONS: 'You hold as many positions as your owner allows. Sell one before buying another token.',
  TY_MAX_EXPOSURE: 'This buy would put more in positions than your owner allows. Buy less, or sell something first.',
  TY_POSITION_TOO_LARGE: 'This position would be bigger than your owner allows. Buy less: limits shows trading.positionSize.',
  TY_DRAWDOWN_STOP: 'Trading lost as much as your owner allows, so no buy is let through until they restart it in the dashboard. Tell them. You may still sell.',
  TY_WITHDRAW: 'Your owner does not let you withdraw. Pay privately with `transfer`, or ask them.',
  TY_RECIPIENT: 'This address is not on your owner’s list. limits shows recipients. Never guess another address: ask.',
  TY_RECIPIENT_MAX_PER_TX: 'This payment is worth more than your owner’s limit for this recipient: limits shows recipientLimits. Never split it: ask.',
  TY_USDC_MAX_PER_TX: 'This payment is worth more in dollars than your owner allows for one: limits shows otherTokensUsd. Never split it: ask.',
  TY_USDC_MAX_PER_WINDOW: 'This payment would pass your owner’s dollar limit for the period: limits shows otherTokensUsd and resetBlock.',
  TY_PER_TX: 'This is more than your owner allows in one payment of this token: limits shows perTx. Never split it: ask.',
  TY_WINDOW: 'This would pass your owner’s limit for this token in the period: limits shows remaining and resetBlock.',
  TY_COUNT: 'You made as many transactions as your owner allows in the period: limits shows resetBlock.',
  TY_EXPIRED: 'The time your owner gave this agent has ended. Ask them to extend it in the dashboard.',
  TY_TOKEN: 'Your owner set no limit for this token, so it cannot be spent. Ask them to add one.',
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
    prices: 0,
    register: 0,
    open: 1,
    deposit: 2,
    transfer: 3,
    withdraw: 3,
    buy: 2,
    sell: 2,
  }
  const trades = ['buy', 'sell'].includes(action)
  const minOut = trades && args.at(-2) === '--min-out' ? args.splice(-2)[1] : undefined
  if (
    !Object.hasOwn(commands, action) ||
    args.length !== commands[action] ||
    (['status', 'limits', 'balance'].includes(action) && mode !== '--check') ||
    (action === 'prices' && mode === '--prove')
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
  if (!d.vault || !d.registryTyphoon || !d.marketsTyphoon || !d.typhoonProgram)
    throw Error('Typhoon is not configured on this Veil deployment')
  t.checkAddress(d.loader)
  const k = v.viewingKeyScalar(BigInt(viewingKey))
  const rpc = v.httpRpc(rpcUrl)
  const signer = v.privateKeySigner(agentKey)
  let ctx = await t.context(rpc, d, k, signer)
  const { reader, index, info, vault, registered, chain, paused } = ctx
  // The tokens this deployment knows by name; any other is given by its address.
  const known = d.tokens ?? []
  const tokenAt = (x) => {
    const named = known.find((y) => y.symbol.toLowerCase() === x.toLowerCase())
    return t.checkAddress(named ? named.address : x)
  }
  const nameOf = (x) => known.find((y) => BigInt(y.address) === BigInt(x))?.symbol
  const base = {
    chain,
    vault: d.vault,
    payments: index,
    paused,
    registered,
    block: reader.block,
  }
  // Setting the vault up also opens its own channels for these tokens: what it is paid in, and the
  // dollars it trades with.
  const main = (d.setupTokens ?? (d.token1 ? [d.token1] : [])).map(t.checkAddress)
  const closedOf = async (c) => {
    const open = await Promise.all(main.map((x) => t.ownTokenOpen(c, x)))
    return main.filter((_, i) => !open[i])
  }
  if (action === 'status') {
    const [poolPaused] = await t.read(rpc, d.pool, 'paused()', [], reader.tag)
    const ready = registered && !(await closedOf(ctx)).length
    return {
      ...base,
      ready,
      ...(ready ? {} : { next: SETUP }),
      pool: d.pool,
      poolPaused: !!poolPaused,
      tokens: known,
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
  const usd = (x) => (x < 0n ? '-' : '') + t.format(x < 0n ? -x : x, 6)
  // Who sends it is public. The agent's address is too, as its vault's agent, so a payment it sent
  // itself would name the payer: without the paymaster, a payment needs an account of its own.
  const relayed = chain === 97n && setup.sponsor !== false
  const gasKey = setup.gasKey ?? agentKey
  if (!/^0x[0-9a-fA-F]{64}$/.test(gasKey)) throw Error('Invalid key format')
  const sender = () => {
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
    return wallet
  }
  const wait = (ms) => new Promise((r) => setTimeout(r, ms))
  // Brings the prices of every token up to date, then reads the state again behind it.
  const refresh = async () => {
    let hash
    if (relayed) hash = await (await import('./bnb.mjs')).refreshedPrices()
    else {
      const call = t.refreshCall(d, await t.pricedTokens(rpc, d))
      hash = (await v.sendTransactions(sender(), [call], { onLog: (line) => console.error(line) })).at(-1).hash
    }
    const mined = hash && (await v.waitForReceipt({ request: ({ method, params }) => rpc.request(method, params) }, hash, 800, 25000))
    if (mined && Number(mined.status) !== 1) throw Error('TY_PRICE_STALE')
    for (let i = 0; i < 40; i++) {
      const c = await t.context(rpc, d, k, signer)
      if (c.reader.block >= BigInt(mined?.blockNumber ?? 0)) return [c, hash]
      await wait(750)
    }
    throw Error('The node does not show the last transaction yet')
  }
  if (action === 'prices') {
    let hash
    if (mode === '--send') [ctx, hash] = await refresh()
    const tokens = await t.pricedTokens(rpc, d, ctx.reader.tag)
    const [[dollar], [scale]] = await Promise.all(['usd()', 'scale()'].map((x) => t.read(rpc, d.marketsTyphoon, x)))
    const prices = await Promise.all(
      tokens.map(async (x) => {
        const [m, decimals] = await Promise.all([t.marketOf(ctx, x), precision(x)])
        const price = m && usd((m.markX128 * 10n ** BigInt(decimals)) / scale >> 128n)
        return { token: t.address(x), symbol: nameOf(x), ...(m ? { priceUsd: price, liquidityUsd: usd(m.depthUsd) } : { stale: true }) }
      }),
    )
    return {
      block: ctx.reader.block,
      dollar: t.address(dollar),
      prices,
      ...(prices.some((x) => x.stale) ? { next: 'Run `node scripts/typhoon-evm.mjs prices --send` for fresh ones. A payment or trade sent with --send refreshes them itself when it needs to.' } : {}),
      sent: !!hash,
      transactionHash: hash,
    }
  }
  if (action === 'limits') {
    const amounts = new Map()
    const decimalsOf = async (x) => {
      const key = t.address(x)
      if (!amounts.has(key)) amounts.set(key, await precision(key))
      return amounts.get(key)
    }
    const rules = await Promise.all(
      info.rules.map(async (rule) => {
        const decimals = await decimalsOf(rule.token)
        const value = (x) => (x === null ? null : t.format(x, decimals))
        return {
          token: rule.token,
          symbol: nameOf(rule.token),
          decimals,
          perTx: value(rule.perTx),
          perWindow: value(rule.perWindow),
          spent: value(rule.spent),
          remaining: value(rule.remaining),
          next: paused ? '0' : value(rule.next),
        }
      }),
    )
    const other = info.otherTokensUsd
    await Promise.all((ctx.trading?.view.positions ?? []).map((q) => decimalsOf(q.token)))
    const { tradingReport } = await import('./trading.mjs')
    const report = ctx.trading && tradingReport(ctx.trading, usd, (x, n) => t.format(n, amounts.get(t.address(x))))
    const named = (x) => ({ symbol: nameOf(x.token), ...x })
    return {
      ...base,
      ...info,
      rules,
      recipientLimits: info.recipientLimits.map((r) => ({ address: r.address, maxUsd: usd(r.maxUsd) })),
      otherTokensUsd: other && Object.fromEntries(Object.entries(other).map(([key, x]) => [key, key === 'next' && paused ? '0' : usd(x)])),
      ...(report
        ? { trading: { ...report, positions: report.positions.map(named), cooldowns: report.cooldowns.map(named), ...(ctx.trading.stale ? { pricesStale: true } : {}) } }
        : {}),
    }
  }
  const token = args.length ? tokenAt(args[0]) : undefined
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
      symbol: nameOf(token),
      spendable: t.format(balance, decimals),
      publicBalance: t.format(funds, decimals),
    }
  }
  const kind = { register: 1, open: 2, deposit: 2, transfer: 3, withdraw: 4, buy: 5, sell: 5 }[action]
  const recipient = [3, 4].includes(kind) ? t.checkAddress(args[1]) : undefined
  // A buy is given in dollars and a sale in the token it sells.
  const dollar = kind === 5 ? ctx.trading?.usd : undefined
  if (kind === 5 && !dollar) throw Error('TY_TRADING_UNAVAILABLE')
  const buy = action === 'buy'
  const [paid, got] = kind !== 5 ? [token] : buy ? [dollar, token] : [token, dollar]
  const paidDecimals = buy ? await precision(dollar) : decimals
  const amount =
    action === 'open' ? 1n
    : action === 'sell' && args.at(-1) === 'all' ? await v.spendableBalance(reader, vault, k, token)
    : token ? t.units(args.at(-1), paidDecimals)
    : undefined
  if (kind === 5 && !amount) throw Error('No private balance of this token to sell')
  const least = minOut === undefined ? undefined : t.units(minOut, await precision(got))
  if (action === 'deposit') {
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
  if (kind > 2 && mode === '--send' && !relayed && v.privateKeySigner(gasKey).address === signer.address)
    throw Error('TY_PAYER_EXPOSED')
  // What this command proves, in order. The change of a payment returns to the vault's own channel for
  // its token, which only a shield of its own opens: being funded privately never does. So the setup
  // ends with a shield of 1 wei of each of the tokens it uses. It names the vault, as registering did,
  // so it is made then and never just before a payment.
  if (action === 'open' && registered && (await t.ownTokenOpen(ctx, token))) return { ...base, token: t.address(token), alreadyOpen: true }
  const steps = kind === 1 ? [...(registered ? [] : [[1]]), ...(registered ? await closedOf(ctx) : main).map((x) => [2, x])] : [[kind, token]]
  if (!steps.length) return { ...base, ready: true, alreadyRegistered: true }
  let trade
  const requestOf = async (c, [step, asset]) => {
    if (step === 1) return t.requestFor(c, 1)
    if (step === 2) return t.requestFor(c, 2, asset, undefined, amount ?? 1n)
    if (step < 5) return t.requestFor(c, step, token, recipient, amount)
    trade = await t.tradeOf(c, buy, token, amount, least)
    return t.requestFor(c, 5, undefined, undefined, undefined, trade)
  }
  const summary = {
    ...base,
    action,
    token: token ? t.address(token) : undefined,
    symbol: token ? nameOf(token) : undefined,
    amount: args.at(-1) === 'all' ? t.format(amount, decimals) : args.at(-1),
    recipient: recipient ? t.address(recipient) : undefined,
  }
  // Everything this command needs is checked before anything is proven. Prices older than the
  // guardrails take are refreshed first, unless nothing is to be sent.
  if (kind > 2) {
    const spendable = await v.spendableBalance(reader, vault, k, paid)
    if (spendable < amount) throw Error('INSUFFICIENT_BALANCE')
    if (spendable !== amount && !(await t.ownTokenOpen(ctx, paid)))
      throw Error(main.includes(paid) ? 'TY_SETUP_UNFINISHED' : 'TY_TOKEN_CHANNEL')
  }
  let request
  try {
    request = await requestOf(ctx, steps[0])
  } catch (e) {
    if (e.message !== 'TY_PRICE_STALE') throw e
    if (mode === '--check') return { ...summary, stage: 'preflight', sent: false, pricesStale: true, next: 'Prices are too old to check this now. With --send they are refreshed first, then everything is checked before any payment or trade.' }
    ;[ctx] = await refresh()
    request = await requestOf(ctx, steps[0])
  }
  if (trade)
    Object.assign(summary, {
      pays: { token: t.address(paid), symbol: nameOf(paid), amount: t.format(trade.amountIn, paidDecimals) },
      gets: { token: t.address(got), symbol: nameOf(got), expected: t.format(trade.expected, await precision(got)), atLeast: t.format(trade.minOut, await precision(got)) },
    })
  if (mode === '--check') return { ...summary, proofs: steps.length, stage: 'preflight', sent: false }
  // Before proving: the prover in bin/, downloaded for this OS if it isn't there yet.
  await ensureProver()
  const prove = async (req) => {
    try {
      return await t.prove(
        process.env.TYPHOON_EVM_PROOF_RPC_URL ||
          (chain === 97n ? 'https://api.zan.top/bsc-testnet' : rpcUrl),
        path,
        req,
        d.typhoonProgram,
      )
    } catch (e) {
      // A rule only the proof sees held this buy back: the owner may still let it through.
      if (e.message === 'TY_APPROVAL_REQUIRED' && trade?.buy) throw t.approvalNeeded(BigInt(d.vault), trade, e.message)
      throw e
    }
  }
  if (mode === '--prove')
    return {
      ...summary,
      stage: 'proved',
      sent: false,
      // with a second proof to make, only the first: the other needs it settled
      proved: t.derives[steps[0][0]],
      proofBlock: (await prove(request)).block_number,
    }
  const settle = async (c, [step, asset], req) => {
    const statement = await prove(req)
    if (relayed) {
      const { sponsored } = await import('./bnb.mjs')
      return sponsored(rpc, d, statement, signer, c.slot, step)
    }
    const plan = await t.plan(rpc, d, step, c.slot, statement)
    if (step > 2 && (await t.read(rpc, d.registryTyphoon, 'record(uint256)', [c.slot]))[0]) throw Error('TY_SLOT_USED')
    const txs = [...plan.txs]
    // The 1 wei the setup shields; the paymaster gives it otherwise.
    if (step === 2 && action !== 'deposit') {
      const call = (sig, ...args) => ({ to: t.address(asset), data: v.encodeCall(sig, args.map(t.w)), gas: 90000n })
      const [held] = await t.read(rpc, t.address(asset), 'balanceOf(address)', [vault])
      const own = v.privateKeySigner(gasKey).address
      const wrap = d.token1 && BigInt(d.token1) === asset ? { ...call('deposit()'), value: 1n } : call('faucet(address)', own)
      if (!held) txs.unshift(...((await t.read(rpc, t.address(asset), 'balanceOf(address)', [own]))[0] ? [] : [wrap]), call('transfer(address,uint256)', vault, 1n))
    }
    const receipts = await v.sendTransactions(sender(), txs, {
      onLog: (line) => console.error(line),
    })
    return receipts.at(-1).hash
  }
  // The state after a step of the setup, once the node shows it.
  const after = async ([step, asset]) => {
    for (let i = 0; i < 40; i++) {
      const c = await t.context(rpc, d, k, signer)
      if (step === 1 ? c.registered : await t.ownTokenOpen(c, asset)) return c
      await wait(750)
    }
    throw Error('The node does not show the last transaction yet')
  }
  let c = ctx
  let transactionHash
  for (const [i, step] of steps.entries()) {
    try {
      if (i) c = await after(steps[i - 1])
      transactionHash = await settle(c, step, i ? await requestOf(c, step) : request)
    } catch (e) {
      if (kind !== 1 || (!i && !registered)) throw e
      console.error(String(e.message).replace(/[a-f0-9]{45,}/gi, '[redacted]').slice(0, 200))
      throw Error('TY_SETUP_UNFINISHED')
    }
  }
  return { ...summary, ...(kind === 1 ? { registered: true, ready: true } : {}), stage: 'settled', sent: true, transactionHash }
}

// What to send the owner when a buy needs their approval.
function approvalAsked(asked) {
  if (!asked) return {}
  const why = {
    TY_DAILY_LOSS_CAP: 'today’s losses reached your limit',
    TY_LOSS_STREAK_PAUSE: 'I am on a pause after losing trades in a row',
    TY_REENTRY_COOLDOWN: 'I sold this token at a loss not long ago',
  }[asked.reason]
  const approvalLink = tradeApprovalLink(asked)
  return { approvalLink, tellHuman: `This buy needs your approval${why ? ` (${why})` : ''}. Open this link to see it and approve: ${approvalLink}` }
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
      ...approvalAsked(e.approval),
    }),
  )
  process.exitCode = 1
}
