// Live agent flow on BNB testnet against deployments/bnb: two vaults; their agents register them,
// the first agent shields WBNB and sends a guarded private transfer to the second vault. Every
// derive is proven on this machine; the registry checks the guardrails inside the proof. The
// agents' keys hold no BNB: the deployer relays every transaction except the last transfer, which
// the hosted paymaster relays exactly as the skill sends it. Resumable: keys stay in the private
// config directory, public results in deployments/bnb/live.json.
//   DEPLOYER_ENV=path/to/.env node tests/live-bnb.mjs
import assert from 'node:assert/strict'
import { parseEnv } from 'node:util'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { secp256k1 } from '../typhoon-agentic-wallet-evm/node_modules/@noble/curves/secp256k1.js'
import * as v from '../typhoon-agentic-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agentic-wallet-evm/scripts/wallet.mjs'
import { sponsored } from '../typhoon-agentic-wallet-evm/scripts/bnb.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const d = t.load(root + 'deployments/bnb/deployment.json')
const priv = join(homedir(), '.config/typhoon-agentic-wallet-evm/bnb-deployment/')
const secretPath = priv + 'live.secret.json'
const statePath = root + 'deployments/bnb/live.json'
const rpcUrl = process.env.BNB_RPC_URL || 'https://bsc-testnet-rpc.publicnode.com'
const proofRpc = process.env.TYPHOON_EVM_PROOF_RPC_URL || 'https://api.zan.top/bsc-testnet'
const rpc = v.httpRpc(rpcUrl)
const req = (m, ...p) => rpc.request(m, p)
const call = (sig, ...args) => v.encodeCall(sig, args.map(t.w))
const WBNB = d.token1
const AMOUNT = 2n * 10n ** 13n // 0.00002 WBNB shielded
const PAY = 7n * 10n ** 12n // 0.000007 WBNB paid privately
const PAY2 = 3n * 10n ** 12n // then 0.000003 more
const PAY3 = 10n ** 12n // and 0.000001 through the paymaster

const write = (path, obj, mode = 0o644) => writeFileSync(path, t.json(obj) + '\n', { mode })
const state = existsSync(statePath) ? t.load(statePath) : {}
const save = () => write(statePath, state)

async function main() {
  assert.equal(BigInt(await req('eth_chainId')), 97n)
  const sk = '0x' + parseEnv(readFileSync(process.env.DEPLOYER_ENV || root + '.env', 'utf8')).DEPLOYER_KEY.replace(/^0x/, '')
  const wallet = v.localWallet(sk, rpc)
  const send = async (label, txs) => {
    const sent = await v.sendTransactions(wallet, txs, { onLog: (l) => console.error(label, l) })
    const receipts = await Promise.all(sent.map((r) => req('eth_getTransactionReceipt', r.hash)))
    for (const r of receipts) assert.equal(Number(r.status), 1, label)
    return receipts
  }
  // one vault per owner: a vault created by an interrupted run is found again
  const vaultOf = async (owner) => {
    const [a] = await t.read(rpc, d.registryTyphoon, 'vaultOf(address)', [owner])
    return a ? t.address(a) : undefined
  }
  mkdirSync(priv, { recursive: true, mode: 0o700 })
  if (!existsSync(secretPath)) {
    const key = () => '0x' + v.bytesToHex(v.word(v.randomFelt()))
    write(secretPath, { agentA: key(), agentB: key(), ownerB: key(), kA: v.hex(v.randomFelt()), kB: v.hex(v.randomFelt()) }, 0o600)
  }
  const keys = t.load(secretPath)
  const policy = () =>
    t.encodePolicy({
      expiry: 0,
      windowBlocks: 1000000,
      maxTransactions: 5,
      allowWithdraw: false,
      recipients: null,
      tokens: [{ address: WBNB, perTx: String(10n ** 13n), perWindow: String(2n * 10n ** 13n) }],
    })
  const created = (receipt) => t.address(receipt.logs.find((l) => l.address.toLowerCase() === d.registryTyphoon && l.topics.length === 4).topics[1])
  // vault A: owned by the deployer's wallet
  if (!state.vaultA) state.vaultA = await vaultOf(wallet.address)
  if (!state.vaultA) {
    const agent = v.privateKeySigner(keys.agentA).address
    const [r] = await send('create A', [{ to: d.registryTyphoon, data: t.createVaultCall(agent, BigInt(keys.kA), policy()) }])
    state.vaultA = created(r)
    state.createA = r.transactionHash
    save()
  }
  // vault B: an owner key that never holds BNB, its signed creation relayed (no linked wallet)
  if (!state.vaultB) state.vaultB = await vaultOf(v.privateKeySigner(keys.ownerB).address)
  if (!state.vaultB) {
    const owner = v.privateKeySigner(keys.ownerB).address
    const agent = v.privateKeySigner(keys.agentB).address
    const p = policy()
    const kB = BigInt(keys.kB)
    const encrypted = t.encryptPolicy(p, kB)
    const config = { kind: 'tuple', value: [BigInt(owner), 0n, BigInt(agent), t.digest(kB), t.policyHash(p), ...Array(8).fill(0n)] }
    const enc = { kind: 'bytes', value: encrypted }
    const sig = 'creationDigest((address,address,address,bytes32,bytes32,bytes32[8]),bytes)'
    const [digest] = v.decodeWords(await req('eth_call', { to: d.registryTyphoon, data: v.encodeCall(sig, [config, enc]) }, 'latest'))
    const s = secp256k1.sign(v.word(digest), BigInt(keys.ownerB).toString(16).padStart(64, '0'), { lowS: true })
    const signature = v.concatBytes([v.word(s.r), v.word(s.s), Uint8Array.of(27 + s.recovery)])
    const data = v.encodeCall('createVaultSigned((address,address,address,bytes32,bytes32,bytes32[8]),bytes,bytes)', [config, enc, { kind: 'bytes', value: signature }])
    const [r] = await send('create B', [{ to: d.registryTyphoon, data }])
    state.vaultB = created(r)
    state.createB = r.transactionHash
    save()
  }
  // fund vault A publicly with test WBNB (wrapped by the deployer)
  if (!state.funded) {
    const [held] = await t.read(rpc, WBNB, 'balanceOf(address)', [wallet.address])
    const txs = []
    // explicit gas: the sender estimates without `value`, and both calls may write a new balance slot
    if (held < AMOUNT) txs.push({ to: WBNB, data: v.functionSelector('deposit()'), value: AMOUNT - held, gas: 90000n })
    txs.push({ to: WBNB, data: call('transfer(address,uint256)', state.vaultA, AMOUNT), gas: 90000n })
    const receipts = await send('fund A', txs)
    state.funded = receipts.at(-1).transactionHash
    save()
  }
  const user = (x) => ({ vault: state['vault' + x], k: BigInt(keys['k' + x]), signer: v.privateKeySigner(keys['agent' + x]) })
  async function run(tag, who, kind, recipient, amount, paymaster = false) {
    if (state[tag]) return
    const u = user(who)
    const deployment = { ...d, vault: u.vault }
    const manifest = priv + 'prover-' + u.vault + '.json'
    write(manifest, t.proverManifest(deployment), 0o600)
    const c = await t.context(rpc, deployment, u.k, u.signer)
    const request = await t.requestFor(c, kind, BigInt(WBNB), recipient && BigInt(recipient), amount)
    console.log('Proving', tag, 'at block', request.block)
    const st = t.prove(proofRpc, manifest, request, d.typhoonProgram)
    if (paymaster) {
      // the skill's own call: the relay checks the statement, sends the loader stores and the settle
      const hash = await sponsored(rpc, deployment, st, u.signer, c.seq, kind)
      const r = await req('eth_getTransactionReceipt', hash)
      state[tag] = { block: st.block_number, relayedBy: 'paymaster', txs: [hash], gas: [Number(BigInt(r.gasUsed))] }
    } else {
      const plan = await t.plan(rpc, deployment, kind, c.seq, st)
      const receipts = await send(tag, plan.txs)
      state[tag] = { block: st.block_number, txs: receipts.map((r) => r.transactionHash), gas: receipts.map((r) => Number(BigInt(r.gasUsed))) }
    }
    save()
    console.log('Settled', tag, state[tag].txs.at(-1), paymaster ? 'through the paymaster' : '')
  }
  await run('registerA', 'A', 1)
  await run('registerB', 'B', 1)
  await run('shieldA', 'A', 2, null, AMOUNT)
  await run('transferAB', 'A', 3, state.vaultB, PAY)
  await run('transferAB2', 'A', 3, state.vaultB, PAY2)
  await run('transferAB3', 'A', 3, state.vaultB, PAY3, true)
  const spendable = async (x) => {
    const u = user(x)
    const c = await t.context(rpc, { ...d, vault: u.vault }, u.k, u.signer)
    return v.spendableBalance(c.reader, BigInt(u.vault), u.k, BigInt(WBNB))
  }
  const [a, b] = [await spendable('A'), await spendable('B')]
  assert.equal(a, AMOUNT - PAY - PAY2 - PAY3)
  assert.equal(b, PAY + PAY2 + PAY3)
  const info = (await t.context(rpc, { ...d, vault: state.vaultA }, user('A').k, user('A').signer)).info
  assert.equal(info.rules[0].spent, PAY + PAY2 + PAY3)
  state.result = { spendableA: String(a), spendableB: String(b), spentA: String(info.rules[0].spent) }
  save()
  console.log('OK on BNB testnet:', t.json(state.result))
}
main().catch((e) => {
  console.error(String(e.message).replace(/[a-f0-9]{45,}/gi, '[redacted]').slice(0, 300))
  process.exitCode = 1
})
