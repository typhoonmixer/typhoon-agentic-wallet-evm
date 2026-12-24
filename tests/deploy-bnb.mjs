// Live, resumable BNB testnet deployment of Typhoon: a Veil pool whose derives include
// `private_transfer_with_compute_derive` (proof2-evm), the Typhoon registry as its compute
// target, and Typhoon's compute program allowed beside the pool's own. Reuses the on-chain
// SNIP-36 verifier stack, loader, PoseidonLib and issuer stand-ins (REUSED, each checked against
// this checkout's code). Dry run without --broadcast: checks, estimates, sends nothing.
import assert from 'node:assert/strict'
import { parseEnv } from 'node:util'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setTimeout as sleep } from 'node:timers/promises'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { execFileSync } from 'node:child_process'
import * as v from '../typhoon-agentic-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agentic-wallet-evm/scripts/wallet.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const veil = process.env.VEIL_SOURCE || join(root, '../../proof2-evm')
const REUSED = {
  circuit_air: '0xf01d75f3514524bec608a855334e1e6292bf83d8',
  stwo_verifier: '0xfa2b72aa67032db594dd2b7abaa72ab7b4ca0aa5',
  snip36_verifier: '0x03bae4c4bde7cfc16cfd6bfc262a5af379fc516e',
  loader: '0x464ac0c7a41a538583efd01ebff9f704a7abe9b1',
  poseidon: '0x472e4adecad0c3c1bfc550e7e608b4103302e637',
  registry: '0x27b9ef1de232ea5e2dda8d6e51ef33899871d1d8', // issuer stand-in (BnbTestnetEligibility)
  controls: '0x84611c74ba329061d042cb1dd2a747af27ee7814',
  token1: '0xae13d989dac2f0debff460ac112a837c89baa7cd', // WBNB
}
const out = root + 'deployments/bnb/'
const priv = join(homedir(), '.config/typhoon-agentic-wallet-evm/bnb-deployment/')
const path = out + 'deployment.json'
const journal = out + 'receipts.json'
const chain = 97n
const owner = '0x878ffcf3351c6596bd75355e00319ab5fcf1c639'
const call = (sig, ...args) => v.encodeCall(sig, args.map(t.w))
const hash = (data) => '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(data)))
const write = (file, obj) => {
  writeFileSync(file + '.new', t.json(obj) + '\n', {
    mode: file.startsWith(priv) ? 0o600 : 0o644,
  })
  renameSync(file + '.new', file)
}
const state = existsSync(journal) ? t.load(journal) : {}
const pub = 'https://bsc-testnet-rpc.publicnode.com'
const publicRpc = v.httpRpc(pub)
let rpc, sk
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
const cost = () =>
  Object.values(state).reduce((c, x) => c + BigInt(x.feeWei || 0), 0n)
async function submit(tag, to, data, gasLimit) {
  step = tag
  const target = to?.toLowerCase() || '0x'
  let record = state[tag]
  const dataHash = hash(data)
  if (record) {
    check(
      record.to === target && record.dataHash === dataHash,
      'journal mismatch',
    )
    if (record.status === 1) return record
    check(record.status === undefined, 'failed transaction')
  } else {
    const gas = gasLimit
      ? BigInt(gasLimit)
      : await retry(
          async () =>
            (BigInt(
              await req('eth_estimateGas', {
                from: owner,
                ...(to ? { to } : {}),
                data,
              }),
            ) *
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
        ['pending', 'latest'].map((tag) =>
          req('eth_getTransactionCount', owner, tag),
        ),
      )
      check(BigInt(pending) === BigInt(latest), 'other transaction pending')
      if (previous) check(Number(pending) === previous.nonce + 1, 'nonce sync')
      return pending
    })
    const tip = 110000000n
    const maxFee = BigInt(head.baseFeePerGas) * 3n + tip + 500n
    check(
      gas < 16000000n &&
        maxFee <= 500000000n &&
        cost() + gas * maxFee < 40000000000000000n,
      'BNB testnet fee bound',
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
    record = state[tag] = {
      to: target,
      dataHash,
      hash: txHash,
      nonce: Number(nonce),
    }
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
      check(
        (await req('eth_sendRawTransaction', raw)) === txHash,
        'node transaction hash',
      )
    }, 10)
    console.log('Sent', tag, txHash)
  }
  for (let i = 0; !rc && i < 105; i++) {
    await sleep(800)
    rc = await retry(() => req('eth_getTransactionReceipt', txHash))
  }
  check(
    rc && rc.transactionHash === txHash && rc.from.toLowerCase() === owner,
    'receipt missing',
  )
  Object.assign(record, {
    status: Number(rc.status),
    block: Number(rc.blockNumber),
    gasUsed: Number(rc.gasUsed),
    feeWei: String(BigInt(rc.gasUsed) * BigInt(rc.effectiveGasPrice)),
  })
  if (rc.contractAddress) record.contract = rc.contractAddress
  if (tag === 'pool' || tag.startsWith('vault-')) {
    const ev = rc.logs.find(
      (l) =>
        l.address.toLowerCase() === target &&
        l.topics.length === (tag === 'pool' ? 3 : 4),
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
async function deploy() {
  const broadcast = process.argv[2] === '--broadcast'
  check(!state['allow-compute-program'], 'already deployed')
  mkdirSync(out, { recursive: true })
  mkdirSync(priv, { recursive: true, mode: 0o700 })
  rpc = publicRpc
  check(BigInt(await req('eth_chainId')) === 97n, 'network')
  const { circuit_air: air, stwo_verifier: stwo, snip36_verifier: snip, loader, poseidon, controls, registry: issuer, token1: asset } = REUSED
  const artifact = (name, file = name) => t.load(veil + '/solidity/out/' + file + '.sol/' + name + '.json')
  const runtimeHash = async (a) => hash(await req('eth_getCode', a, 'latest'))
  // the reused contracts are the code this checkout builds
  for (const [name, at] of [['PoseidonLib', poseidon], ['Snip36Loader', loader]])
    check((await runtimeHash(at)) === hash(artifact(name).deployedBytecode.object), name + ' code')
  for (const at of [air, stwo, snip, issuer, controls, asset])
    check((await req('eth_getCode', at, 'latest')).length > 2, 'reused contract ' + at)
  const link = (code) => code.replace(/__\$[a-f0-9]{34}\$__/g, () => poseidon.slice(2).toLowerCase())
  const art = (name, file = name) => link(artifact(name, file).bytecode.object)
  const args = (...xs) => xs.map((x) => v.bytesToHex(v.word(BigInt(x)))).join('')
  const local = (name) => t.load(root + 'contracts/out/' + name + '.sol/' + name + '.json').bytecode.object
  const moduleInit = (i) => {
    const code = readFileSync(veil + '/solidity/yul/VeilDerive' + i + '.hex', 'utf8').trim().slice(2)
    check(code.length / 2 <= 24576, 'module ' + i + ' over EIP-170')
    return '0x61' + (code.length / 2).toString(16).padStart(4, '0') + '80600a5f395ff3' + code
  }
  const [os] = await retry(() => t.read(rpc, snip, 'osConfigHash(uint256)', [97n]))
  const plan = [
    ...Array.from({ length: 9 }, (_, i) => ['module-' + i, moduleInit(i)]),
    ['admin', art('VeilPoolAdmin')],
    ['dvp', art('VeilPoolDvp')],
  ]
  if (!broadcast) {
    const balance = BigInt(await req('eth_getBalance', owner, 'latest'))
    let gas = 0n
    for (const [, data] of plan) gas += BigInt(await req('eth_estimateGas', { from: owner, data }))
    console.log('Dry run. Deployer', owner, 'balance', String(balance), 'wei')
    console.log('Modules, admin and DvP alone estimate', String(gas), 'gas; then the implementation, factory, pool, registry and 5 configuration calls')
    console.log('Reusing verifier', snip, 'loader', loader, 'PoseidonLib', poseidon, 'issuer', issuer, 'controls', controls, 'WBNB', asset)
    return
  }
  sk =
    '0x' +
    parseEnv(readFileSync(process.env.DEPLOYER_ENV || root + '.env', 'utf8')).DEPLOYER_KEY.replace(/^0x/, '')
  check(v.privateKeySigner(sk).address === owner, 'deployer')
  const create = async (name, code) => (await submit(name, null, code)).contract
  const mods = []
  for (const [name, code] of plan.slice(0, 9)) mods.push(await create(name, code))
  const admin = await create('admin', plan[9][1])
  const dvp = await create('dvp', plan[10][1])
  const impl = await create('implementation', art('VeilPool') + args(admin, dvp, ...mods))
  const factory = await create('factory', art('VeilPoolFactory') + args(owner, impl, snip, 1, os))
  check((await t.read(rpc, asset, 'decimals()'))[0] === 18n, 'asset')
  const audit = priv + 'auditor.secret.json'
  if (!existsSync(audit)) write(audit, { key: v.hex(v.randomFelt()) })
  const auditor = v.publicViewingKey(BigInt(t.load(audit).key))
  const poolTx = await submit(
    'pool',
    factory,
    call('createPool(address,uint8,uint256,(uint256,uint256,uint256,uint256,uint256,uint256))', asset, 1, auditor, issuer, 0, 0, 0, 0, controls),
  )
  const pool = poolTx.created
  check(pool, 'pool created')
  check((await t.read(rpc, factory, 'poolOwner(address)', [pool]))[0] === BigInt(owner), 'pool owner')
  await submit('direct', pool, call('setDirectAccess(bool)', 1))
  const d = {
    chain_id: 97,
    deploy_block: poolTx.block,
    pool,
    factory,
    implementation: impl,
    admin,
    dvp,
    modules: mods,
    loader,
    poseidon,
    circuit_air: air,
    stwo_verifier: stwo,
    snip36_verifier: snip,
    registry: issuer,
    controls,
    token1: asset,
    universe: [pool, impl, admin, dvp, ...mods, asset, issuer, controls],
  }
  if (!existsSync(path)) write(path, d)
  const run = (cmd, argv) =>
    execFileSync(cmd, argv, { env: { PATH: process.env.PATH, VEIL_RPC_URL: pub, TYPHOON_EVM_RPC_URL: pub }, stdio: 'inherit' })
  if (!existsSync(out + 'program.json')) run(veil + '/target/release/examples/chain_program', [path])
  const p = t.load(out + 'program.json')
  check(BigInt(p.os_config_hash) === os, 'program')
  d.veilProgram = p.program_hash
  const cfg = call('setProofConfig((address,uint256,uint256))', snip, p.program_hash, os)
  await submit('base-program', pool, cfg)
  await submit('factory-pin', factory, call('setDefaultProofConfig((address,uint256,uint256))', snip, p.program_hash, os))
  const reg = await create('typhoon-registry', local('TyphoonRegistry') + args(pool))
  d.registryTyphoon = reg
  write(path, d)
  if (!existsSync(out + 'typhoon-preview.json'))
    run(root + 'prover/target/release/typhoon-program', [path, root + 'contracts/out/TyphoonVault.sol/TyphoonVault.json'])
  const ty = t.load(out + 'typhoon-preview.json')
  check(ty.vk_root === p.vk_root && ty.os_config_hash === p.os_config_hash && ty.layout === 'compute', 'Typhoon key')
  d.typhoonProgram = ty.program_hash
  write(path, d)
  await submit('allow-compute-program', pool, call('setProgramAllowed(uint256,bool)', ty.program_hash, 1))
  assert.deepEqual(await t.read(rpc, pool, 'proofConfig()'), [BigInt(snip), BigInt(p.program_hash), os])
  assert.equal((await t.read(rpc, pool, 'programAllowed(uint256)', [BigInt(ty.program_hash)]))[0], 1n)
  assert.equal((await t.read(rpc, reg, 'pool()'))[0], BigInt(pool))
  console.log('Active: pool', pool, 'registry', reg, 'compute program', ty.program_hash)
}
deploy().catch((e) => {
  console.error(
    step,
    e.message.replace(/[a-f0-9]{45,}/gi, '[redacted]').slice(0, 200),
  )
  process.exitCode = 1
})
