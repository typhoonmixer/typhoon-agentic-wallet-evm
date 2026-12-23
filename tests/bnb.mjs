// Live, resumable BNB testnet test. No native token transfers. Only the new pool can be configured.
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
import * as v from '../typhoon-agent-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agent-wallet-evm/scripts/wallet.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const veil = process.env.VEIL_SOURCE || join(root, '../../proof2-evm')
const base = t.load(root + 'deployments/sepolia-i/deployment.json')
const baseProgram = t.load(root + 'deployments/sepolia-i/program.json')
const out = root + 'deployments/bnb-testnet/'
const priv = join(homedir(), '.config/typhoon-agent-wallet-evm/bnb-testnet/')
const path = out + 'deployment.json'
const journal = out + 'receipts.json'
const chain = 97n
const owner = base.deployer.toLowerCase()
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
  check(
    target !== base.pool.toLowerCase(),
    'cannot transact with the original pool',
  )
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
  check(process.argv[2] === '--broadcast', 'broadcast flag')
  check(!state['activate-live'], 'already deployed, use verify-bnb.mjs')
  mkdirSync(priv, { recursive: true, mode: 0o700 })
  sk =
    '0x' +
    parseEnv(readFileSync(root + '.env', 'utf8')).DEPLOYER_KEY.replace(
      /^0x/,
      '',
    )
  check(v.privateKeySigner(sk).address === owner, 'deployer')
  rpc = publicRpc
  check(BigInt(await req('eth_chainId')) === 97n, 'network')
  const art = (name, file = name) =>
    t.load(veil + '/solidity/out/' + file + '.sol/' + name + '.json').bytecode
      .object
  const args = (...xs) =>
    xs.map((x) => v.bytesToHex(v.word(BigInt(x)))).join('')
  const create = async (name, code) => (await submit(name, null, code)).contract
  const air = await create('air', art('CircuitAir'))
  const stwo = await create('stwo', art('StwoVerifier') + args(air))
  const snip = await create('snip', art('Snip36Verifier') + args(stwo))
  const loader = await create('loader', art('Snip36Loader'))
  const modules = []
  for (let i = 0; i < 8; i++) {
    const data = readFileSync(
      veil + '/solidity/yul/VeilDerive' + i + '.hex',
      'utf8',
    )
      .trim()
      .replace(/^0x/, '')
    check(data.length <= 49152, 'module size')
    modules.push(
      await create(
        'derive' + i,
        '0x61' +
          (data.length / 2).toString(16).padStart(4, '0') +
          '80600a5f395ff3' +
          data,
      ),
    )
  }
  const admin = await create('admin', art('VeilPoolAdmin'))
  const lib = await create('poseidon', art('PoseidonLib'))
  const linked = (name) =>
    art(name).replace(/__\$[a-f0-9]{34}\$__/gi, lib.slice(2))
  const dvp = await create('dvp', linked('VeilPoolDvp'))
  const impl = await create(
    'implementation',
    linked('VeilPool') + args(admin, dvp, ...modules),
  )
  const [os] = await retry(() =>
    t.read(rpc, snip, 'osConfigHash(uint256)', [97n]),
  )
  const factory = await create(
    'factory',
    art('VeilPoolFactory') + args(owner, impl, snip, 1, os),
  )
  const controls = await create(
    'controls',
    art('TestnetControls', 'TestnetMocks'),
  )
  const local = (name) =>
    t.load(root + 'contracts/out/' + name + '.sol/' + name + '.json').bytecode
      .object
  const issuer = await create('eligibility', local('BnbTestnetEligibility'))
  const asset = '0xae13d989dac2f0debff460ac112a837c89baa7cd'
  check((await t.read(rpc, asset, 'decimals()'))[0] === 18n, 'asset')
  const audit = priv + 'auditor.secret.json'
  if (!existsSync(audit)) write(audit, { key: v.hex(v.randomFelt()) })
  const auditor = v.publicViewingKey(BigInt(t.load(audit).key))
  const poolTx = await submit(
    'pool',
    factory,
    call(
      'createPool(address,uint8,uint256,(uint256,uint256,uint256,uint256,uint256,uint256))',
      asset,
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
  const pool = poolTx.created
  check(
    (await t.read(rpc, factory, 'poolOwner(address)', [pool]))[0] ===
      BigInt(owner),
    'pool owner',
  )
  await submit('direct', pool, call('setDirectAccess(bool)', 1))
  const d = {
    chain_id: 97,
    deploy_block: poolTx.block,
    pool,
    factory,
    implementation: impl,
    admin,
    dvp,
    modules,
    loader,
    circuit_air: air,
    stwo_verifier: stwo,
    snip36_verifier: snip,
    registry: issuer,
    controls,
    token1: asset,
    universe: [pool, impl, admin, dvp, ...modules, asset, issuer, controls],
  }
  if (!existsSync(path)) write(path, d)
  const run = (cmd, argv) =>
    execFileSync(cmd, argv, {
      env: {
        PATH: process.env.PATH,
        VEIL_RPC_URL: pub,
        TYPHOON_EVM_RPC_URL: pub,
      },
      stdio: 'inherit',
    })
  if (!existsSync(out + 'program.json'))
    run(veil + '/target/release/examples/chain_program', [path])
  const p = t.load(out + 'program.json')
  check(
    BigInt(p.os_config_hash) === os && p.vk_root === baseProgram.vk_root,
    'program',
  )
  d.veilProgram = p.program_hash
  const cfg = (addr) =>
    call('setProofConfig((address,uint256,uint256))', addr, p.program_hash, os)
  await submit('base-program', pool, cfg(snip))
  await submit(
    'factory-pin',
    factory,
    call(
      'setDefaultProofConfig((address,uint256,uint256))',
      snip,
      p.program_hash,
      os,
    ),
  )
  const reg = await create(
    'typhoon-registry-live',
    local('TyphoonRegistry') + args(pool),
  )
  d.registryTyphoon = reg
  if (!existsSync(out + 'typhoon-preview.json'))
    run(root + 'prover/target/release/typhoon-program', [
      path,
      root + 'contracts/out/TyphoonVault.sol/TyphoonVault.json',
    ])
  const ty = t.load(out + 'typhoon-preview.json')
  assert.deepEqual(ty.universe.slice(0, -1), p.universe)
  check(
    ty.vk_root === p.vk_root && ty.os_config_hash === p.os_config_hash,
    'Typhoon key',
  )
  d.typhoonProgram = ty.program_hash
  write(path, d)
  await submit('pin-live', reg, call('pin(uint256)', ty.program_hash))
  await submit('activate-live', pool, cfg(reg))
  assert.deepEqual(await t.read(rpc, pool, 'proofConfig()'), [
    BigInt(reg),
    BigInt(p.program_hash),
    os,
  ])
  assert.deepEqual(await t.read(rpc, reg, 'proofConfig()'), [
    BigInt(snip),
    BigInt(ty.program_hash),
    os,
  ])
  console.log('Active', reg)
}
deploy().catch((e) => {
  console.error(
    step,
    e.message.replace(/[a-f0-9]{45,}/gi, '[redacted]').slice(0, 200),
  )
  process.exitCode = 1
})
