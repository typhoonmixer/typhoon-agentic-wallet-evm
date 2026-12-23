// Check the archived BNB V1 manifest and keep its runtime distinct from this V2 build.
// This checks artifact identity and ordering, not Cairo feature parity or proof soundness.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { bytesToHex, keccak256, hexToBytes } from '../typhoon-agent-wallet-evm/vendor/veil/index.js'

const read = path => readFileSync(new URL('../' + path, import.meta.url))
const manifest = name => JSON.parse(read('deployments/bnb-testnet/' + name + '.json'))
const deployment = manifest('deployment')
const live = manifest('typhoon-program')
const preview = manifest('typhoon-preview')
const base = manifest('program')
const artifact = JSON.parse(read('contracts/out/TyphoonVault.sol/TyphoonVault.json'))
const runtime = hexToBytes(artifact.deployedBytecode.object)
assert.equal(live.chain_id, 97)
assert.equal(live.program_hash, deployment.typhoonProgram)
assert.equal(base.program_hash, deployment.veilProgram)
assert.notEqual(live.program_hash, base.program_hash)
assert.deepEqual(live.universe.slice(0, -1), base.universe)
assert.equal(live.universe.at(-1).address, manifest('registration').vault)
assert(runtime.length>0 && runtime.length<=24576)
assert.notEqual(live.universe.at(-1).code_hash, '0x' + bytesToHex(keccak256(runtime)))
for (const field of ['program', 'program_hash', 'os_config_hash', 'vk_root']) {
  assert.equal(preview[field], live[field], field)
}
assert.deepEqual(preview.universe, live.universe.map((item,i,all) =>
  i === all.length - 1 ? {...item, address: null} : item))
const binary = 'typhoon-agent-wallet-evm/bin/typhoon-evm-prover-linux-x64'
assert.equal(createHash('sha256').update(read(binary)).digest('hex'), read(binary+'.sha256').toString().trim())
console.log('V1 BNB manifest consistent. Compiled V2 vault differs. Local prover package checksum verified.')
