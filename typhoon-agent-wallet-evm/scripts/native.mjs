import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

export const platform = process.platform + '-' + process.arch
export function nativeProver() {
  const name = 'typhoon-evm-prover-' + platform
  const packaged = fileURLToPath(new URL('../bin/' + name, import.meta.url))
  if (existsSync(packaged)) {
    const expected = readFileSync(packaged + '.sha256', 'utf8').trim()
    const actual = createHash('sha256').update(readFileSync(packaged)).digest('hex')
    if (actual !== expected) throw Error('Local prover package checksum mismatch')
    return packaged
  }
  // A source checkout can also run without a platform package.
  return fileURLToPath(new URL('../../prover/target/release/typhoon-evm-prover', import.meta.url))
}
