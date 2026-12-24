import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PROVER_DOWNLOAD, PROVER_FILES, PROVER_RELEASE, PROVER_SHA256, proverPlatform } from './prover-pins.mjs'

export const platform = proverPlatform()
const sha = (path) => createHash('sha256').update(readFileSync(path)).digest('hex')

/** Where `install` keeps the prover built for this OS (bin/), or undefined when none is published. */
export function packagedProver() {
  const file = PROVER_FILES[platform]
  return file && fileURLToPath(new URL('../bin/' + file, import.meta.url))
}

/** The prover to run: the pinned build in bin/, else a source checkout's own build. */
export function nativeProver() {
  const packaged = packagedProver()
  if (packaged && existsSync(packaged)) {
    if (sha(packaged) !== PROVER_SHA256[platform]) throw Error('Local prover checksum mismatch: run install again')
    return packaged
  }
  // A source checkout of typhoon-agentic-wallet-evm can also run its own build.
  const ext = process.platform === 'win32' ? '.exe' : ''
  return fileURLToPath(new URL('../../prover/target/release/typhoon-evm-prover' + ext, import.meta.url))
}

/**
 * Makes sure the prover is in bin/: kept when it is already there with the pinned SHA-256, else the
 * build for this OS (Linux, macOS on Apple Silicon or Intel, Windows) is downloaded from the
 * release in typhoonmixer/typhoon-releases-evm and saved only if its SHA-256 is the pinned one.
 * Returns what it did; false when no build is published for this OS.
 */
export async function ensureProver() {
  const pin = PROVER_SHA256[platform]
  const binary = packagedProver()
  if (!pin || !binary) return { ready: false, platform, reason: `no published prover for ${platform}` }
  if (existsSync(binary) && sha(binary) === pin) {
    chmodSync(binary, 0o755)
    return { ready: true, platform, downloaded: false }
  }
  const host = (process.env.TYPHOON_PROVER_DOWNLOAD || PROVER_DOWNLOAD).replace(/\/$/, '')
  const url = `${host}/${PROVER_RELEASE}/${PROVER_FILES[platform]}`
  const res = await fetch(url)
  if (!res.ok) throw Error(`Prover download failed: HTTP ${res.status} from ${url}`)
  const bytes = Buffer.from(await res.arrayBuffer())
  const got = createHash('sha256').update(bytes).digest('hex')
  if (got !== pin) throw Error(`Downloaded prover's SHA-256 is ${got}, not the pinned ${pin}: not saved`)
  mkdirSync(dirname(binary), { recursive: true })
  writeFileSync(binary, bytes, { mode: 0o755 })
  return { ready: true, platform, downloaded: true }
}
