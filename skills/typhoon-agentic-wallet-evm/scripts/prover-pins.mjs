// The local prover, one build per operating system, published as assets of the GitHub release
// PROVER_RELEASE in typhoonmixer/typhoon-releases-evm (the release's SHA256SUMS lists the same hashes;
// built by typhoonmixer/typhoon-agentic-prover-evm's workflow). `install` downloads only the build
// for this machine, and the skill runs it only if its bytes are exactly the SHA-256 pinned here, so
// the download host is not trusted.
export const PROVER_RELEASE = 'prover-41fc4374a7f0'
export const PROVER_DOWNLOAD = 'https://github.com/typhoonmixer/typhoon-releases-evm/releases/download'
/** The release asset (and the file saved in bin/) for each `${process.platform}-${process.arch}`. */
export const PROVER_FILES = {
  'linux-x64': 'typhoon-evm-prover-linux-x64',
  'darwin-arm64': 'typhoon-evm-prover-macos-arm64',
  'darwin-x64': 'typhoon-evm-prover-macos-x64',
  'win32-x64': 'typhoon-evm-prover-windows-x64.exe',
}
export const PROVER_SHA256 = {
  'linux-x64': 'cb9eb7d8b112a57dc3fb6d382551073f639863f889c84e14a589c658328c2824',
  'darwin-arm64': '23e2e6deabd0fb038828c9ebbb1b824704c8acb37fe8ca1280ff02096b5d2960',
  'darwin-x64': '57cd5a3c3bf27d1e40dd80231aa6b5ad523f807ababa85fa5098d23f8a5aebb7',
  'win32-x64': 'a7e7cc28df995b9a952bf0791c1c5dc6735d8f1ee141835932a02b3c95d86563',
}
/** This machine's platform key, e.g. "linux-x64", "darwin-arm64" (macOS), "win32-x64" (Windows). */
export const proverPlatform = () => `${process.platform}-${process.arch}`
