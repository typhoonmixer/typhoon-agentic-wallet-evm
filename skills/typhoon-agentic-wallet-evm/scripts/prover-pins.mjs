// The local prover, one build per operating system, published as assets of the GitHub release
// PROVER_RELEASE in typhoonmixer/typhoon-releases-evm (the release's SHA256SUMS lists the same hashes;
// built by typhoonmixer/typhoon-agentic-prover-evm's workflow). `install` downloads only the build
// for this machine, and the skill runs it only if its bytes are exactly the SHA-256 pinned here, so
// the download host is not trusted.
export const PROVER_RELEASE = 'prover-5b7839024bd6'
export const PROVER_DOWNLOAD = 'https://github.com/typhoonmixer/typhoon-releases-evm/releases/download'
/** The release asset (and the file saved in bin/) for each `${process.platform}-${process.arch}`. */
export const PROVER_FILES = {
  'linux-x64': 'typhoon-evm-prover-linux-x64',
  'darwin-arm64': 'typhoon-evm-prover-macos-arm64',
  'darwin-x64': 'typhoon-evm-prover-macos-x64',
  'win32-x64': 'typhoon-evm-prover-windows-x64.exe',
}
export const PROVER_SHA256 = {
  'linux-x64': 'f3688c324d559581303569dcb2e9a40a957619f0385229e2310ea78149a200f4',
  'darwin-arm64': '75549928165c3905904e1f82751fb3d5a8a7819171a88000eaedf85c9a6f31e0',
  'darwin-x64': '9f34f668a29d7358d966972b110ecc3e93141cea220ed20f012c03a7fe5bd230',
  'win32-x64': '80ed723422d40c3d06d47636d71e5f790004f5a11f9f27ef657b81814072f552',
}
/** This machine's platform key, e.g. "linux-x64", "darwin-arm64" (macOS), "win32-x64" (Windows). */
export const proverPlatform = () => `${process.platform}-${process.arch}`
