// The local prover, one build per operating system, published as assets of the GitHub release
// PROVER_RELEASE in typhoonmixer/typhoon-releases-evm (the release's SHA256SUMS lists the same hashes;
// built by typhoonmixer/typhoon-agentic-prover-evm's workflow). `install` downloads only the build
// for this machine, and the skill runs it only if its bytes are exactly the SHA-256 pinned here, so
// the download host is not trusted.
export const PROVER_RELEASE = 'prover-728ecdc7092c'
export const PROVER_DOWNLOAD = 'https://github.com/typhoonmixer/typhoon-releases-evm/releases/download'
/** The release asset (and the file saved in bin/) for each `${process.platform}-${process.arch}`. */
export const PROVER_FILES = {
  'linux-x64': 'typhoon-evm-prover-linux-x64',
  'darwin-arm64': 'typhoon-evm-prover-macos-arm64',
  'darwin-x64': 'typhoon-evm-prover-macos-x64',
  'win32-x64': 'typhoon-evm-prover-windows-x64.exe',
}
export const PROVER_SHA256 = {
  'linux-x64': 'b1a9d73c1a085c4872a1fafa3fc0c096ac9ada0598421013a7b8ee21e596bfcb',
  'darwin-arm64': 'e4ca81aea3fbdc28a1c9f2c533bb66a10fbb10eb186e22c40575006dbd0da3f2',
  'darwin-x64': '5c90546f02e33ceb85f1734c035442b26aabab32a115b2913adb8250d91741aa',
  'win32-x64': '072b097923c6f372b2b21ade9b46b1e885847ecf0c3d47b9f283dc676dfccc68',
}
/** This machine's platform key, e.g. "linux-x64", "darwin-arm64" (macOS), "win32-x64" (Windows). */
export const proverPlatform = () => `${process.platform}-${process.arch}`
