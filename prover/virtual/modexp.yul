// modexp (precompile 0x05, EIP-198) as EVM code for the VM AIR, for base/exponent/modulus
// lengths <= 32 bytes (larger lengths: REVERT, i.e. not provable). Output: msize bytes.
object "Modexp" {
  code {
    let bl := calldataload(0)
    let el := calldataload(32)
    let ml := calldataload(64)
    if or(or(gt(bl, 32), gt(el, 32)), gt(ml, 32)) { revert(0, 0) }
    // values are big-endian, right after the 96-byte header; calldataload zero-fills
    let b := 0
    if bl { b := shr(mul(8, sub(32, bl)), calldataload(96)) }
    let e := 0
    if el { e := shr(mul(8, sub(32, el)), calldataload(add(96, bl))) }
    let m := 0
    if ml { m := shr(mul(8, sub(32, ml)), calldataload(add(add(96, bl), el))) }
    let r := 0
    if gt(m, 1) {
      r := 1
      b := mod(b, m)
      for { } e { e := shr(1, e) } {
        if and(e, 1) { r := mulmod(r, b, m) }
        b := mulmod(b, b, m)
      }
    }
    mstore(0, r)
    return(sub(32, ml), ml)
  }
}
