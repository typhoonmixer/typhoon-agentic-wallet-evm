//! Virtual code: EVM bytecode (compiled from `virtual/*.yul`) that the VM runs in place of the
//! precompiles it supports, and the M16 state verifier. It is part of the public code tables,
//! so the AIR proves its execution like any other contract; `tests/virtual_code.rs` /
//! `tests/state_code.rs` check it against the native implementations.
//! The virtual keccak code (M7 / M11) is NOT used by the AIR any more — KECCAK256 is an AIR
//! component since M15 (`keccak.rs`); it is kept, and still tested, as a standalone artifact.
pub const KECCAK_HEX: &str = include_str!("../../virtual/keccak.hex");

fn dec(h: &str) -> Vec<u8> {
    hex::decode(h.trim()).expect("virtual code hex")
}
pub fn keccak_code() -> Vec<u8> {
    dec(KECCAK_HEX)
}
pub const ECRECOVER_HEX: &str = include_str!("../../virtual/ecrecover.hex");
pub const MODEXP_HEX: &str = include_str!("../../virtual/modexp.hex");
pub fn ecrecover_code() -> Vec<u8> {
    dec(ECRECOVER_HEX)
}
pub fn modexp_code() -> Vec<u8> {
    dec(MODEXP_HEX)
}
/// Virtual code standing in for precompile `id`, if supported.
pub fn precompile_code(id: u8) -> Option<Vec<u8>> {
    match id {
        1 => Some(ecrecover_code()),
        5 => Some(modexp_code()),
        _ => None,
    }
}
/// M16: the state verifier (top-level program of block-anchored statements).
pub const STATE_HEX: &str = include_str!("../../virtual/state.hex");
pub fn state_code() -> Vec<u8> {
    dec(STATE_HEX)
}
