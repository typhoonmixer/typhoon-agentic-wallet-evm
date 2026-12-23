// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// EIP-712 equivalent of the owner_action_hash domain in crypto.cairo.
/// Each operation has a distinct typed struct and a caller-independent nonce.
library OwnerAuthorization {
    bytes32 private constant DOMAIN_TYPE =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME = keccak256("Typhoon");
    bytes32 private constant VERSION = keccak256("2");

    function digest(bytes32 action) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPE, NAME, VERSION, block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domain, action));
    }

    function check(address owner, bytes32 hash, bytes calldata signature) internal pure {
        require(owner != address(0) && signature.length == 65, "TY_OWNER_SIGNATURE");
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        // Reject noncanonical signatures, including the high-s form.
        require(
            (v == 27 || v == 28) && uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0
                && ecrecover(hash, v, r, s) == owner,
            "TY_OWNER_SIGNATURE"
        );
    }
}
