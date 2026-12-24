// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// The surface of an EVM Veil pool (proof2-evm `solidity/src/pool/VeilPool.sol`) Typhoon uses.
interface IVeil {
    function proofConfig() external view returns (address verifier, uint256 programHash, uint256 osConfigHash);
    /// A virtual program accepted besides proofConfig().programHash (`setProgramAllowed`): Typhoon's
    /// compute program, whose code table adds the registry and the shared vault runtime.
    function programAllowed(uint256 programHash) external view returns (bool);
    function proofValidityBlocks() external view returns (uint64);
    function messageHash(uint256[] calldata payload) external view returns (uint256);
    function registerViewingKeySettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function depositSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function privateTransferSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function privateTransferWithComputeSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function withdrawSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
}

/// Veil's compute-and-invoke target (proof2-evm `solidity/src/pool/IVeilCompute.sol`), STRK20's
/// `ComputeAndInvoke` on EVM. The pool calls `privacyCompute` inside the proof of a
/// `private_transfer_with_compute_derive`, handing it the transfer it proves, and calls
/// `privacyInvokeWithComputation(result ++ invokeData)` in the settle, after applying the transfer.
interface IVeilComputeTarget {
    function privacyCompute(
        uint256 identityKey,
        uint256 token,
        uint256 amount,
        uint256 recipient,
        uint256 blockNumber,
        uint256[] calldata data
    ) external view returns (uint256[] memory result);

    function privacyInvokeWithComputation(uint256[] calldata data) external;
}

/// Veil's opt-in account authorization (proof2-evm `IVeilCompute.sol`): a signature opening with
/// VEIL_ACCOUNT_AUTH makes the pool ask the account here, telling it which derive (`action`, the
/// derive's Starknet selector) and which compute target it authorizes.
interface IVeilAccount {
    function isValidVeilAuthorization(bytes32 hash, uint256 action, uint256 target, uint256[] calldata signature)
        external
        view
        returns (bytes4 magic);
}

interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}
