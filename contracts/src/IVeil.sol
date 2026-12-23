// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IVeil {
    function proofConfig() external view returns (address verifier, uint256 programHash, uint256 osConfigHash);
    function proofValidityBlocks() external view returns (uint64);
    function messageHash(uint256[] calldata payload) external view returns (uint256);
    function registerViewingKeySettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function depositSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function privateTransferSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
    function withdrawSettle(uint256[] calldata, uint256[] calldata, bytes calldata) external;
}

interface ISnip36 {
    function verifySnip36(bytes calldata proof, uint256[] calldata facts, address from, uint256[] calldata payload)
        external
        view
        returns (bool);
    function statementKey(uint256[] calldata facts, address from, uint256[] calldata payload)
        external
        view
        returns (bytes32);
    function proven(bytes32 key) external view returns (bool);
    function proveSnip36(bytes calldata proof, uint256[] calldata facts, address from, uint256[] calldata payload)
        external
        returns (bytes32);
}

interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}
