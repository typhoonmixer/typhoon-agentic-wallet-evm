// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVeil} from "./IVeil.sol";
import {TyphoonVault} from "./TyphoonVault.sol";

/// Keep the vault creation code outside the registry's runtime. Each registry
/// deploys its own factory. Only that registry can create a vault here.
contract TyphoonVaultFactory {
    address public immutable registry = msg.sender;
    IVeil private immutable pool;
    uint256 private immutable program;

    struct Config {
        address owner;
        address linkedWallet;
        address agent;
        bytes32 viewingCommitment;
        bytes32 policyCommitment;
        bytes32[8] name;
    }

    constructor(IVeil pool_, uint256 program_) {
        pool = pool_;
        program = program_;
    }

    function initCode(Config calldata c) private view returns (bytes memory) {
        return abi.encodePacked(
            type(TyphoonVault).creationCode,
            abi.encode(
                pool,
                program,
                registry,
                c.owner,
                c.linkedWallet,
                c.agent,
                c.viewingCommitment,
                c.policyCommitment,
                c.name
            )
        );
    }

    function predict(Config calldata c) external view returns (address) {
        return address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(
                            bytes1(0xff), address(this), bytes32(uint256(uint160(c.owner))), keccak256(initCode(c))
                        )
                    )
                )
            )
        );
    }

    function deploy(Config calldata c) external returns (address vault) {
        require(msg.sender == registry, "TY_REGISTRY");
        bytes memory code = initCode(c);
        bytes32 salt = bytes32(uint256(uint160(c.owner)));
        assembly ("memory-safe") {
            vault := create2(0, add(code, 32), mload(code), salt)
            if iszero(vault) {
                let p := mload(0x40)
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
        }
    }
}
