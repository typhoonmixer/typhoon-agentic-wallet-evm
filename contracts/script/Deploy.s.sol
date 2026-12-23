// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TyphoonRegistry, IVeil} from "../src/TyphoonRegistry.sol";

interface ScriptVm {
    function envAddress(string calldata name) external returns (address);
    function envUint(string calldata name) external returns (uint256);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// Deploy and pin only. A separate pool-owner transaction activates the adapter.
contract Deploy {
    ScriptVm private constant vm = ScriptVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (TyphoonRegistry registry, bytes memory activation) {
        IVeil pool = IVeil(vm.envAddress("VEIL_POOL"));
        uint256 typhoon = vm.envUint("TYPHOON_PROGRAM");
        (address verifier, uint256 program, uint256 os) = pool.proofConfig();
        require(
            block.chainid == vm.envUint("VEIL_CHAIN_ID") && verifier == vm.envAddress("VEIL_VERIFIER")
                && program == vm.envUint("VEIL_PROGRAM") && os == vm.envUint("VEIL_OS_CONFIG"),
            "Wrong Veil deployment"
        );
        vm.startBroadcast();
        registry = new TyphoonRegistry(pool);
        registry.pin(typhoon);
        vm.stopBroadcast();
        activation =
            abi.encodeWithSignature("setProofConfig((address,uint256,uint256))", address(registry), program, os);
    }
}
