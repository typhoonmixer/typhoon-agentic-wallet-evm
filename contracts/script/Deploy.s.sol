// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TyphoonRegistry, IVeil} from "../src/TyphoonRegistry.sol";

interface ScriptVm {
    function envAddress(string calldata name) external returns (address);
    function envUint(string calldata name) external returns (uint256);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// Deploy the registry on a Veil pool. The pool keeps its own verifier and program; its owner then
/// allows Typhoon's compute program (the pool's universe, the registry and the shared vault
/// runtime: proof2-evm `chain_program` with `"layout": "compute"`) with the returned call.
contract Deploy {
    ScriptVm private constant vm = ScriptVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (TyphoonRegistry registry) {
        IVeil pool = IVeil(vm.envAddress("VEIL_POOL"));
        (address verifier, uint256 program, uint256 os) = pool.proofConfig();
        require(
            block.chainid == vm.envUint("VEIL_CHAIN_ID") && verifier == vm.envAddress("VEIL_VERIFIER")
                && program == vm.envUint("VEIL_PROGRAM") && os == vm.envUint("VEIL_OS_CONFIG"),
            "Wrong Veil deployment"
        );
        vm.startBroadcast();
        registry = new TyphoonRegistry(pool);
        vm.stopBroadcast();
    }

    /// The pool owner's call that lets Typhoon's agents prove: setProgramAllowed(program, true).
    function activation(uint256 typhoonProgram) external pure returns (bytes memory) {
        return abi.encodeWithSignature("setProgramAllowed(uint256,bool)", typhoonProgram, true);
    }
}
