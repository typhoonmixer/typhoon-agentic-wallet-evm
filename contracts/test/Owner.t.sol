// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVeil} from "../src/IVeil.sol";
import {TyphoonRegistry} from "../src/TyphoonRegistry.sol";
import {TyphoonVault} from "../src/TyphoonVault.sol";
import {TyphoonVaultFactory} from "../src/TyphoonVaultFactory.sol";
import {Pool, Recorded} from "./Typhoon.t.sol";

interface OwnerVm {
    function addr(uint256 key) external returns (address);
    function sign(uint256 key, bytes32 hash) external returns (uint8, bytes32, bytes32);
    function expectRevert(bytes calldata) external;
    function prank(address who) external;
    function chainId(uint256 id) external;
}

contract OwnerTest {
    OwnerVm constant vm = OwnerVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant TEST_KEY = 731;
    TyphoonRegistry registry;
    TyphoonVaultFactory.Config config;
    bytes initial = new bytes(35 * 32 + 28);

    function setUp() external {
        registry = new TyphoonRegistry(IVeil(address(new Pool(address(new Recorded())))));
        config.owner = vm.addr(TEST_KEY);
        config.agent = address(40);
        config.name[2] = bytes32(uint256(77));
        config.viewingCommitment = bytes32(uint256(92));
        config.policyCommitment = bytes32(uint256(103));
    }

    function sign(bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TEST_KEY, digest);
        return abi.encodePacked(r, s, v);
    }

    function create() private returns (TyphoonVault) {
        bytes memory sig = sign(registry.creationDigest(config, initial));
        return TyphoonVault(registry.createVaultSigned(config, initial, sig));
    }

    function testSingleVaultWithSignedNameAndNoLinkedWallet() public {
        address expected = registry.factory().predict(config);
        TyphoonVault vault = create();
        require(address(vault) == expected && registry.vaultOf(config.owner) == expected && registry.vaultCount() == 1);
        require(
            vault.getName()[2] == config.name[2] && vault.linkedWallet() == address(0) && vault.owner() == config.owner
        );
        bytes memory sig = sign(registry.creationDigest(config, initial));
        vm.expectRevert("TY_VAULT_EXISTS");
        registry.createVaultSigned(config, initial, sig);
        vm.prank(config.owner);
        vm.expectRevert("TY_VAULT_EXISTS");
        registry.createVault(config.agent, config.viewingCommitment, config.policyCommitment, initial);
    }

    function testLinkedWalletMustSubmitAndOwnerMustAuthorize() public {
        config.linkedWallet = address(239);
        bytes memory sig = sign(registry.creationDigest(config, initial));
        vm.expectRevert("TY_NOT_OWNER_WALLET");
        registry.createVaultSigned(config, initial, sig);
        vm.prank(config.linkedWallet);
        vm.expectRevert("TY_OWNER_SIGNATURE");
        registry.createVaultSigned(config, hex"01", sig);
        vm.prank(config.linkedWallet);
        TyphoonVault vault = TyphoonVault(registry.createVaultSigned(config, initial, sig));
        require(vault.linkedWallet() == config.linkedWallet && vault.owner() != config.linkedWallet);
    }

    function testCrossChainAndOtherRegistry() public {
        bytes memory sig = sign(registry.creationDigest(config, initial));
        TyphoonRegistry other = new TyphoonRegistry(registry.pool());
        vm.expectRevert("TY_OWNER_SIGNATURE");
        other.createVaultSigned(config, initial, sig);
        vm.chainId(block.chainid + 1);
        vm.expectRevert("TY_OWNER_SIGNATURE");
        registry.createVaultSigned(config, initial, sig);
    }

    function testPauseRevocationAndNameShareOneNonce() public {
        TyphoonVault vault = create();
        bytes memory pause = sign(vault.pauseDigest(true));
        bytes memory revoke = sign(vault.agentDigest(address(0)));
        vm.expectRevert("TY_OWNER_SIGNATURE");
        vault.setPausedSigned(false, pause);
        vault.setPausedSigned(true, pause);
        vm.expectRevert("TY_OWNER_SIGNATURE");
        vault.setPausedSigned(true, pause);
        vm.expectRevert("TY_OWNER_SIGNATURE");
        vault.rotateAgentSigned(address(0), revoke);
        vault.rotateAgentSigned(address(0), sign(vault.agentDigest(address(0))));
        config.name[0] = bytes32(uint256(159));
        bytes memory rename = sign(vault.nameDigest(config.name));
        vault.setNameSigned(config.name, rename);
        require(
            vault.paused() && vault.agent() == address(0) && vault.ownerNonce() == 3
                && vault.getName()[0] == config.name[0]
        );
        bytes memory resume = sign(vault.pauseDigest(false));
        vm.prank(config.owner);
        vault.rotateAgent(address(45));
        vm.expectRevert("TY_OWNER_SIGNATURE");
        vault.setPausedSigned(false, resume);
    }

    function testEnvelopeBoundariesAndSamePolicySave() public {
        TyphoonVault vault = create();
        vm.prank(config.owner);
        vm.expectRevert("TY_GUARDRAILS_BAD_LEN");
        registry.replacePolicy(vault, config.policyCommitment, new bytes(34 * 32 + 28));
        vm.prank(config.owner);
        vm.expectRevert("TY_GUARDRAILS_BAD_LEN");
        registry.replacePolicy(vault, config.policyCommitment, new bytes(35 * 32 + 29));
        vm.prank(config.owner);
        vm.expectRevert("TY_GUARDRAILS_BAD_LEN");
        registry.replacePolicy(vault, config.policyCommitment, new bytes(313 * 32 + 28));
        require(vault.guardrailsVersion() == 1);
        vm.prank(config.owner);
        registry.replacePolicy(vault, config.policyCommitment, new bytes(312 * 32 + 28));
        require(vault.guardrailsVersion() == 2 && vault.policyHash() == config.policyCommitment);
    }

    function testPolicySignatureNamesVersionAndContacts() public {
        TyphoonVault vault = create();
        bytes32[] memory contacts = new bytes32[](2);
        contacts[0] = bytes32(uint256(45));
        bytes32 commitment = bytes32(uint256(500));
        bytes memory sig = sign(registry.policyDigest(vault, commitment, initial, contacts));
        bytes memory stale = sign(registry.policyDigest(vault, config.policyCommitment, initial, contacts));
        contacts[1] = bytes32(uint256(23));
        vm.expectRevert("TY_OWNER_SIGNATURE");
        registry.replacePolicySigned(vault, commitment, initial, contacts, sig);
        contacts[1] = 0;
        registry.replacePolicySigned(vault, commitment, initial, contacts, sig);
        require(
            vault.guardrailsVersion() == 2 && vault.ownerNonce() == 0
                && registry.getContacts(address(vault))[0] == contacts[0]
        );
        vm.expectRevert("TY_OWNER_SIGNATURE");
        registry.replacePolicySigned(vault, config.policyCommitment, initial, contacts, stale);
        contacts = new bytes32[](234);
        vm.expectRevert("TY_CONTACTS_BAD_LEN");
        registry.replacePolicySigned(vault, commitment, initial, contacts, sig);
    }
}
