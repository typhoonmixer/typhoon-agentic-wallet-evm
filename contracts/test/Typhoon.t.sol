// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Guardrails} from "../src/Guardrails.sol";
import {IVeil, ISnip36} from "../src/IVeil.sol";
import {TyphoonRegistry} from "../src/TyphoonRegistry.sol";
import {TyphoonVault} from "../src/TyphoonVault.sol";

interface Cheats {
    function chainId(uint256 id) external;
    function expectRevert(bytes calldata) external;
    function roll(uint256 timestamp) external;
    function prank(address sender) external;
}

contract PolicyTest {
    Cheats constant vm = Cheats(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256[] policy;

    function setUp() public {
        vm.roll(205);
        policy = new uint256[](37);
        policy[0] = 6;
        policy[2] = 100;
        policy[3] = 3;
        policy[4] = 2;
        policy[5] = 2;
        policy[6] = 7;
        policy[7] = 10;
        policy[8] = 15;
        policy[9] = 8;
        policy[10] = 20;
        policy[11] = 30;
        policy[33] = 1;
        policy[34] = 42;
    }

    function charge(
        uint256[] calldata p,
        uint256[11] memory state,
        uint256 token,
        uint256 amount,
        uint256 recipient,
        bool withdraw
    ) external view returns (uint256[11] memory, uint256) {
        uint256 deadline = Guardrails.charge(p, state, token, amount, recipient, withdraw, block.number);
        return (state, deadline);
    }

    function testTokenCapsAndSharedTransactionCount() public {
        uint256[11] memory s;
        (s,) = this.charge(policy, s, 7, 10, 42, false);
        vm.expectRevert("TY_WINDOW");
        this.charge(policy, s, 7, 6, 42, false);
        (s,) = this.charge(policy, s, 8, 20, 42, false);
        (s,) = this.charge(policy, s, 7, 5, 42, false);
        require(s[1] == 3 && s[3] == 15 && s[5] == 20);
        vm.expectRevert("TY_COUNT");
        this.charge(policy, s, 8, 1, 42, false);
    }

    function testExpiryAndWindowRollover() public {
        uint256[11] memory s;
        uint256 deadline;
        (s, deadline) = this.charge(policy, s, 7, 10, 42, false);
        require(deadline == 299);
        vm.roll(300);
        policy[1] = 304;
        (s, deadline) = this.charge(policy, s, 7, 10, 42, false);
        require(deadline == 304 && s[1] == 1 && s[3] == 10 && s[0] == 300);
        vm.roll(305);
        vm.expectRevert("TY_EXPIRED");
        this.charge(policy, s, 7, 1, 42, false);
    }

    function testRestrictedOperations() public {
        uint256[11] memory s;
        vm.expectRevert("TY_PER_TX");
        this.charge(policy, s, 7, 11, 42, false);
        vm.expectRevert("TY_TOKEN");
        this.charge(policy, s, 5, 1, 42, false);
        vm.expectRevert("TY_RECIPIENT");
        this.charge(policy, s, 7, 1, 41, false);
        vm.expectRevert("TY_WITHDRAW");
        this.charge(policy, s, 7, 1, 42, true);
        policy[4] = 3;
        this.charge(policy, s, 7, 1, 42, true);
    }

    function testZeroMeansNoSpending() public {
        uint256[11] memory s;
        policy[7] = 0;
        vm.expectRevert("TY_PER_TX");
        this.charge(policy, s, 7, 1, 42, false);
    }

    function testRuleOrderAndRemovalPreserveBudget() public {
        uint256[11] memory s;
        policy[3] = 0;
        (s,) = this.charge(policy, s, 7, 10, 42, false);
        policy[5] = 1;
        policy[6] = 8;
        policy[9] = 0;
        policy[10] = 0;
        policy[11] = 0;
        (s,) = this.charge(policy, s, 8, 1, 42, false);
        require(s[2] == 8 && s[3] == 1 && s[4] == 7 && s[5] == 10);
        policy[5] = 2;
        policy[9] = 7;
        policy[10] = 10;
        policy[11] = 15;
        policy[2] = 110;
        vm.expectRevert("TY_WINDOW");
        this.charge(policy, s, 7, 6, 42, false);
        (s,) = this.charge(policy, s, 7, 5, 42, false);
        require(s[5] == 15 && s[1] == 3);
    }

    function testNoPaymentWithoutTradingChecksOrPrices() public {
        uint256[11] memory s;
        policy[35] = 1;
        vm.expectRevert("TY_TOKEN_NOT_PRICED");
        this.charge(policy, s, 7, 1, 42, false);
        policy[0] = 7;
        for (uint256 i; i < 32; i++) policy.push(0);
        vm.expectRevert("TY_TRADING_ENGINE_REQUIRED");
        this.charge(policy, s, 7, 1, 42, false);
    }

    function testDuplicateAndInvalidTokenLimits() public {
        uint256[11] memory s;
        policy[9] = 7;
        vm.expectRevert("TY_GUARDRAILS_MALFORMED");
        this.charge(policy, s, 7, 1, 42, false);
        policy[9] = 8;
        policy[8] = 9;
        vm.expectRevert("TY_GUARDRAILS_MALFORMED");
        this.charge(policy, s, 7, 1, 42, false);
    }

    function testFuzzPerPayment(uint128 n) public {
        uint256[11] memory s;
        if (n == 0) vm.expectRevert("TY_AMOUNT");
        else if (n > 10) vm.expectRevert("TY_PER_TX");
        this.charge(policy, s, 7, n, 42, false);
    }
}

// Test doubles isolate the routing and state transition. tests/local.mjs
// separately proves and settles with the actual Veil pool and SNIP-36 verifier.
contract Recorded {
    mapping(bytes32 => bool) public proven;

    function statementKey(uint256[] calldata f, address a, uint256[] calldata m) public pure returns (bytes32) {
        return keccak256(abi.encode(f, a, m));
    }

    function proveSnip36(bytes calldata, uint256[] calldata f, address a, uint256[] calldata m)
        external
        returns (bytes32 key)
    {
        key = statementKey(f, a, m);
        proven[key] = true;
    }

    function verifySnip36(bytes calldata, uint256[] calldata f, address a, uint256[] calldata m)
        external
        view
        returns (bool)
    {
        return proven[statementKey(f, a, m)];
    }
}

contract Pool {
    address public verifier;
    bool public fail;

    constructor(address v) {
        verifier = v;
    }

    function configure(address v) external {
        verifier = v;
    }

    function setFail(bool b) external {
        fail = b;
    }

    function proofConfig() external view returns (address, uint256, uint256) {
        return (verifier, 11, 22);
    }

    function messageHash(uint256[] calldata m) external pure returns (uint256) {
        return uint256(keccak256(abi.encode(m)));
    }

    function privateTransferSettle(uint256[] calldata f, uint256[] calldata m, bytes calldata proof) external view {
        require(f[2] == 11 && f[8] == uint256(keccak256(abi.encode(m))));
        require(ISnip36(verifier).verifySnip36(proof, f, address(this), m));
        uint256[] memory changed = m;
        ++changed[0];
        require(!ISnip36(verifier).verifySnip36(proof, f, address(this), changed));
        require(!fail, "POOL_REJECTED");
    }
}

contract RoutingTest {
    Cheats constant vm = Cheats(address(uint160(uint256(keccak256("hevm cheat code")))));
    Recorded verifier;
    Pool pool;
    TyphoonRegistry registry;
    TyphoonVault vault;
    uint256[] f;
    uint256[] m;

    function setUp() public {
        verifier = new Recorded();
        pool = new Pool(address(verifier));
        registry = new TyphoonRegistry(IVeil(address(pool)));
        registry.pin(33);
        pool.configure(address(registry));
        vault = TyphoonVault(
            registry.createVault(address(45), bytes32(uint256(42)), bytes32(uint256(43)), new bytes(35 * 32 + 28))
        );
        f = new uint256[](9);
        f[0] = 0x50524f4f4632;
        f[1] = 0x5649525455414c5f534e4f53;
        f[2] = 33;
        f[3] = 0x5649525455414c5f534e4f5330;
        f[4] = 100;
        f[6] = 22;
        f[7] = 1;
        m = new uint256[](34);
        m[0] = Guardrails.DOMAIN;
        m[1] = 3;
        m[2] = vault.sequence();
        m[3] = 100;
        m[4] = 9;
        m[5] = 71;
        verifier.proveSnip36("", f, address(vault), m);
    }

    function testRollbackThenSettleAndReplay() public {
        pool.setFail(true);
        vm.expectRevert("POOL_REJECTED");
        registry.settle(vault, f, m);
        (uint256 salt,) = vault.spendState();
        require(vault.sequence() == 1 && salt == 0);
        pool.setFail(false);
        registry.settle(vault, f, m);
        (uint256 afterSalt, uint256[11] memory spent) = vault.spendState();
        require(vault.sequence() == 2 && afterSalt == 9 && spent[0] == 71);
        vm.expectRevert("TY_STALE");
        registry.settle(vault, f, m);
    }

    function testSpentStatePersistsWhenPausedOrRotated() public {
        registry.settle(vault, f, m);
        vault.setPaused(true);
        vault.rotateAgent(address(46));
        (uint256 salt,) = vault.spendState();
        require(salt == 9 && vault.sequence() == 4);
        registry.replacePolicy(vault, bytes32(uint256(20)), new bytes(35 * 32 + 28));
        (salt,) = vault.spendState();
        require(salt == 9 && vault.sequence() == 5 && vault.guardrailsVersion() == 2);
    }

    function testStaleAfterPauseAndResume() public {
        vault.setPaused(true);
        vault.setPaused(false);
        vm.expectRevert("TY_STALE");
        registry.settle(vault, f, m);
    }

    function testRejectsUnboundProvingHeight() public {
        m[3] = 101;
        verifier.proveSnip36("", f, address(vault), m);
        vm.expectRevert("TY_BASE_BLOCK");
        registry.settle(vault, f, m);
    }

    function testProofBoundToTargetAndMessage() public {
        vm.prank(address(47));
        TyphoonVault other = TyphoonVault(
            registry.createVault(address(46), bytes32(uint256(42)), bytes32(uint256(43)), new bytes(35 * 32 + 28))
        );
        vm.expectRevert("TY_PROOF");
        registry.settle(other, f, m);
        m[12] = 123;
        vm.expectRevert("TY_PROOF");
        registry.settle(vault, f, m);
        f[2] = 11;
        vm.expectRevert("TY_PROGRAM");
        registry.settle(vault, f, m);
    }

    function testBnbAgentCannotWithdraw() public {
        vm.chainId(97);
        m[1] = 4;
        verifier.proveSnip36("", f, address(vault), m);
        vm.expectRevert("TY_PRIVATE_ONLY");
        registry.settle(vault, f, m);
        m[1] = 3;
        registry.settle(vault, f, m);
    }

    function testOriginalProofRoute() public {
        f[2] = 11;
        require(!registry.verifySnip36("", f, address(pool), m));
        bytes32 key = registry.proveSnip36("", f, address(pool), m);
        require(key == registry.statementKey(f, address(pool), m));
        require(registry.proven(key) && registry.verifySnip36("", f, address(pool), m));
    }

    function testOwnerNameAndAgentRevocation() public {
        bytes32[8] memory name;
        name[7] = bytes32(uint256(7));
        vm.expectRevert("TY_OWNER");
        vm.prank(address(45));
        vault.setName(name);
        vault.setName(name);
        require(vault.getName()[7] == name[7]);
        vault.rotateAgent(address(0));
        require(vault.agent() == address(0));
        vm.expectRevert("TY_STALE");
        registry.settle(vault, f, m);
    }

    function testAdminHandoffAndGlobalPause() public {
        registry.transferAdmin(address(99));
        vm.expectRevert("TY_ADMIN");
        registry.acceptAdmin();
        vm.prank(address(99));
        registry.acceptAdmin();
        vm.expectRevert("TY_ADMIN");
        registry.setAgentsPaused(true);
        vm.prank(address(99));
        registry.setAgentsPaused(true);
        vm.expectRevert("TY_AGENTS_PAUSED");
        registry.settle(vault, f, m);
        require(vault.sequence() == 1);
        m[3] = 0;
        m[4] = 0;
        verifier.proveSnip36("", f, address(vault), m);
        registry.settle(vault, f, m);
        require(vault.sequence() == 2);
    }

    function testOwnerAndRegistryBoundaries() public {
        vm.expectRevert("TY_INSTALLER");
        registry.pin(42);
        vm.expectRevert("TY_REGISTRY");
        vault.consume(m);
        vm.expectRevert("TY_OWNER");
        vm.prank(address(45));
        vault.setPaused(true);
        vm.expectRevert("TY_POLICY_OWNER");
        vm.prank(address(45));
        registry.replacePolicy(vault, bytes32(uint256(37)), new bytes(35 * 32 + 28));
    }
}
