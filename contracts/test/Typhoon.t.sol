// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Guardrails} from "../src/Guardrails.sol";
import {IVeil, IVeilAccount, IVeilComputeTarget} from "../src/IVeil.sol";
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

// Test doubles isolate the guardrails derive and settle. tests/local.mjs proves and settles them
// with the real Veil pool, its Yul modules, the on-chain SNIP-36 verifier and the native prover.
contract Verifier {}

/// Stands in for Veil's pool: `derive` calls the registry's privacyCompute as
/// private_transfer_with_compute_derive does inside the proof (with the identity key the pool
/// computes from the sender), `settle` calls privacyInvokeWithComputation as
/// privateTransferWithComputeSettle does after applying the transfer.
contract Pool {
    address public verifier;
    bool public fail;
    uint256 constant MASK250 = (uint256(1) << 250) - 1;
    uint256 constant TAG = 0x5645494c5f4944454e544954595f4b4559; // 'VEIL_IDENTITY_KEY'

    constructor(address v) {
        verifier = v;
    }

    function setFail(bool b) external {
        fail = b;
    }

    function proofConfig() external view returns (address, uint256, uint256) {
        return (verifier, 11, 22);
    }

    function identityKey(address sender, uint256 viewingKey, address target) public pure returns (uint256) {
        return uint256(keccak256(abi.encode(TAG, sender, viewingKey, target))) & MASK250;
    }

    function derive(
        IVeilComputeTarget target,
        address sender,
        uint256 viewingKey,
        uint256 token,
        uint256 amount,
        uint256 recipient,
        uint256 blockNumber,
        uint256[] calldata data
    ) external view returns (uint256[] memory) {
        return target.privacyCompute(identityKey(sender, viewingKey, address(target)), token, amount, recipient, blockNumber, data);
    }

    function settle(IVeilComputeTarget target, uint256[] calldata result) external {
        target.privacyInvokeWithComputation(result);
        require(!fail, "POOL_REJECTED");
    }
}

interface AccountVm {
    function addr(uint256 key) external returns (address);
    function sign(uint256 key, bytes32 hash) external returns (uint8, bytes32, bytes32);
    function expectRevert(bytes calldata) external;
    function prank(address who) external;
    function roll(uint256 n) external;
    function txGasPrice(uint256 price) external;
}

contract ComputeTest {
    AccountVm constant vm = AccountVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant AGENT_KEY = 0xa6e7;
    uint256 constant OWNER_KEY = 0x0e4e;
    uint256 constant VIEWING_KEY = 0x1234567;
    uint256 constant TOKEN = 7;
    uint256 constant RECIPIENT = 42;
    uint256 constant SNIP = (uint256(1) << 250) - 1;
    Pool pool;
    TyphoonRegistry registry;
    TyphoonVault vault;
    uint256[] data; // [vault, viewing key, blinding word, Cairo policy words]

    function setUp() public {
        vm.roll(205);
        pool = new Pool(address(new Verifier()));
        registry = new TyphoonRegistry(IVeil(address(pool)));
        uint256[] memory p = new uint256[](37);
        (p[0], p[2], p[3], p[4], p[5]) = (6, 100, 3, 2, 2);
        (p[6], p[7], p[8]) = (TOKEN, 10, 15);
        (p[9], p[10], p[11]) = (8, 20, 30);
        (p[33], p[34]) = (1, RECIPIENT);
        uint256[] memory envelope = new uint256[](38);
        envelope[0] = 0xb1d;
        for (uint256 i; i < 37; ++i) envelope[i + 1] = p[i];
        vm.prank(vm.addr(OWNER_KEY));
        vault = TyphoonVault(
            registry.createVault(
                vm.addr(AGENT_KEY), keccak256(abi.encode(VIEWING_KEY)), keccak256(abi.encode(envelope)), new bytes(35 * 32 + 28)
            )
        );
        data = new uint256[](40);
        (data[0], data[1]) = (uint160(address(vault)), VIEWING_KEY);
        for (uint256 i; i < 38; ++i) data[i + 2] = envelope[i];
    }

    function _derive(uint256 amount) internal view returns (uint256[] memory) {
        return pool.derive(registry, address(vault), VIEWING_KEY, TOKEN, amount, RECIPIENT, block.number, data);
    }

    function _spent() internal view returns (uint256[11] memory used) {
        (uint256 salt, uint256[11] memory c) = vault.spendState();
        for (uint256 i; i < 11; ++i) {
            used[i] = c[i] ^ (uint256(keccak256(abi.encode(Guardrails.DOMAIN, block.chainid, address(vault), VIEWING_KEY, salt, i))) & Guardrails.MASK);
        }
    }

    function testGuardedTransfersRecordAndRefuse() public {
        uint256[] memory r = _derive(10);
        require(r.length == 15 && r[0] == Guardrails.DOMAIN && r[1] == uint160(address(vault)) && r[2] == vault.sequence());
        for (uint256 i; i < r.length; ++i) require(r[i] < 0x800000000000011000000000000000000000000000000000000000000000001, "felt");
        pool.settle(registry, r);
        uint256[11] memory used = _spent();
        require(vault.sequence() == 2 && used[0] == 205 && used[1] == 1 && used[2] == TOKEN && used[3] == 10);
        // the window: 15 per 100 blocks
        vm.expectRevert("TY_WINDOW");
        this.deriveAs(6);
        pool.settle(registry, _derive(5));
        used = _spent();
        require(used[3] == 15 && used[1] == 2);
        // a fresh window
        vm.roll(300);
        pool.settle(registry, _derive(10));
        used = _spent();
        require(used[0] == 300 && used[1] == 1 && used[3] == 10);
    }

    function deriveAs(uint256 amount) external view returns (uint256[] memory) {
        return _derive(amount);
    }

    function testSettleRollsBackAndRefusesStaleOrForeignResults() public {
        uint256[] memory r = _derive(10);
        pool.setFail(true);
        vm.expectRevert("POOL_REJECTED");
        pool.settle(registry, r);
        require(vault.sequence() == 1);
        pool.setFail(false);
        pool.settle(registry, r);
        vm.expectRevert("TY_STALE");
        pool.settle(registry, r);
        // only the pool, and exactly the record
        uint256[] memory r2 = _derive(1);
        vm.expectRevert("TY_NOT_POOL");
        registry.privacyInvokeWithComputation(r2);
        uint256[] memory longer = new uint256[](16);
        for (uint256 i; i < 15; ++i) longer[i] = r2[i];
        vm.expectRevert("TY_RESULT");
        pool.settle(registry, longer);
        pool.settle(registry, r2);
    }

    function testIdentityKeyPolicyAndKeyBindTheVault() public {
        // a proof of another sender
        uint256 other = pool.identityKey(address(0xBAD), VIEWING_KEY, address(registry));
        vm.expectRevert("TY_IDENTITY");
        registry.privacyCompute(other, TOKEN, 1, RECIPIENT, block.number, data);
        // a key that is not the vault's committed viewing key
        data[1] = VIEWING_KEY + 1;
        vm.expectRevert("TY_VIEWING_KEY");
        pool.derive(registry, address(vault), VIEWING_KEY + 1, TOKEN, 1, RECIPIENT, block.number, data);
        data[1] = VIEWING_KEY;
        // another policy
        data[10] += 1;
        vm.expectRevert("TY_POLICY");
        this.deriveAs(1);
        data[10] -= 1;
        // an unknown vault
        data[0] = 0xBEEF;
        vm.expectRevert("TY_VAULT");
        this.deriveAs(1);
        data[0] = uint160(address(vault));
        // the recipient and the token are the transfer's own
        vm.expectRevert("TY_RECIPIENT");
        pool.derive(registry, address(vault), VIEWING_KEY, TOKEN, 1, 41, block.number, data);
        vm.expectRevert("TY_TOKEN");
        pool.derive(registry, address(vault), VIEWING_KEY, 5, 1, RECIPIENT, block.number, data);
    }

    function testOnlyInsideTheProofAndNotWhilePausedOrBraked() public {
        vm.txGasPrice(1);
        vm.expectRevert("TY_DERIVE_ONLY_IN_PROOF");
        this.deriveAs(1);
        vm.txGasPrice(0);
        uint256[] memory r = _derive(1);
        vm.prank(vm.addr(OWNER_KEY));
        vault.setPaused(true);
        vm.expectRevert("TY_PAUSED");
        this.deriveAs(1);
        vm.expectRevert("TY_STALE");
        pool.settle(registry, r);
        vm.prank(vm.addr(OWNER_KEY));
        vault.setPaused(false);
        registry.setAgentsPaused(true);
        vm.expectRevert("TY_AGENTS_PAUSED");
        this.deriveAs(1);
        r = _derive2();
        vm.expectRevert("TY_AGENTS_PAUSED");
        pool.settle(registry, r);
        registry.setAgentsPaused(false);
        pool.settle(registry, r);
    }

    /// a record computed with the brake off (to settle while it is on)
    function _derive2() internal returns (uint256[] memory r) {
        registry.setAgentsPaused(false);
        r = _derive(1);
        registry.setAgentsPaused(true);
    }

    // ── the vault as a Veil account ──

    function _sig(uint256 key, uint256 role, bytes32 hash) internal returns (uint256[] memory s) {
        bytes32 intent = keccak256(abi.encode(Guardrails.DOMAIN, block.chainid, address(vault), address(pool), vault.sequence(), role, hash));
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(key, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", intent)));
        s = new uint256[](6);
        (s[0], s[1], s[2]) = (role, uint256(r) & type(uint128).max, uint256(r) >> 128);
        (s[3], s[4], s[5]) = (uint256(ss) & type(uint128).max, uint256(ss) >> 128, v - 27);
    }

    function _ok(uint256 key, uint256 role, string memory action, uint256 target) internal returns (bool) {
        bytes32 hash = keccak256(abi.encode(action, target));
        return vault.isValidVeilAuthorization(hash, uint256(keccak256(bytes(action))) & SNIP, target, _sig(key, role, hash))
            == IVeilAccount.isValidVeilAuthorization.selector;
    }

    function testAgentKeyOnlyRegistersShieldsAndSendsGuarded() public {
        uint256 reg = uint160(address(registry));
        require(_ok(AGENT_KEY, 0, "register_viewing_key_derive", 0), "register");
        require(_ok(AGENT_KEY, 0, "deposit_derive", 0), "deposit");
        require(_ok(AGENT_KEY, 0, "private_transfer_with_compute_derive", reg), "guarded transfer");
        require(!_ok(AGENT_KEY, 0, "private_transfer_with_compute_derive", 0xBEEF), "another target");
        require(!_ok(AGENT_KEY, 0, "private_transfer_derive", 0), "plain transfer");
        require(!_ok(AGENT_KEY, 0, "withdraw_derive", 0), "withdrawal");
        require(!_ok(AGENT_KEY, 0, "invoke_derive", 0), "invoke");
        require(!_ok(AGENT_KEY, 1, "private_transfer_derive", 0), "the agent posing as owner");
        require(_ok(OWNER_KEY, 1, "private_transfer_derive", 0), "the owner");
        require(_ok(OWNER_KEY, 1, "withdraw_derive", 0), "the owner withdraws");
        // ERC-1271 shows no derive: the owner only
        bytes32 hash = keccak256("plain");
        uint256[] memory a = _sig(AGENT_KEY, 0, hash);
        require(vault.isValidSignature(hash, abi.encodePacked(a)) == 0xffffffff, "agent via ERC-1271");
        uint256[] memory o = _sig(OWNER_KEY, 1, hash);
        require(vault.isValidSignature(hash, abi.encodePacked(o)) == 0x1626ba7e, "owner via ERC-1271");
        // outside a proof the vault validates nothing
        vm.txGasPrice(1);
        require(!_ok(OWNER_KEY, 1, "withdraw_derive", 0), "gas price");
        vm.txGasPrice(0);
        // paused, rotated: the agent's key stops at once
        vm.prank(vm.addr(OWNER_KEY));
        vault.setPaused(true);
        require(!_ok(AGENT_KEY, 0, "private_transfer_with_compute_derive", reg), "paused");
        vm.prank(vm.addr(OWNER_KEY));
        vault.setPaused(false);
        vm.prank(vm.addr(OWNER_KEY));
        vault.rotateAgent(address(0));
        require(!_ok(AGENT_KEY, 0, "deposit_derive", 0), "removed");
    }

    function testSignatureBoundToSequence() public {
        bytes32 hash = keccak256("a transfer");
        uint256 action = uint256(keccak256("private_transfer_with_compute_derive")) & SNIP;
        uint256[] memory s = _sig(AGENT_KEY, 0, hash);
        require(vault.isValidVeilAuthorization(hash, action, uint160(address(registry)), s) != 0xffffffff);
        pool.settle(registry, _derive(1)); // the record moved on
        require(vault.isValidVeilAuthorization(hash, action, uint160(address(registry)), s) == 0xffffffff, "stale");
    }

    function testOwnerNameRotationAndBoundaries() public {
        bytes32[8] memory name;
        name[7] = bytes32(uint256(7));
        vm.expectRevert("TY_OWNER");
        vault.setName(name);
        vm.prank(vm.addr(OWNER_KEY));
        vault.setName(name);
        require(vault.getName()[7] == name[7]);
        uint256[11] memory c;
        vm.expectRevert("TY_REGISTRY");
        vault.consume(1, 1, c);
        vm.expectRevert("TY_POLICY_OWNER");
        registry.replacePolicy(vault, bytes32(uint256(37)), new bytes(35 * 32 + 28));
        // a policy change keeps the record; the next derive must use the new policy
        pool.settle(registry, _derive(10));
        vm.prank(vm.addr(OWNER_KEY));
        registry.replacePolicy(vault, bytes32(uint256(37)), new bytes(35 * 32 + 28));
        (uint256 salt,) = vault.spendState();
        require(salt != 0 && vault.guardrailsVersion() == 2);
        vm.expectRevert("TY_POLICY");
        this.deriveAs(1);
    }

    function testAdminHandoffAndRenounce() public {
        registry.transferAdmin(address(99));
        vm.expectRevert("TY_ADMIN");
        registry.acceptAdmin();
        vm.prank(address(99));
        registry.acceptAdmin();
        vm.expectRevert("TY_ADMIN");
        registry.setAgentsPaused(true);
        vm.prank(address(99));
        registry.renounceAdmin();
        require(registry.admin() == address(0));
    }
}
