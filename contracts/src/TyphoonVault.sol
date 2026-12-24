// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVeil, IVeilAccount, IERC20} from "./IVeil.sol";
import {OwnerAuthorization} from "./OwnerAuthorization.sol";
import {Guardrails} from "./Guardrails.sol";

/// A Veil account with a shared runtime across all owners (no immutables: every vault has the same
/// code, so one compute program covers them all). The agent's key is honored only where Veil tells
/// the vault which derive it authorizes (IVeilAccount): registering the vault, shielding its public
/// funds, and private transfers its registry computes with (`private_transfer_with_compute_derive`,
/// target = registry), where the registry enforces the guardrails inside the proof. Through ERC-1271
/// (which shows only a hash) the vault accepts its owner only. No arbitrary calls or delegatecall.
contract TyphoonVault is IVeilAccount {
    uint256 private constant SNIP_MASK = (uint256(1) << 250) - 1;
    /// Starknet selectors (keccak mod 2^250) of the Veil derives the agent may authorize.
    uint256 private constant REGISTER = uint256(keccak256("register_viewing_key_derive")) & SNIP_MASK;
    uint256 private constant DEPOSIT = uint256(keccak256("deposit_derive")) & SNIP_MASK;
    uint256 private constant COMPUTE_TRANSFER = uint256(keccak256("private_transfer_with_compute_derive")) & SNIP_MASK;
    bytes4 private constant FAIL = 0xffffffff;

    IVeil public pool;
    address public registry;
    address public owner;
    address public agent;
    bool public paused;
    uint256 public sequence;
    bytes32 public policyHash;
    bytes32 public viewingCommitment;
    Guardrails.State private state;
    bytes32[8] private encryptedName;
    uint64 public guardrailsVersion;
    uint64 public guardrailsSavedAt;
    address public linkedWallet;
    uint256 public ownerNonce;
    bytes32 private constant NAME_TYPE = keccak256("SetName(bytes32[8] name,uint256 nonce)");
    bytes32 private constant AGENT_TYPE = keccak256("SetAgent(address agent,uint256 nonce)");
    bytes32 private constant PAUSE_TYPE = keccak256("SetPaused(bool paused,uint256 nonce)");
    event NameSet();
    event Configured(uint256 sequence, address agent, bool paused, bytes32 policyHash);
    event Shielded(address indexed token, uint256 amount);

    constructor(
        IVeil pool_,
        address registry_,
        address owner_,
        address linkedWallet_,
        address agent_,
        bytes32 viewingCommitment_,
        bytes32 policyHash_,
        bytes32[8] memory name_
    ) {
        require(owner_ != address(0) && viewingCommitment_ != 0, "TY_OWNER");
        registry = registry_;
        linkedWallet = linkedWallet_;
        encryptedName = name_;
        pool = pool_;
        owner = owner_;
        viewingCommitment = viewingCommitment_;
        guardrailsVersion = 1;
        guardrailsSavedAt = uint64(block.timestamp);
        _configure(agent_, false, policyHash_);
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "TY_OWNER");
        _;
    }

    modifier onlyRegistry() {
        require(msg.sender == registry, "TY_REGISTRY");
        _;
    }

    // ───────────────────────────── owner actions ─────────────────────────────

    function nameDigest(bytes32[8] calldata name) public view returns (bytes32) {
        return OwnerAuthorization.digest(keccak256(abi.encode(NAME_TYPE, keccak256(abi.encode(name)), ownerNonce)));
    }

    function agentDigest(address next) public view returns (bytes32) {
        return OwnerAuthorization.digest(keccak256(abi.encode(AGENT_TYPE, next, ownerNonce)));
    }

    function pauseDigest(bool stop) public view returns (bytes32) {
        return OwnerAuthorization.digest(keccak256(abi.encode(PAUSE_TYPE, stop, ownerNonce)));
    }

    function setNameSigned(bytes32[8] calldata name, bytes calldata signature) external {
        OwnerAuthorization.check(owner, nameDigest(name), signature);
        _setName(name);
    }

    function setPausedSigned(bool stop, bytes calldata signature) external {
        OwnerAuthorization.check(owner, pauseDigest(stop), signature);
        _pause(stop);
    }

    function rotateAgentSigned(address next, bytes calldata signature) external {
        OwnerAuthorization.check(owner, agentDigest(next), signature);
        _rotate(next);
    }

    function setName(bytes32[8] calldata name) external onlyOwner {
        _setName(name);
    }

    function _setName(bytes32[8] calldata name) private {
        ++ownerNonce;
        encryptedName = name;
        emit NameSet();
    }

    function getName() external view returns (bytes32[8] memory) {
        return encryptedName;
    }

    function _configure(address next, bool stop, bytes32 commitment) private {
        require(next != owner && commitment != 0, "TY_CONFIG");
        agent = next;
        paused = stop;
        policyHash = commitment;
        emit Configured(++sequence, next, stop, commitment);
    }

    function setPaused(bool stop) external onlyOwner {
        _pause(stop);
    }

    function _pause(bool stop) private {
        ++ownerNonce;
        _configure(agent, stop, policyHash);
    }

    function rotateAgent(address next) external onlyOwner {
        _rotate(next);
    }

    function _rotate(address next) private {
        ++ownerNonce;
        _configure(next, paused, policyHash);
    }

    // Rule changes never erase spending. The next guarded transfer reconciles by asset.
    function replacePolicy(address caller, bytes32 commitment) external onlyRegistry {
        require(caller == owner, "TY_POLICY_OWNER");
        ++guardrailsVersion;
        guardrailsSavedAt = uint64(block.timestamp);
        _configure(agent, paused, commitment);
    }

    function recoverPublic(address token, uint256 amount) external onlyOwner {
        _tokenCall(token, abi.encodeCall(IERC20.transfer, (owner, amount)));
    }

    // ───────────────────────────── Veil account ─────────────────────────────

    /// What the registry's guardrails derive reads inside the proof (one call, small return).
    function computeState()
        external
        view
        returns (
            uint256 sequence_,
            bytes32 policyHash_,
            bytes32 viewingCommitment_,
            address agent_,
            bool paused_,
            uint256 salt,
            uint256[11] memory counters
        )
    {
        return (sequence, policyHash, viewingCommitment, agent, paused, state.salt, state.counters);
    }

    function spendState() external view returns (uint256, uint256[11] memory) {
        return (state.salt, state.counters);
    }

    /// The signature words: [role, r.lo, r.hi, s.lo, s.hi, parity]; role 0 the agent, 1 the owner.
    /// The key signs EIP-191 over keccak(DOMAIN, chain, vault, pool, sequence, role, hash): bound
    /// to this vault's current sequence, so a pause, a rotation or a settled transfer voids every
    /// outstanding authorization. Proof-only (gas price 0): outside a Veil proof the vault
    /// validates nothing.
    function _signer(bytes32 hash, uint256 role, uint256 rl, uint256 rh, uint256 sl, uint256 sh, uint256 parity)
        private
        view
        returns (address)
    {
        if (tx.gasprice != 0 || role > 1 || parity > 1 || (rl | rh | sl | sh) >> 128 != 0) return address(0);
        bytes32 intent = keccak256(abi.encode(Guardrails.DOMAIN, block.chainid, address(this), pool, sequence, role, hash));
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", intent));
        uint256 s = sl | sh << 128;
        if (s > 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0) return address(0);
        return ecrecover(digest, uint8(parity + 27), bytes32(rl | rh << 128), bytes32(s));
    }

    /// IVeilAccount: Veil tells the vault which derive (`action`) and compute target it authorizes.
    /// The agent may register the vault, shield its public funds, and send transfers its registry
    /// computes with; nothing else (no plain transfer, withdrawal, swap or order) and nothing while
    /// paused or unset. The owner may authorize any derive.
    function isValidVeilAuthorization(bytes32 hash, uint256 action, uint256 target, uint256[] calldata sig)
        external
        view
        returns (bytes4)
    {
        if (sig.length != 6) return FAIL;
        uint256 role = sig[0];
        if (role == 0) {
            if (paused || agent == address(0)) return FAIL;
            bool allowed =
                action == REGISTER || action == DEPOSIT || (action == COMPUTE_TRANSFER && target == uint160(registry));
            if (!allowed) return FAIL;
        }
        address signer = _signer(hash, role, sig[1], sig[2], sig[3], sig[4], sig[5]);
        if (signer == address(0) || signer != (role == 0 ? agent : owner)) return FAIL;
        return IVeilAccount.isValidVeilAuthorization.selector;
    }

    /// ERC-1271 shows only the hash, never the derive: the owner only. The agent's key works
    /// exclusively through isValidVeilAuthorization.
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 192) return FAIL;
        (uint256 role, uint256 rl, uint256 rh, uint256 sl, uint256 sh, uint256 parity) =
            abi.decode(sig, (uint256, uint256, uint256, uint256, uint256, uint256));
        if (role != 1) return FAIL;
        address signer = _signer(hash, role, rl, rh, sl, sh, parity);
        return signer != address(0) && signer == owner ? bytes4(0x1626ba7e) : FAIL;
    }

    /// The registry's settle (privacyInvokeWithComputation), after the pool applied the guarded
    /// transfer: the record moves on from exactly the sequence the proof computed at.
    function consume(uint256 seq, uint256 salt, uint256[11] calldata counters) external onlyRegistry {
        require(seq == sequence, "TY_STALE");
        require(!paused && agent != address(0), "TY_PAUSED");
        require(salt != 0, "TY_SALT");
        ++sequence;
        state.salt = salt;
        state.counters = counters;
    }

    /// Shield public tokens this vault holds: settle a proven Veil deposit of this vault (signed by
    /// its agent or owner) with exactly that allowance, cleared afterwards. Anyone may send it: the
    /// proof is the authorization.
    function shieldSettle(uint256[] calldata facts, uint256[] calldata payload, bytes calldata proof) external {
        // Serde(DepositNote): [owner, token, amount, note_id, ...]
        require(payload.length == 10 && payload[0] == uint160(address(this)), "TY_DEPOSIT");
        require(payload[1] <= type(uint160).max && payload[2] <= type(uint128).max, "TY_DEPOSIT");
        address token = address(uint160(payload[1]));
        _tokenCall(token, abi.encodeCall(IERC20.approve, (address(pool), payload[2])));
        pool.depositSettle(facts, payload, proof);
        _tokenCall(token, abi.encodeCall(IERC20.approve, (address(pool), 0)));
        emit Shielded(token, payload[2]);
    }

    function _tokenCall(address token, bytes memory data) private {
        (bool ok, bytes memory ret) = token.call(data);
        require(ok && token.code.length != 0 && (ret.length == 0 || abi.decode(ret, (bool))), "TY_TOKEN_CALL");
    }
}
