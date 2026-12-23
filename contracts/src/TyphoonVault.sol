// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVeil, IERC20} from "./IVeil.sol";
import {OwnerAuthorization} from "./OwnerAuthorization.sol";
import {Guardrails} from "./Guardrails.sol";

/// A Veil account with a shared runtime across all owners. Only derive() returns
/// a variable-length SNIP-36 message. No arbitrary calls or delegatecall.
contract TyphoonVault {
    bytes4 constant REGISTER =
        bytes4(keccak256("register_viewing_key_derive(uint256,uint256,uint256,uint256,uint256,uint256,uint256[])"));
    bytes4 constant DEPOSIT = bytes4(
        keccak256("deposit_derive(uint256,uint256,uint256,uint128,uint128,uint256,uint256,uint256[],uint256[])")
    );
    bytes4 constant TRANSFER = bytes4(
        keccak256(
            "private_transfer_derive(uint256,uint256,uint256,uint256,uint128,uint256,uint256,uint256,uint128,uint128,uint256,uint256[],uint256[])"
        )
    );
    bytes4 constant WITHDRAW = bytes4(
        keccak256(
            "withdraw_derive(uint256,uint256,uint256,uint128,uint256,uint256,uint128,uint256,uint256[],uint256[])"
        )
    );

    IVeil public pool;
    address public registry;
    address public owner;
    address public agent;
    bool public paused;
    uint256 public sequence;
    bytes32 public policyHash;
    bytes32 public viewingCommitment;
    uint256 public veilProgram;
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

    event Configured(uint256 sequence, address agent, bool paused, bytes32 policyHash);

    constructor(
        IVeil pool_,
        uint256 veilProgram_,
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
        veilProgram = veilProgram_;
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

    // Rule changes never erase spending. The next derive reconciles by asset.
    function replacePolicy(address caller, bytes32 commitment) external onlyRegistry {
        require(caller == owner, "TY_POLICY_OWNER");
        ++guardrailsVersion;
        guardrailsSavedAt = uint64(block.timestamp);
        _configure(agent, paused, commitment);
    }

    function spendState() external view returns (uint256, uint256[11] memory) {
        return (state.salt, state.counters);
    }

    // Expose the guarded proof target to the Veil SDK's loader planner.
    function proofValidityBlocks() external view returns (uint64) {
        return pool.proofValidityBlocks();
    }

    function proofConfig() external view returns (address, uint256, uint256) {
        return IVeil(registry).proofConfig();
    }

    /// Veil's Yul module checks the exact SNIP-12 hash. Bind a separate EIP-191
    /// signature to the role, chain, vault, pool and current sequence. The signed
    /// role is read from the very same Veil signature array in derive().
    /// CALLER is outside the Veil AIR. This path only runs under the pinned
    /// registry configuration, whose regular program excludes this runtime.
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (tx.gasprice != 0 || sig.length != 192) return 0xffffffff;
        (uint256 role, uint128 rl, uint128 rh, uint128 sl, uint128 sh, uint8 parity) =
            abi.decode(sig, (uint256, uint128, uint128, uint128, uint128, uint8));
        if (role > 1 || parity > 1 || (role == 0 && (paused || agent == address(0)))) return 0xffffffff;
        (address bridge, uint256 program,) = pool.proofConfig();
        if (bridge != registry || program != veilProgram) return 0xffffffff;
        bytes32 intent =
            keccak256(abi.encode(Guardrails.DOMAIN, block.chainid, address(this), pool, sequence, role, hash));
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", intent));
        bytes32 r = bytes32(uint256(rl) | uint256(rh) << 128);
        bytes32 s = bytes32(uint256(sl) | uint256(sh) << 128);
        if (uint256(s) > 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0) return 0xffffffff;
        address signer = ecrecover(digest, parity + 27, r, s);
        return signer != address(0) && signer == (role == 0 ? agent : owner) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    function _word(bytes calldata data, uint256 i) private pure returns (uint256) {
        uint256 pos = 4 + 32 * i;
        return uint256(bytes32(data[pos:pos + 32]));
    }

    /// Execute inside the native prover only. Never send this calldata to an RPC.
    function derive(bytes calldata data, uint256[] calldata policy) external view returns (uint256[] memory out) {
        require(tx.gasprice == 0 && _word(data, 0) == uint160(address(this)), "TY_SENDER");
        bytes4 sel = bytes4(data[:4]);
        uint256 kind;
        uint256 sigIndex;
        if (sel == REGISTER) (kind, sigIndex) = (1, 6);
        else if (sel == DEPOSIT) (kind, sigIndex) = (2, 7);
        else if (sel == TRANSFER) (kind, sigIndex) = (3, 11);
        else if (sel == WITHDRAW) (kind, sigIndex) = (4, 8);
        else revert("TY_OPERATION");

        uint256 key = _word(data, kind == 3 ? 2 : 1);
        require(keccak256(abi.encode(key)) == viewingCommitment, "TY_VIEWING_KEY");
        uint256 offset = _word(data, sigIndex);
        require(offset == 32 * (sigIndex + (kind == 1 ? 1 : 2)) && _word(data, offset / 32) == 6, "TY_SIGNATURE");
        uint256 role = _word(data, offset / 32 + 1);
        require(role == 1 || (role == 0 && !paused && agent != address(0)), "TY_PAUSED");

        // This is the real deployed Veil derive, with all its issuer, note,
        // signature and hint checks. Decode only after it has succeeded.
        (bool ok, bytes memory answer) = address(pool).staticcall(data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(answer, 32), mload(answer)) }
        }
        uint256[] memory result = abi.decode(answer, (uint256[]));
        require(result[0] == block.chainid && result[1] == uint160(address(pool)), "TY_BINDING");
        out = new uint256[](Guardrails.HEADER + result.length);
        out[0] = block.chainid;
        out[1] = uint160(address(this));
        out[2] = Guardrails.DOMAIN;
        out[3] = kind;
        out[4] = sequence;
        if (role == 0) {
            // The EVM proof engine has no NUMBER opcode. Copy the exact height
            // used here to the verified message. Registry.settle binds it to
            // the authenticated header's base block before any state change.
            require(policy.length != 0 && policy[0] > 0 && policy[0] <= type(uint64).max, "TY_BASE_BLOCK");
            out[5] = policy[0];
            if (kind >= 3) _charge(out, policy[1:], data, key, kind == 4);
        }
        for (uint256 i = 2; i < result.length; ++i) out[Guardrails.HEADER + i] = result[i];
    }

    function _charge(uint256[] memory out, uint256[] calldata policy, bytes calldata data, uint256 key, bool withdrawal)
        private
        view
    {
        require(policy.length != 0 && policy[0] != 0 && keccak256(abi.encode(policy)) == policyHash, "TY_POLICY");
        uint256[11] memory used;
        uint256 salt = state.salt;
        if (salt != 0) {
            for (uint256 i; i < 11; ++i) used[i] = state.counters[i] ^ Guardrails.mask(key, salt, i);
        }
        Guardrails.charge(
            policy[1:],
            used,
            _word(data, withdrawal ? 2 : 3),
            _word(data, withdrawal ? 3 : 4),
            _word(data, withdrawal ? 4 : 1),
            withdrawal,
            out[5]
        );
        salt = uint256(keccak256(abi.encode(Guardrails.DOMAIN, sequence, block.timestamp, keccak256(data))))
            & Guardrails.MASK;
        require(salt != 0, "TY_SALT");
        out[6] = salt;
        for (uint256 i; i < 11; ++i) out[7 + i] = used[i] ^ Guardrails.mask(key, salt, i);
    }

    /// Called only after verification. A revert in the pool rolls this back.
    function consume(uint256[] calldata message) external onlyRegistry {
        require(message[2] == sequence, "TY_STALE");
        ++sequence;
        if (message[4] != 0) {
            require(!paused && message[3] != 0, "TY_PAUSED");
            state.salt = message[4];
            for (uint256 i; i < 11; ++i) state.counters[i] = message[5 + i];
        }
        if (message[1] == 2) {
            address token = address(uint160(message[Guardrails.HEADER + 1]));
            _tokenCall(token, abi.encodeCall(IERC20.approve, (address(pool), message[Guardrails.HEADER + 2])));
        }
    }

    function finishDeposit(address token) external onlyRegistry {
        _tokenCall(token, abi.encodeCall(IERC20.approve, (address(pool), 0)));
    }

    function recoverPublic(address token, uint256 amount) external onlyOwner {
        _tokenCall(token, abi.encodeCall(IERC20.transfer, (owner, amount)));
    }

    function _tokenCall(address token, bytes memory data) private {
        (bool ok, bytes memory ret) = token.call(data);
        require(ok && token.code.length != 0 && (ret.length == 0 || abi.decode(ret, (bool))), "TY_TOKEN_CALL");
    }
}
