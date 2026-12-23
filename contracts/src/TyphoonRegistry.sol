// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVeil, ISnip36} from "./IVeil.sol";
import {TyphoonVault} from "./TyphoonVault.sol";
import {Guardrails} from "./Guardrails.sol";

/// Vault factory and SNIP-36 verifier adapter for one Veil pool.
/// Ordinary Veil calls keep their original verifier and program. Typhoon
/// calls prove an outer vault derive containing the exact Veil payload, then
/// consume the vault sequence and settle on Veil in the same transaction.
contract TyphoonRegistry is ISnip36 {
    IVeil public immutable pool;
    ISnip36 public immutable verifier;
    uint256 public immutable veilProgram;
    uint256 public immutable osConfig;
    address public immutable installer;
    address public admin;
    address public pendingAdmin;
    bool public agentsPaused;
    uint64 public vaultCount;
    event AdminProposed(address indexed next);
    event AdminChanged(address indexed previous, address indexed next);
    event AgentPauseChanged(bool paused);
    modifier onlyAdmin() {
        require(msg.sender == admin, "TY_ADMIN");
        _;
    }

    function transferAdmin(address next) external onlyAdmin {
        // Zero cancels an outstanding handoff.
        pendingAdmin = next;
        emit AdminProposed(next);
    }

    function renounceAdmin() external onlyAdmin {
        require(!agentsPaused, "TY_AGENTS_PAUSED");
        emit AdminChanged(admin, address(0));
        delete pendingAdmin;
        delete admin;
    }

    function acceptAdmin() external {
        require(msg.sender != address(0) && msg.sender == pendingAdmin, "TY_ADMIN");
        emit AdminChanged(admin, msg.sender);
        admin = msg.sender;
        delete pendingAdmin;
    }

    function setAgentsPaused(bool stop) external onlyAdmin {
        agentsPaused = stop;
        emit AgentPauseChanged(stop);
    }

    uint256 public typhoonProgram;

    mapping(address => bool) public isVault;
    mapping(address => bytes) public encryptedPolicy;
    bytes32 private activeStatement;
    bool private busy;

    event VaultCreated(address indexed vault, address indexed owner, address indexed agent);
    event ProgramPinned(uint256 program);
    event Settled(address indexed vault, uint256 sequence, uint256 kind);

    constructor(IVeil pool_) {
        (address original, uint256 program, uint256 os) = pool_.proofConfig();
        require(original.code.length > 0 && program != 0 && os != 0, "TY_BASE");
        pool = pool_;
        verifier = ISnip36(original);
        veilProgram = program;
        osConfig = os;
        installer = msg.sender;
        admin = msg.sender;
    }

    /// One-time setup. The Veil owner reviews both pins before installing this
    /// registry as verifier. There is no mutable program administration.
    function pin(uint256 program) external {
        require(msg.sender == installer && typhoonProgram == 0, "TY_INSTALLER");
        require(program != 0 && program != veilProgram, "TY_PROGRAM");
        typhoonProgram = program;
        emit ProgramPinned(program);
    }

    function proofConfig() external view returns (address, uint256, uint256) {
        return (address(verifier), typhoonProgram, osConfig);
    }

    function createVault(address agent, bytes32 viewingCommitment, bytes32 commitment, bytes calldata encrypted)
        external
        returns (address vault)
    {
        require(encrypted.length > 0, "TY_EMPTY");
        vault = address(new TyphoonVault(pool, veilProgram, msg.sender, agent, viewingCommitment, commitment));
        ++vaultCount;
        isVault[vault] = true;
        encryptedPolicy[vault] = encrypted;
        emit VaultCreated(vault, msg.sender, agent);
    }

    function replacePolicy(TyphoonVault vault, bytes32 commitment, bytes calldata encrypted) external {
        require(isVault[address(vault)] && encrypted.length > 0, "TY_VAULT");
        vault.replacePolicy(msg.sender, commitment);
        encryptedPolicy[address(vault)] = encrypted;
    }

    function settle(TyphoonVault vault, uint256[] calldata facts, uint256[] calldata message) external {
        require(!busy && isVault[address(vault)], "TY_VAULT");
        busy = true;
        require(message.length >= Guardrails.HEADER + 10 && message[0] == Guardrails.DOMAIN, "TY_MESSAGE");
        require(
            typhoonProgram != 0 && facts.length == 9 && facts[2] == typhoonProgram && facts[6] == osConfig, "TY_PROGRAM"
        );
        require(
            facts[0] == 0x50524f4f4632 && facts[1] == 0x5649525455414c5f534e4f53
                && facts[3] == 0x5649525455414c5f534e4f5330 && facts[7] == 1,
            "TY_FACTS"
        );
        (address configured, uint256 program, uint256 os) = pool.proofConfig();
        require(configured == address(this) && program == veilProgram && os == osConfig, "TY_POOL_CONFIG");
        // Snip36Verifier authenticates the entire payload, target, chain,
        // timestamp, state root and program. Veil itself checks the base block
        // hash and age below. No caller-supplied payload substitution.
        require(verifier.verifySnip36("", facts, address(vault), message), "TY_PROOF");
        uint256 kind = message[1];
        require(kind >= 1 && kind <= 4, "TY_OPERATION");
        uint256[] calldata payload = message[Guardrails.HEADER:];
        if (kind <= 2) require(payload[0] == uint160(address(vault)), "TY_ACCOUNT");
        if (kind == 2) require(payload[1] <= type(uint160).max && payload[2] <= type(uint128).max, "TY_DEPOSIT");
        // Both the message and base block are authenticated by the verifier.
        // A nonzero height marks every agent action, including registration.
        if (message[3] != 0) require(message[3] == facts[4], "TY_BASE_BLOCK");
        require(!agentsPaused || (message[3] == 0 && message[4] == 0), "TY_AGENTS_PAUSED");
        vault.consume(message);
        uint256[] memory forwarded = facts;
        forwarded[2] = veilProgram;
        forwarded[8] = pool.messageHash(payload);
        activeStatement = keccak256(abi.encode(forwarded, payload));
        if (kind == 1) pool.registerViewingKeySettle(forwarded, payload, "");
        else if (kind == 2) pool.depositSettle(forwarded, payload, "");
        else if (kind == 3) pool.privateTransferSettle(forwarded, payload, "");
        else pool.withdrawSettle(forwarded, payload, "");
        delete activeStatement;
        if (kind == 2) vault.finishDeposit(address(uint160(payload[1])));
        emit Settled(address(vault), message[2], kind);
        busy = false;
    }

    /// Only the configured pool, while settling the exact nested message,
    /// can consume a guarded approval. All ordinary proofs use the old verifier.
    function verifySnip36(bytes calldata proof, uint256[] calldata facts, address from, uint256[] calldata payload)
        external
        view
        returns (bool)
    {
        if (
            msg.sender == address(pool) && from == msg.sender && activeStatement != 0 && proof.length == 0
                && activeStatement == keccak256(abi.encode(facts, payload))
        ) return true;
        return verifier.verifySnip36(proof, facts, from, payload);
    }

    function statementKey(uint256[] calldata facts, address from, uint256[] calldata payload)
        external
        view
        returns (bytes32)
    {
        return verifier.statementKey(facts, from, payload);
    }

    function proven(bytes32 key) external view returns (bool) {
        return verifier.proven(key);
    }

    function proveSnip36(bytes calldata proof, uint256[] calldata facts, address from, uint256[] calldata payload)
        external
        returns (bytes32)
    {
        return verifier.proveSnip36(proof, facts, from, payload);
    }
}
