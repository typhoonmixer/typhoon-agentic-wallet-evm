// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVeil, IVeilComputeTarget} from "./IVeil.sol";
import {TyphoonVault} from "./TyphoonVault.sol";
import {OwnerAuthorization} from "./OwnerAuthorization.sol";
import {TyphoonVaultFactory} from "./TyphoonVaultFactory.sol";
import {Guardrails} from "./Guardrails.sol";

/// Typhoon on an EVM Veil pool, as on Starknet's STRK20: the registry is the pool's
/// compute-and-invoke target. An agent's private transfer is Veil's
/// `private_transfer_with_compute_derive` with this registry as target:
///
///   derive (inside the proof)   the pool calls `privacyCompute` with the transfer it proves —
///                               THE GUARDRAILS DERIVE: identity, policy commitment, spend record,
///                               every rule — and binds the next encrypted record into the payload;
///   settle (on-chain)           the pool applies the transfer, then calls
///                               `privacyInvokeWithComputation`, which writes that record. A stale
///                               record or the brake reverts the transfer with it.
///
/// The vault (an IVeilAccount) honors its agent's key only for that derive with this registry as
/// target, and for registering and shielding. The pool keeps its own verifier and program; its
/// owner pins Typhoon's compute program (the pool's universe plus this registry and the shared
/// vault runtime) with `setProgramAllowed`.
contract TyphoonRegistry is IVeilComputeTarget {
    IVeil public immutable pool;
    TyphoonVaultFactory public immutable factory;
    address public admin;
    address public pendingAdmin;
    bool public agentsPaused;
    uint64 public vaultCount;
    mapping(address => address) public vaultOf;
    mapping(address => bool) public isVault;
    mapping(address => bytes) public encryptedPolicy;
    mapping(address => bytes32[]) private encryptedContacts;

    uint256 private constant MASK250 = (uint256(1) << 250) - 1;
    /// Veil's identity key domain (IVeilCompute.sol): keccak(abi.encode(tag, sender, viewing key,
    /// target)) mod 2^250, computed by the pool from the sender it proves.
    uint256 private constant VEIL_IDENTITY_KEY = 0x5645494c5f4944454e544954595f4b4559; // 'VEIL_IDENTITY_KEY'
    /// The guardrails derive's result: [DOMAIN, vault, sequence, salt, 11 masked counters].
    uint256 public constant RESULT_LEN = 15;

    bytes32 private constant CREATE_TYPE = keccak256(
        "CreateVault(address owner,address linkedWallet,address agent,bytes32 viewingCommitment,bytes32 policyCommitment,bytes32[8] name,bytes encrypted,uint256 nonce)"
    );
    bytes32 private constant POLICY_TYPE =
        keccak256("SetGuardrails(address vault,bytes32 commitment,bytes encrypted,bytes32[] contacts,uint64 version)");

    event GuardrailsUpdated(address indexed vault, uint64 version);
    event AdminProposed(address indexed next);
    event AdminChanged(address indexed previous, address indexed next);
    event AgentPauseChanged(bool paused);
    event VaultCreated(address indexed vault, address indexed owner, address indexed agent);
    event Settled(address indexed vault, uint256 sequence);

    modifier onlyAdmin() {
        require(msg.sender == admin, "TY_ADMIN");
        _;
    }

    constructor(IVeil pool_) {
        (address verifier, uint256 program, uint256 os) = pool_.proofConfig();
        require(verifier.code.length > 0 && program != 0 && os != 0, "TY_BASE");
        pool = pool_;
        factory = new TyphoonVaultFactory(pool_);
        admin = msg.sender;
    }

    // ───────────────────────────── administration ─────────────────────────────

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

    /// The brake: no agent transfer is proven or settles while it is on (a proof made before it
    /// settles only after it is released). Owners keep their own signature over their vaults.
    function setAgentsPaused(bool stop) external onlyAdmin {
        agentsPaused = stop;
        emit AgentPauseChanged(stop);
    }

    // ───────────────────────────── vaults and guardrails ─────────────────────────────

    function createVault(address agent, bytes32 viewingCommitment, bytes32 commitment, bytes calldata encrypted)
        external
        returns (address vault)
    {
        bytes32[8] memory name;
        return _create(
            TyphoonVaultFactory.Config(msg.sender, msg.sender, agent, viewingCommitment, commitment, name), encrypted
        );
    }

    function creationDigest(TyphoonVaultFactory.Config calldata c, bytes calldata encrypted)
        public
        view
        returns (bytes32)
    {
        return OwnerAuthorization.digest(
            keccak256(
                abi.encode(
                    CREATE_TYPE,
                    c.owner,
                    c.linkedWallet,
                    c.agent,
                    c.viewingCommitment,
                    c.policyCommitment,
                    keccak256(abi.encode(c.name)),
                    keccak256(encrypted),
                    uint256(0)
                )
            )
        );
    }

    /// A zero linked wallet lets any relay submit the owner's signature.
    /// A public link needs both the owner's signature and a call from that wallet.
    function createVaultSigned(
        TyphoonVaultFactory.Config calldata c,
        bytes calldata encrypted,
        bytes calldata signature
    ) external returns (address) {
        require(c.linkedWallet == address(0) || msg.sender == c.linkedWallet, "TY_NOT_OWNER_WALLET");
        OwnerAuthorization.check(c.owner, creationDigest(c, encrypted), signature);
        return _create(c, encrypted);
    }

    // 34..311 policy words from guardrails.cairo, one blinding word and
    // the 12-byte IV and 16-byte authentication tag used in wallet.mjs.
    function _checkEnvelope(bytes calldata encrypted) private pure {
        uint256 n = encrypted.length;
        require(n >= 35 * 32 + 28 && n <= 312 * 32 + 28 && n % 32 == 28, "TY_GUARDRAILS_BAD_LEN");
    }

    function _create(TyphoonVaultFactory.Config memory c, bytes calldata encrypted) private returns (address vault) {
        require(vaultOf[c.owner] == address(0), "TY_VAULT_EXISTS");
        _checkEnvelope(encrypted);
        vault = factory.deploy(c);
        ++vaultCount;
        vaultOf[c.owner] = vault;
        isVault[vault] = true;
        encryptedPolicy[vault] = encrypted;
        emit VaultCreated(vault, c.owner, c.agent);
    }

    function getContacts(address vault) external view returns (bytes32[] memory) {
        return encryptedContacts[vault];
    }

    function policyDigest(TyphoonVault vault, bytes32 commitment, bytes calldata encrypted, bytes32[] calldata contacts)
        public
        view
        returns (bytes32)
    {
        require(isVault[address(vault)], "TY_VAULT");
        return OwnerAuthorization.digest(
            keccak256(
                abi.encode(
                    POLICY_TYPE,
                    address(vault),
                    commitment,
                    keccak256(encrypted),
                    keccak256(abi.encodePacked(contacts)),
                    vault.guardrailsVersion()
                )
            )
        );
    }

    function replacePolicySigned(
        TyphoonVault vault,
        bytes32 commitment,
        bytes calldata encrypted,
        bytes32[] calldata contacts,
        bytes calldata signature
    ) external {
        require(contacts.length <= 233, "TY_CONTACTS_BAD_LEN");
        bytes32 hash = policyDigest(vault, commitment, encrypted, contacts);
        address signer = vault.owner();
        OwnerAuthorization.check(signer, hash, signature);
        _replace(vault, signer, commitment, encrypted);
        encryptedContacts[address(vault)] = contacts;
    }

    function replacePolicy(TyphoonVault vault, bytes32 commitment, bytes calldata encrypted) external {
        _replace(vault, msg.sender, commitment, encrypted);
    }

    function _replace(TyphoonVault vault, address signer, bytes32 commitment, bytes calldata encrypted) private {
        require(isVault[address(vault)], "TY_VAULT");
        _checkEnvelope(encrypted);
        vault.replacePolicy(signer, commitment);
        encryptedPolicy[address(vault)] = encrypted;
        emit GuardrailsUpdated(address(vault), vault.guardrailsVersion());
    }

    // ───────────────────────────── the guardrails derive / settle ─────────────────────────────

    /// THE GUARDRAILS DERIVE. Veil's pool calls it only inside the proof of a
    /// `private_transfer_with_compute_derive` whose target is this registry (as STRK20 calls
    /// `privacy_compute`), before anything else. Its inputs are the proof's private witness; only
    /// the returned record becomes public. The token, amount and recipient are the transfer the
    /// pool proves — not a declaration — and `blockNumber` is the proof's base block (the settle
    /// requires it). No CALLER, NUMBER or state writes: the proof system has none.
    ///   data = [vault, viewing key, policy envelope: blinding word ++ Cairo policy words]
    /// 1. the pool's identity key binds the claimed vault and key to the transfer's sender;
    /// 2. the policy is the vault's committed one, the key its committed viewing key;
    /// 3. every rule is enforced on the transfer against the decrypted record;
    /// 4. the next record is returned masked under a fresh salt, for the settle to write.
    function privacyCompute(
        uint256 identityKey,
        uint256 token,
        uint256 amount,
        uint256 recipient,
        uint256 blockNumber,
        uint256[] calldata data
    ) external view returns (uint256[] memory out) {
        require(tx.gasprice == 0, "TY_DERIVE_ONLY_IN_PROOF");
        require(!agentsPaused, "TY_AGENTS_PAUSED");
        require(data.length >= 3 && data[0] <= type(uint160).max, "TY_COMPUTE_DATA");
        address vault = address(uint160(data[0]));
        require(isVault[vault], "TY_VAULT");
        uint256 key = data[1];
        // 1. A proof for any other sender cannot touch this vault's record.
        require(
            identityKey == uint256(keccak256(abi.encode(VEIL_IDENTITY_KEY, vault, key, address(this)))) & MASK250,
            "TY_IDENTITY"
        );
        (
            uint256 seq,
            bytes32 policyHash,
            bytes32 viewingCommitment,
            address agent,
            bool paused,
            uint256 salt,
            uint256[11] memory counters
        ) = TyphoonVault(vault).computeState();
        // 2. The exact committed key: masks are computed from it.
        require(keccak256(abi.encode(key)) == viewingCommitment, "TY_VIEWING_KEY");
        require(!paused && agent != address(0), "TY_PAUSED");
        uint256[] calldata policy = data[2:];
        require(policy[0] != 0 && keccak256(abi.encode(policy)) == policyHash, "TY_POLICY");
        // 3. The record so far (zero before the first transfer), then every rule.
        uint256[11] memory used;
        if (salt != 0) {
            for (uint256 i; i < 11; ++i) used[i] = counters[i] ^ Guardrails.mask(key, vault, salt, i);
        }
        Guardrails.charge(policy[1:], used, token, amount, recipient, false, blockNumber);
        // 4. A salt never used for this vault (the sequence moves on with every write).
        uint256 next =
            uint256(keccak256(abi.encode(Guardrails.DOMAIN, vault, seq, identityKey, blockNumber, token, amount, recipient)))
                & Guardrails.MASK;
        require(next != 0, "TY_SALT");
        out = new uint256[](RESULT_LEN);
        (out[0], out[1], out[2], out[3]) = (Guardrails.DOMAIN, uint160(vault), seq, next);
        for (uint256 i; i < 11; ++i) out[4 + i] = used[i] ^ Guardrails.mask(key, vault, next, i);
    }

    /// The settle's half: the pool calls it after applying the proven transfer, with exactly the
    /// record the derive computed (anything appended is refused). Writes it through the vault's
    /// compare-and-swap on the sequence, so two proofs from one record cannot both settle. Refused
    /// while the brake is on.
    function privacyInvokeWithComputation(uint256[] calldata data) external {
        require(msg.sender == address(pool), "TY_NOT_POOL");
        require(!agentsPaused, "TY_AGENTS_PAUSED");
        require(data.length == RESULT_LEN && data[0] == Guardrails.DOMAIN, "TY_RESULT");
        require(data[1] <= type(uint160).max && isVault[address(uint160(data[1]))], "TY_VAULT");
        uint256[11] memory counters;
        for (uint256 i; i < 11; ++i) counters[i] = data[4 + i];
        TyphoonVault(address(uint160(data[1]))).consume(data[2], data[3], counters);
        emit Settled(address(uint160(data[1])), data[2]);
    }
}
