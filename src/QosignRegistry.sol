// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * @title QosignRegistry
 * @notice Qosign on-chain registry with IdentityScript-based authorization
 * @dev Upgradeable contract using UUPS pattern for Kaia blockchain
 *
 * Trust Model:
 * - IdentityScript defines authorization rules (threshold signatures, nested quorums)
 * - Signatures satisfying IdentityScript are stored on-chain with each record
 * - Clients verify signatures off-chain using on-chain data (trustless verification)
 * - No protocol fees - Qosign uses fee delegation for user adoption
 */
contract QosignRegistry is
    Initializable,
    UUPSUpgradeable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    EIP712Upgradeable
{
    using ECDSA for bytes32;
    // ============ Constants ============

    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");

    /// @notice Time-lock delay for package ownership transfers (7 days)
    uint64 public constant TRANSFER_DELAY = 7 days;

    /// @notice Maximum size for IdentityScript (4KB - compatible with Arbitrum's ~117KB limit)
    uint256 public constant MAX_IDENTITY_SCRIPT_SIZE = 4096;

    /// @notice Maximum size for signatures (2KB - supports ~20 signatures)
    uint256 public constant MAX_SIGNATURES_SIZE = 2048;

    uint256 public constant MAX_METADATA_LENGTH = 1024;
    uint256 public constant MAX_PACKAGE_NAME_LENGTH = 256;

    // ============ EIP-712 Typehashes ============

    /// @notice EIP-712 typehash for PublishRecord permit
    bytes32 public constant PUBLISH_RECORD_TYPEHASH = keccak256(
        "PublishRecord(bytes32 packageId,bytes32 merkleRoot,bytes32 contentHash,uint64 version,string metadataUri,bytes signatures,uint256 nonce,uint256 deadline)"
    );

    /// @notice EIP-712 typehash for RevokeRecord permit
    bytes32 public constant REVOKE_RECORD_TYPEHASH = keccak256(
        "RevokeRecord(bytes32 packageId,bytes32 recordHash,string reason,bytes signatures,uint256 nonce,uint256 deadline)"
    );

    /// @notice EIP-712 typehash for UpdateIdentityScript permit
    bytes32 public constant UPDATE_IDENTITY_SCRIPT_TYPEHASH = keccak256(
        "UpdateIdentityScript(bytes32 packageId,bytes newIdentityScript,bytes signatures,uint256 nonce,uint256 deadline)"
    );

    // ============ Structs ============

    /// @notice Represents a version of an IdentityScript for a package
    struct IdentityScriptVersion {
        bytes script;                // Serialized IdentityScript
        bytes32 scriptHash;          // keccak256(script) for quick verification
        uint64 activatedAt;          // Timestamp when this version became active
        uint32 version;              // Version number (1-indexed)
    }

    struct SoftwareRecord {
        bytes32 packageId;           // Keccak256 hash of package identifier
        bytes32 merkleRoot;          // BitForest Merkle root
        bytes32 contentHash;         // SHA-256 of software artifact
        bytes32 previousRecordHash;  // Hash of previous record in package chain (bytes32(0) for first)
        address submitter;           // Transaction submitter (not necessarily a signer)
        uint64 version;              // Semantic version encoded as uint64
        uint64 timestamp;            // Block timestamp at registration
        uint32 recordIndex;          // Index in package's record array
        uint32 identityScriptVersion;// IdentityScript version used for this record
        bool revoked;                // Revocation status
        string metadataUri;          // IPFS/Arweave URI for extended metadata
        bytes signatures;            // Serialized signatures satisfying IdentityScript
    }

    struct Package {
        bytes32 packageId;           // Unique package identifier hash
        string name;                 // Human-readable package name
        address owner;               // Package owner (can transfer, for administrative purposes)
        uint64 createdAt;            // Creation timestamp
        uint32 recordCount;          // Total records published
        uint32 identityScriptCount;  // Total IdentityScript versions
        bool active;                 // Package status
        uint64 latestVersion;        // Highest published version (for monotonicity enforcement)
    }

    /// @notice Pending ownership transfer with time-lock
    struct PendingTransfer {
        address newOwner;
        uint64 requestedAt;
        bool active;
    }

    // ============ State Variables ============

    /// @notice Mapping from packageId to Package
    mapping(bytes32 => Package) public packages;

    /// @notice Mapping from packageId to array of record hashes
    mapping(bytes32 => bytes32[]) public packageRecordHashes;

    /// @notice Mapping from record hash to SoftwareRecord
    mapping(bytes32 => SoftwareRecord) public records;

    /// @notice Mapping from packageId to IdentityScript version history
    /// @dev packageId => version (1-indexed) => IdentityScriptVersion
    mapping(bytes32 => mapping(uint32 => IdentityScriptVersion)) public identityScriptHistory;

    /// @notice Total number of registered packages
    uint256 public totalPackages;

    /// @notice Total number of records across all packages
    uint256 public totalRecords;

    /// @notice Nonces for EIP-712 permit replay protection (owner => nonce)
    mapping(address => uint256) public nonces;

    /// @notice Pending ownership transfers (packageId => PendingTransfer)
    mapping(bytes32 => PendingTransfer) public pendingTransfers;

    /// @notice Frozen packages (packageId => frozen)
    mapping(bytes32 => bool) public frozenPackages;

    // ============ Events ============

    event PackageRegistered(
        bytes32 indexed packageId,
        string name,
        address indexed owner,
        bytes32 identityScriptHash,
        uint64 timestamp
    );

    event PackageTransferred(
        bytes32 indexed packageId,
        address indexed previousOwner,
        address indexed newOwner
    );

    event IdentityScriptUpdated(
        bytes32 indexed packageId,
        uint32 indexed version,
        bytes32 scriptHash,
        uint64 timestamp
    );

    event RecordPublished(
        bytes32 indexed packageId,
        bytes32 indexed recordHash,
        bytes32 merkleRoot,
        bytes32 contentHash,
        uint64 version,
        address indexed submitter,
        uint32 identityScriptVersion,
        uint64 timestamp
    );

    event RecordRevoked(
        bytes32 indexed packageId,
        bytes32 indexed recordHash,
        address indexed revokedBy,
        string reason
    );

    event TransferInitiated(
        bytes32 indexed packageId,
        address indexed currentOwner,
        address indexed newOwner,
        uint64 eligibleAt
    );

    event TransferCompleted(
        bytes32 indexed packageId,
        address indexed previousOwner,
        address indexed newOwner
    );

    event TransferCancelled(
        bytes32 indexed packageId,
        address indexed cancelledBy
    );

    event PackageFrozen(bytes32 indexed packageId);
    event PackageUnfrozen(bytes32 indexed packageId);

    event AdminOwnerRotation(
        bytes32 indexed packageId,
        address indexed previousOwner,
        address indexed newOwner,
        address rotatedBy
    );

    // ============ Errors ============

    error PackageAlreadyExists(bytes32 packageId);
    error PackageNotFound(bytes32 packageId);
    error PackageInactive(bytes32 packageId);
    error NotPackageOwner(bytes32 packageId, address caller);
    error RecordAlreadyExists(bytes32 recordHash);
    error RecordNotFound(bytes32 recordHash);
    error RecordAlreadyRevoked(bytes32 recordHash);
    error InvalidMetadataLength(uint256 length);
    error InvalidPackageNameLength(uint256 length);
    error IdentityScriptTooLarge(uint256 size, uint256 maxSize);
    error SignaturesTooLarge(uint256 size, uint256 maxSize);
    error IdentityScriptRequired();
    error SignaturesRequired();
    error IdentityScriptVersionNotFound(bytes32 packageId, uint32 version);
    error ZeroAddress();
    error InvalidPermitSignature();
    error PermitExpired(uint256 deadline);
    error InvalidNonce(uint256 expected, uint256 provided);
    error VersionNotMonotonic(bytes32 packageId, uint64 requestedVersion, uint64 latestVersion);
    error PackageIsFrozen(bytes32 packageId);
    error PackageNotFrozen(bytes32 packageId);
    error NoPendingTransfer(bytes32 packageId);
    error TransferDelayNotElapsed(bytes32 packageId, uint64 eligibleAt);

    // ============ Initializer ============

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) public initializer {
        if (admin == address(0)) {
            revert ZeroAddress();
        }

        __UUPSUpgradeable_init();
        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __EIP712_init("QosignRegistry", "1");

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(OPERATOR_ROLE, admin);
    }

    // ============ Package Management ============

    /**
     * @notice Register a new software package with its initial IdentityScript
     * @param name Human-readable package name
     * @param identityScript Serialized IdentityScript defining authorization rules
     * @return packageId The generated package identifier
     * @dev IdentityScript is required - packages cannot be created without authorization rules
     */
    function registerPackage(
        string calldata name,
        bytes calldata identityScript,
        address owner
    ) external onlyRole(OPERATOR_ROLE) whenNotPaused nonReentrant returns (bytes32 packageId) {
        if (owner == address(0)) revert ZeroAddress();
        if (bytes(name).length == 0 || bytes(name).length > MAX_PACKAGE_NAME_LENGTH) {
            revert InvalidPackageNameLength(bytes(name).length);
        }
        if (identityScript.length == 0) {
            revert IdentityScriptRequired();
        }
        if (identityScript.length > MAX_IDENTITY_SCRIPT_SIZE) {
            revert IdentityScriptTooLarge(identityScript.length, MAX_IDENTITY_SCRIPT_SIZE);
        }

        packageId = keccak256(abi.encodePacked(name, owner, block.timestamp));

        if (packages[packageId].active) {
            revert PackageAlreadyExists(packageId);
        }

        // Create package
        Package storage pkg = packages[packageId];
        pkg.packageId = packageId;
        pkg.name = name;
        pkg.owner = owner;
        pkg.createdAt = uint64(block.timestamp);
        pkg.active = true;
        pkg.identityScriptCount = 1;

        // Store initial IdentityScript as version 1
        bytes32 scriptHash = keccak256(identityScript);
        IdentityScriptVersion storage scriptVersion = identityScriptHistory[packageId][1];
        scriptVersion.script = identityScript;
        scriptVersion.scriptHash = scriptHash;
        scriptVersion.activatedAt = uint64(block.timestamp);
        scriptVersion.version = 1;

        totalPackages++;

        emit PackageRegistered(packageId, name, owner, scriptHash, uint64(block.timestamp));
        emit IdentityScriptUpdated(packageId, 1, scriptHash, uint64(block.timestamp));
    }

    /**
     * @notice Initiate a time-locked ownership transfer
     * @param packageId Package identifier
     * @param newOwner New owner address
     * @dev Transfer completes after TRANSFER_DELAY (7 days). Can be cancelled by current owner.
     */
    function initiateTransfer(
        bytes32 packageId,
        address newOwner
    ) external whenNotPaused {
        if (newOwner == address(0)) revert ZeroAddress();

        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        if (pkg.owner != msg.sender) revert NotPackageOwner(packageId, msg.sender);
        if (frozenPackages[packageId]) revert PackageIsFrozen(packageId);

        uint64 eligibleAt = uint64(block.timestamp) + TRANSFER_DELAY;

        pendingTransfers[packageId] = PendingTransfer({
            newOwner: newOwner,
            requestedAt: uint64(block.timestamp),
            active: true
        });

        emit TransferInitiated(packageId, msg.sender, newOwner, eligibleAt);
    }

    /**
     * @notice Complete a pending ownership transfer after the delay period
     * @param packageId Package identifier
     * @dev Can be called by anyone after the delay period has elapsed
     */
    function completeTransfer(
        bytes32 packageId
    ) external whenNotPaused {
        PendingTransfer storage pt = pendingTransfers[packageId];
        if (!pt.active) revert NoPendingTransfer(packageId);

        uint64 eligibleAt = pt.requestedAt + TRANSFER_DELAY;
        if (block.timestamp < eligibleAt) {
            revert TransferDelayNotElapsed(packageId, eligibleAt);
        }

        Package storage pkg = packages[packageId];
        if (frozenPackages[packageId]) revert PackageIsFrozen(packageId);

        address previousOwner = pkg.owner;
        pkg.owner = pt.newOwner;
        pt.active = false;

        emit TransferCompleted(packageId, previousOwner, pt.newOwner);
        emit PackageTransferred(packageId, previousOwner, pt.newOwner);
    }

    /**
     * @notice Cancel a pending ownership transfer
     * @param packageId Package identifier
     * @dev Only the current owner can cancel
     */
    function cancelTransfer(
        bytes32 packageId
    ) external whenNotPaused {
        Package storage pkg = packages[packageId];
        if (pkg.owner != msg.sender) revert NotPackageOwner(packageId, msg.sender);

        PendingTransfer storage pt = pendingTransfers[packageId];
        if (!pt.active) revert NoPendingTransfer(packageId);

        pt.active = false;

        emit TransferCancelled(packageId, msg.sender);
    }

    /**
     * @notice Update a package's IdentityScript with owner permit
     * @param packageId Package identifier
     * @param newIdentityScript New serialized IdentityScript
     * @param signatures Signatures satisfying the CURRENT IdentityScript
     * @param deadline Permit expiration timestamp
     * @param v ECDSA signature v component
     * @param r ECDSA signature r component
     * @param s ECDSA signature s component
     * @dev The signatures must satisfy the current IdentityScript to authorize the update.
     *      Requires a valid EIP-712 permit signed by the package owner.
     *      Anyone with a valid permit can relay this transaction.
     */
    function updateIdentityScript(
        bytes32 packageId,
        bytes calldata newIdentityScript,
        bytes calldata signatures,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external whenNotPaused nonReentrant {
        if (newIdentityScript.length == 0) {
            revert IdentityScriptRequired();
        }
        if (newIdentityScript.length > MAX_IDENTITY_SCRIPT_SIZE) {
            revert IdentityScriptTooLarge(newIdentityScript.length, MAX_IDENTITY_SCRIPT_SIZE);
        }
        if (signatures.length == 0) {
            revert SignaturesRequired();
        }
        if (signatures.length > MAX_SIGNATURES_SIZE) {
            revert SignaturesTooLarge(signatures.length, MAX_SIGNATURES_SIZE);
        }

        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        if (frozenPackages[packageId]) revert PackageIsFrozen(packageId);

        // Verify permit
        _verifyUpdateIdentityScriptPermit(
            pkg.owner,
            packageId,
            newIdentityScript,
            signatures,
            deadline,
            v, r, s
        );

        // Increment version and store new IdentityScript
        uint32 newVersion = pkg.identityScriptCount + 1;
        bytes32 scriptHash = keccak256(newIdentityScript);

        IdentityScriptVersion storage scriptVersion = identityScriptHistory[packageId][newVersion];
        scriptVersion.script = newIdentityScript;
        scriptVersion.scriptHash = scriptHash;
        scriptVersion.activatedAt = uint64(block.timestamp);
        scriptVersion.version = newVersion;

        pkg.identityScriptCount = newVersion;

        emit IdentityScriptUpdated(packageId, newVersion, scriptHash, uint64(block.timestamp));
    }

    // ============ Record Management ============

    /**
     * @notice Publish a new software record with signatures and owner permit
     * @param packageId Package identifier
     * @param merkleRoot BitForest Merkle root
     * @param contentHash SHA-256 hash of software content
     * @param version Semantic version encoded as uint64
     * @param metadataUri URI for extended metadata
     * @param signatures Serialized signatures satisfying package's IdentityScript
     * @param deadline Permit expiration timestamp
     * @param v ECDSA signature v component
     * @param r ECDSA signature r component
     * @param s ECDSA signature s component
     * @return recordHash The generated record hash
     * @dev Signatures must satisfy the package's current IdentityScript.
     *      Requires a valid EIP-712 permit signed by the package owner.
     *      Anyone with a valid permit can relay this transaction.
     */
    function publishRecord(
        bytes32 packageId,
        bytes32 merkleRoot,
        bytes32 contentHash,
        uint64 version,
        string calldata metadataUri,
        bytes calldata signatures,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external whenNotPaused nonReentrant returns (bytes32 recordHash) {
        if (bytes(metadataUri).length > MAX_METADATA_LENGTH) {
            revert InvalidMetadataLength(bytes(metadataUri).length);
        }
        if (signatures.length == 0) {
            revert SignaturesRequired();
        }
        if (signatures.length > MAX_SIGNATURES_SIZE) {
            revert SignaturesTooLarge(signatures.length, MAX_SIGNATURES_SIZE);
        }

        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        if (frozenPackages[packageId]) revert PackageIsFrozen(packageId);

        // Version monotonicity check
        if (pkg.recordCount > 0 && version <= pkg.latestVersion) {
            revert VersionNotMonotonic(packageId, version, pkg.latestVersion);
        }

        // Verify permit
        _verifyPublishRecordPermit(
            pkg.owner,
            packageId,
            merkleRoot,
            contentHash,
            version,
            metadataUri,
            signatures,
            deadline,
            v, r, s
        );

        // Generate unique record hash (using owner instead of msg.sender for determinism)
        recordHash = keccak256(abi.encodePacked(
            packageId,
            merkleRoot,
            contentHash,
            version,
            pkg.owner,
            block.timestamp
        ));

        if (records[recordHash].timestamp != 0) {
            revert RecordAlreadyExists(recordHash);
        }

        // Get current IdentityScript version for this record
        uint32 currentScriptVersion = pkg.identityScriptCount;

        // Compute previous record hash for chain linking
        bytes32 prevHash;
        if (pkg.recordCount > 0) {
            prevHash = packageRecordHashes[packageId][pkg.recordCount - 1];
        }
        // else prevHash remains bytes32(0) for first record

        // Store the record
        SoftwareRecord storage record = records[recordHash];
        record.packageId = packageId;
        record.merkleRoot = merkleRoot;
        record.contentHash = contentHash;
        record.previousRecordHash = prevHash;
        record.submitter = msg.sender;  // Track who actually submitted the tx
        record.version = version;
        record.timestamp = uint64(block.timestamp);
        record.recordIndex = pkg.recordCount;
        record.identityScriptVersion = currentScriptVersion;
        record.metadataUri = metadataUri;
        record.signatures = signatures;

        packageRecordHashes[packageId].push(recordHash);
        pkg.recordCount++;
        pkg.latestVersion = version;
        totalRecords++;

        emit RecordPublished(
            packageId,
            recordHash,
            merkleRoot,
            contentHash,
            version,
            msg.sender,
            currentScriptVersion,
            uint64(block.timestamp)
        );
    }

    /**
     * @notice Revoke a software record with owner permit
     * @param packageId Package identifier
     * @param recordHash Record hash to revoke
     * @param reason Revocation reason
     * @param signatures Signatures satisfying package's current IdentityScript
     * @param deadline Permit expiration timestamp
     * @param v ECDSA signature v component
     * @param r ECDSA signature r component
     * @param s ECDSA signature s component
     * @dev Revocation requires signatures satisfying the current IdentityScript.
     *      Requires a valid EIP-712 permit signed by the package owner.
     *      Anyone with a valid permit can relay this transaction.
     */
    function revokeRecord(
        bytes32 packageId,
        bytes32 recordHash,
        string calldata reason,
        bytes calldata signatures,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external whenNotPaused nonReentrant {
        if (signatures.length == 0) {
            revert SignaturesRequired();
        }
        if (signatures.length > MAX_SIGNATURES_SIZE) {
            revert SignaturesTooLarge(signatures.length, MAX_SIGNATURES_SIZE);
        }

        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        if (frozenPackages[packageId]) revert PackageIsFrozen(packageId);

        // Verify permit
        _verifyRevokeRecordPermit(
            pkg.owner,
            packageId,
            recordHash,
            reason,
            signatures,
            deadline,
            v, r, s
        );

        SoftwareRecord storage record = records[recordHash];
        if (record.timestamp == 0) revert RecordNotFound(recordHash);
        if (record.revoked) revert RecordAlreadyRevoked(recordHash);

        record.revoked = true;

        emit RecordRevoked(packageId, recordHash, msg.sender, reason);
    }

    // ============ View Functions ============

    /**
     * @notice Get the current (latest) IdentityScript for a package
     * @param packageId Package identifier
     * @return script The serialized IdentityScript
     * @return scriptHash keccak256 hash of the script
     * @return version Current version number
     */
    function getIdentityScript(
        bytes32 packageId
    ) external view returns (bytes memory script, bytes32 scriptHash, uint32 version) {
        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);

        version = pkg.identityScriptCount;
        IdentityScriptVersion storage sv = identityScriptHistory[packageId][version];
        script = sv.script;
        scriptHash = sv.scriptHash;
    }

    /**
     * @notice Get a specific version of IdentityScript for a package
     * @param packageId Package identifier
     * @param version Version number (1-indexed)
     * @return scriptVersion The IdentityScript version data
     */
    function getIdentityScriptVersion(
        bytes32 packageId,
        uint32 version
    ) external view returns (IdentityScriptVersion memory scriptVersion) {
        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        if (version == 0 || version > pkg.identityScriptCount) {
            revert IdentityScriptVersionNotFound(packageId, version);
        }

        scriptVersion = identityScriptHistory[packageId][version];
    }

    /**
     * @notice Get the number of IdentityScript versions for a package
     * @param packageId Package identifier
     * @return count Number of versions
     */
    function getIdentityScriptVersionCount(
        bytes32 packageId
    ) external view returns (uint32 count) {
        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        count = pkg.identityScriptCount;
    }

    /**
     * @notice Get all record hashes for a package
     * @param packageId Package identifier
     * @return Array of record hashes
     */
    function getPackageRecords(
        bytes32 packageId
    ) external view returns (bytes32[] memory) {
        return packageRecordHashes[packageId];
    }

    /**
     * @notice Verify a record exists and is not revoked
     * @param recordHash Record hash to verify
     * @return valid True if record exists and is not revoked
     * @return record The software record data (includes signatures for off-chain verification)
     */
    function verifyRecord(
        bytes32 recordHash
    ) external view returns (bool valid, SoftwareRecord memory record) {
        record = records[recordHash];
        valid = record.timestamp != 0 && !record.revoked;
    }

    /**
     * @notice Get full verification data for a record (record + IdentityScript used)
     * @param recordHash Record hash to verify
     * @return valid True if record exists and is not revoked
     * @return record The software record data
     * @return identityScript The IdentityScript that was active when record was published
     * @dev Clients use this to perform full off-chain verification
     */
    function getVerificationData(
        bytes32 recordHash
    ) external view returns (
        bool valid,
        SoftwareRecord memory record,
        bytes memory identityScript
    ) {
        record = records[recordHash];
        valid = record.timestamp != 0 && !record.revoked;

        if (record.timestamp != 0) {
            IdentityScriptVersion storage sv = identityScriptHistory[record.packageId][record.identityScriptVersion];
            identityScript = sv.script;
        }
    }

    /**
     * @notice Get the latest record for a package
     * @param packageId Package identifier
     * @return recordHash Latest record hash
     * @return record Latest software record
     */
    function getLatestRecord(
        bytes32 packageId
    ) external view returns (bytes32 recordHash, SoftwareRecord memory record) {
        bytes32[] storage hashes = packageRecordHashes[packageId];
        if (hashes.length == 0) return (bytes32(0), record);

        recordHash = hashes[hashes.length - 1];
        record = records[recordHash];
    }

    // ============ Admin Functions ============

    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
    }

    /**
     * @notice Freeze a package to block all operations (emergency response)
     * @param packageId Package to freeze
     * @dev Only callable by addresses with PAUSER_ROLE. Use when key compromise is reported.
     */
    function freezePackage(bytes32 packageId) external onlyRole(PAUSER_ROLE) {
        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);

        frozenPackages[packageId] = true;

        // Cancel any pending transfer
        PendingTransfer storage pt = pendingTransfers[packageId];
        if (pt.active) {
            pt.active = false;
            emit TransferCancelled(packageId, msg.sender);
        }

        emit PackageFrozen(packageId);
    }

    /**
     * @notice Unfreeze a previously frozen package
     * @param packageId Package to unfreeze
     * @dev Only callable by addresses with PAUSER_ROLE
     */
    function unfreezePackage(bytes32 packageId) external onlyRole(PAUSER_ROLE) {
        frozenPackages[packageId] = false;
        emit PackageUnfrozen(packageId);
    }

    /**
     * @notice Emergency owner rotation for a frozen package (admin override)
     * @param packageId Package identifier
     * @param newOwner New owner address
     * @dev Only callable by ADMIN_ROLE. Package MUST be frozen first.
     *      This is a last-resort mechanism for key compromise recovery.
     *      The package remains frozen after rotation — admin must explicitly unfreeze.
     */
    function adminRotateOwner(
        bytes32 packageId,
        address newOwner
    ) external onlyRole(ADMIN_ROLE) {
        if (newOwner == address(0)) revert ZeroAddress();

        Package storage pkg = packages[packageId];
        if (!pkg.active) revert PackageNotFound(packageId);
        if (!frozenPackages[packageId]) revert PackageNotFrozen(packageId);

        // Cancel any pending transfer from the compromised owner
        PendingTransfer storage pt = pendingTransfers[packageId];
        if (pt.active) {
            pt.active = false;
            emit TransferCancelled(packageId, msg.sender);
        }

        address previousOwner = pkg.owner;
        pkg.owner = newOwner;

        emit AdminOwnerRotation(packageId, previousOwner, newOwner, msg.sender);
        emit PackageTransferred(packageId, previousOwner, newOwner);
    }

    // ============ EIP-712 Helper Functions ============

    /**
     * @notice Get the current nonce for an address
     * @param owner Address to check
     * @return Current nonce
     */
    function getNonce(address owner) external view returns (uint256) {
        return nonces[owner];
    }

    /**
     * @notice Get the EIP-712 domain separator
     * @return Domain separator
     */
    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ============ Internal Functions ============

    /**
     * @notice Verify EIP-712 permit for publishRecord
     */
    function _verifyPublishRecordPermit(
        address owner,
        bytes32 packageId,
        bytes32 merkleRoot,
        bytes32 contentHash,
        uint64 version,
        string calldata metadataUri,
        bytes calldata signatures,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        if (block.timestamp > deadline) {
            revert PermitExpired(deadline);
        }

        uint256 currentNonce = nonces[owner];

        bytes32 structHash = keccak256(abi.encode(
            PUBLISH_RECORD_TYPEHASH,
            packageId,
            merkleRoot,
            contentHash,
            version,
            keccak256(bytes(metadataUri)),
            keccak256(signatures),
            currentNonce,
            deadline
        ));

        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = digest.recover(v, r, s);

        if (signer != owner) {
            revert InvalidPermitSignature();
        }

        nonces[owner] = currentNonce + 1;
    }

    /**
     * @notice Verify EIP-712 permit for revokeRecord
     */
    function _verifyRevokeRecordPermit(
        address owner,
        bytes32 packageId,
        bytes32 recordHash,
        string calldata reason,
        bytes calldata signatures,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        if (block.timestamp > deadline) {
            revert PermitExpired(deadline);
        }

        uint256 currentNonce = nonces[owner];

        bytes32 structHash = keccak256(abi.encode(
            REVOKE_RECORD_TYPEHASH,
            packageId,
            recordHash,
            keccak256(bytes(reason)),
            keccak256(signatures),
            currentNonce,
            deadline
        ));

        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = digest.recover(v, r, s);

        if (signer != owner) {
            revert InvalidPermitSignature();
        }

        nonces[owner] = currentNonce + 1;
    }

    /**
     * @notice Verify EIP-712 permit for updateIdentityScript
     */
    function _verifyUpdateIdentityScriptPermit(
        address owner,
        bytes32 packageId,
        bytes calldata newIdentityScript,
        bytes calldata signatures,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        if (block.timestamp > deadline) {
            revert PermitExpired(deadline);
        }

        uint256 currentNonce = nonces[owner];

        bytes32 structHash = keccak256(abi.encode(
            UPDATE_IDENTITY_SCRIPT_TYPEHASH,
            packageId,
            keccak256(newIdentityScript),
            keccak256(signatures),
            currentNonce,
            deadline
        ));

        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = digest.recover(v, r, s);

        if (signer != owner) {
            revert InvalidPermitSignature();
        }

        nonces[owner] = currentNonce + 1;
    }

    function _authorizeUpgrade(
        address newImplementation
    ) internal override onlyRole(UPGRADER_ROLE) {}
}
