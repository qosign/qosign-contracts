import { expect } from "chai";
import { ethers, upgrades, network } from "hardhat";
import { QosignRegistry } from "../typechain-types";
import { SignerWithAddress } from "@nomicfoundation/hardhat-ethers/signers";

describe("QosignRegistry", function () {
  let registry: QosignRegistry;
  let admin: SignerWithAddress;
  let owner1: SignerWithAddress;
  let owner2: SignerWithAddress;
  let relayer: SignerWithAddress;

  const ZERO_BYTES32 = ethers.ZeroHash;

  // Sample IdentityScript (simple serialized format for testing)
  const sampleIdentityScript = ethers.toUtf8Bytes(JSON.stringify({
    type: "threshold",
    threshold: 2,
    signers: [
      { id: "alice", algorithm: "ED25519", publicKey: "0x1234" },
      { id: "bob", algorithm: "ED25519", publicKey: "0x5678" },
      { id: "carol", algorithm: "ED25519", publicKey: "0x9abc" }
    ]
  }));

  const updatedIdentityScript = ethers.toUtf8Bytes(JSON.stringify({
    type: "threshold",
    threshold: 3,
    signers: [
      { id: "alice", algorithm: "ED25519", publicKey: "0x1234" },
      { id: "bob", algorithm: "ED25519", publicKey: "0x5678" },
      { id: "carol", algorithm: "ED25519", publicKey: "0x9abc" },
      { id: "dave", algorithm: "ED25519", publicKey: "0xdef0" }
    ]
  }));

  // Sample IdentityScript signatures (serialized for testing)
  const sampleSignatures = ethers.toUtf8Bytes(JSON.stringify([
    { signerId: "alice", signature: "0xsig1..." },
    { signerId: "bob", signature: "0xsig2..." }
  ]));

  // EIP-712 Domain
  const EIP712_DOMAIN_NAME = "QosignRegistry";
  const EIP712_DOMAIN_VERSION = "1";

  // EIP-712 Types
  const PUBLISH_RECORD_TYPE = {
    PublishRecord: [
      { name: "packageId", type: "bytes32" },
      { name: "merkleRoot", type: "bytes32" },
      { name: "contentHash", type: "bytes32" },
      { name: "version", type: "uint64" },
      { name: "metadataUri", type: "string" },
      { name: "signatures", type: "bytes" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" }
    ]
  };

  const REVOKE_RECORD_TYPE = {
    RevokeRecord: [
      { name: "packageId", type: "bytes32" },
      { name: "recordHash", type: "bytes32" },
      { name: "reason", type: "string" },
      { name: "signatures", type: "bytes" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" }
    ]
  };

  const UPDATE_IDENTITY_SCRIPT_TYPE = {
    UpdateIdentityScript: [
      { name: "packageId", type: "bytes32" },
      { name: "newIdentityScript", type: "bytes" },
      { name: "signatures", type: "bytes" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" }
    ]
  };

  async function getDomain() {
    const chainId = (await ethers.provider.getNetwork()).chainId;
    return {
      name: EIP712_DOMAIN_NAME,
      version: EIP712_DOMAIN_VERSION,
      chainId: chainId,
      verifyingContract: await registry.getAddress()
    };
  }

  async function signPublishRecord(
    signer: SignerWithAddress,
    packageId: string,
    merkleRoot: string,
    contentHash: string,
    version: bigint,
    metadataUri: string,
    signatures: Uint8Array,
    nonce: bigint,
    deadline: bigint
  ) {
    const domain = await getDomain();
    const value = {
      packageId,
      merkleRoot,
      contentHash,
      version,
      metadataUri,
      signatures: ethers.hexlify(signatures),
      nonce,
      deadline
    };
    const signature = await signer.signTypedData(domain, PUBLISH_RECORD_TYPE, value);
    return ethers.Signature.from(signature);
  }

  async function signRevokeRecord(
    signer: SignerWithAddress,
    packageId: string,
    recordHash: string,
    reason: string,
    signatures: Uint8Array,
    nonce: bigint,
    deadline: bigint
  ) {
    const domain = await getDomain();
    const value = {
      packageId,
      recordHash,
      reason,
      signatures: ethers.hexlify(signatures),
      nonce,
      deadline
    };
    const signature = await signer.signTypedData(domain, REVOKE_RECORD_TYPE, value);
    return ethers.Signature.from(signature);
  }

  async function signUpdateIdentityScript(
    signer: SignerWithAddress,
    packageId: string,
    newIdentityScript: Uint8Array,
    signatures: Uint8Array,
    nonce: bigint,
    deadline: bigint
  ) {
    const domain = await getDomain();
    const value = {
      packageId,
      newIdentityScript: ethers.hexlify(newIdentityScript),
      signatures: ethers.hexlify(signatures),
      nonce,
      deadline
    };
    const signature = await signer.signTypedData(domain, UPDATE_IDENTITY_SCRIPT_TYPE, value);
    return ethers.Signature.from(signature);
  }

  async function getDeadline() {
    const block = await ethers.provider.getBlock("latest");
    return BigInt(block!.timestamp + 3600); // 1 hour from now
  }

  beforeEach(async function () {
    [admin, owner1, owner2, relayer] = await ethers.getSigners();

    const QosignRegistry = await ethers.getContractFactory("QosignRegistry");
    registry = await upgrades.deployProxy(
      QosignRegistry,
      [admin.address],
      { kind: "uups" }
    ) as unknown as QosignRegistry;
    await registry.waitForDeployment();
  });

  describe("Initialization", function () {
    it("should initialize with correct admin", async function () {
      const ADMIN_ROLE = await registry.ADMIN_ROLE();
      expect(await registry.hasRole(ADMIN_ROLE, admin.address)).to.be.true;
    });

    it("should start with zero packages and records", async function () {
      expect(await registry.totalPackages()).to.equal(0);
      expect(await registry.totalRecords()).to.equal(0);
    });

    it("should have correct size limits", async function () {
      expect(await registry.MAX_IDENTITY_SCRIPT_SIZE()).to.equal(4096);
      expect(await registry.MAX_SIGNATURES_SIZE()).to.equal(2048);
      expect(await registry.MAX_METADATA_LENGTH()).to.equal(1024);
      expect(await registry.MAX_PACKAGE_NAME_LENGTH()).to.equal(256);
    });

    it("should have EIP-712 domain separator", async function () {
      const domainSeparator = await registry.DOMAIN_SEPARATOR();
      expect(domainSeparator).to.not.equal(ZERO_BYTES32);
    });

    it("should start with zero nonce for all addresses", async function () {
      expect(await registry.getNonce(owner1.address)).to.equal(0);
      expect(await registry.getNonce(owner2.address)).to.equal(0);
    });
  });

  describe("Package Registration", function () {
    it("should register a new package with IdentityScript", async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();

      expect(await registry.totalPackages()).to.equal(1);

      const pkgEvent = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      expect(pkgEvent).to.not.be.undefined;

      const scriptEvent = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "IdentityScriptUpdated"
      );
      expect(scriptEvent).to.not.be.undefined;
      const parsed = registry.interface.parseLog(scriptEvent as any);
      expect(parsed?.args.version).to.equal(1);
    });

    it("should set msg.sender as package owner", async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      const packageId = registry.interface.parseLog(event as any)?.args.packageId;

      const pkg = await registry.packages(packageId);
      expect(pkg.owner).to.equal(owner1.address);
    });

    it("should fail to register without IdentityScript", async function () {
      await expect(
        registry.connect(owner1).registerPackage("my-package", "0x")
      ).to.be.revertedWithCustomError(registry, "IdentityScriptRequired");
    });

    it("should fail to register with empty name", async function () {
      await expect(
        registry.connect(owner1).registerPackage("", sampleIdentityScript)
      ).to.be.revertedWithCustomError(registry, "InvalidPackageNameLength");
    });

    it("should fail to register with too long name", async function () {
      const longName = "x".repeat(257);
      await expect(
        registry.connect(owner1).registerPackage(longName, sampleIdentityScript)
      ).to.be.revertedWithCustomError(registry, "InvalidPackageNameLength");
    });

    it("should fail to register with IdentityScript too large", async function () {
      const largeScript = ethers.randomBytes(4097);
      await expect(
        registry.connect(owner1).registerPackage("my-package", largeScript)
      ).to.be.revertedWithCustomError(registry, "IdentityScriptTooLarge");
    });

    it("should store IdentityScript with version 1", async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      const packageId = registry.interface.parseLog(event as any)?.args.packageId;

      const [script, scriptHash, version] = await registry.getIdentityScript(packageId);
      expect(script).to.equal(ethers.hexlify(sampleIdentityScript));
      expect(version).to.equal(1);
      expect(scriptHash).to.equal(ethers.keccak256(sampleIdentityScript));
    });
  });

  describe("Package Management", function () {
    let packageId: string;

    beforeEach(async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;
    });

    it("should transfer package ownership via time-locked transfer", async function () {
      await registry.connect(owner1).initiateTransfer(packageId, owner2.address);

      // Cannot complete before delay
      await expect(
        registry.connect(owner1).completeTransfer(packageId)
      ).to.be.revertedWithCustomError(registry, "TransferDelayNotElapsed");

      // Advance time by 7 days
      await network.provider.send("evm_increaseTime", [7 * 24 * 60 * 60]);
      await network.provider.send("evm_mine");

      // Now complete the transfer
      await registry.connect(owner1).completeTransfer(packageId);

      const pkg = await registry.packages(packageId);
      expect(pkg.owner).to.equal(owner2.address);
    });

    it("should allow owner to cancel a pending transfer", async function () {
      await registry.connect(owner1).initiateTransfer(packageId, owner2.address);

      await registry.connect(owner1).cancelTransfer(packageId);

      // Verify ownership unchanged
      const pkg = await registry.packages(packageId);
      expect(pkg.owner).to.equal(owner1.address);

      // Cannot complete cancelled transfer
      await expect(
        registry.connect(owner1).completeTransfer(packageId)
      ).to.be.revertedWithCustomError(registry, "NoPendingTransfer");
    });

    it("should fail to initiate transfer to zero address", async function () {
      await expect(
        registry.connect(owner1).initiateTransfer(packageId, ethers.ZeroAddress)
      ).to.be.revertedWithCustomError(registry, "ZeroAddress");
    });

    it("should fail to initiate transfer by non-owner", async function () {
      await expect(
        registry.connect(owner2).initiateTransfer(packageId, owner2.address)
      ).to.be.revertedWithCustomError(registry, "NotPackageOwner");
    });

    it("should block operations on a frozen package", async function () {
      // Admin freezes the package
      await registry.connect(admin).freezePackage(packageId);

      // Cannot initiate transfer on frozen package
      await expect(
        registry.connect(owner1).initiateTransfer(packageId, owner2.address)
      ).to.be.revertedWithCustomError(registry, "PackageIsFrozen");

      // Unfreeze
      await registry.connect(admin).unfreezePackage(packageId);

      // Now it works
      await registry.connect(owner1).initiateTransfer(packageId, owner2.address);
    });

    it("should cancel pending transfer when package is frozen", async function () {
      await registry.connect(owner1).initiateTransfer(packageId, owner2.address);

      // Freeze cancels pending transfer
      await registry.connect(admin).freezePackage(packageId);

      // Verify transfer was cancelled
      const pt = await registry.pendingTransfers(packageId);
      expect(pt.active).to.be.false;
    });
  });

  describe("IdentityScript Management with Permits", function () {
    let packageId: string;

    beforeEach(async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;
    });

    it("should update IdentityScript with valid owner permit", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      const tx = await registry.connect(relayer).updateIdentityScript(
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      const receipt = await tx.wait();

      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "IdentityScriptUpdated"
      );
      const parsed = registry.interface.parseLog(event as any);
      expect(parsed?.args.version).to.equal(2);
    });

    it("should increment nonce after successful update", async function () {
      const nonceBefore = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonceBefore,
        deadline
      );

      await registry.connect(relayer).updateIdentityScript(
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );

      expect(await registry.getNonce(owner1.address)).to.equal(nonceBefore + 1n);
    });

    it("should fail with invalid permit signature", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      // Sign with wrong signer (owner2 instead of owner1)
      const sig = await signUpdateIdentityScript(
        owner2,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPermitSignature");
    });

    it("should fail with expired permit", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const block = await ethers.provider.getBlock("latest");
      const expiredDeadline = BigInt(block!.timestamp - 1); // Already expired

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        expiredDeadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          sampleSignatures,
          expiredDeadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "PermitExpired");
    });

    it("should fail with wrong nonce (replay protection)", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce + 1n, // Wrong nonce
        deadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPermitSignature");
    });

    it("should fail to update without signatures", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const emptySignatures = new Uint8Array(0);

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        emptySignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          "0x",
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "SignaturesRequired");
    });

    it("should fail to update with empty IdentityScript", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const emptyScript = new Uint8Array(0);

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        emptyScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          "0x",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "IdentityScriptRequired");
    });

    it("should preserve version history", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await registry.connect(relayer).updateIdentityScript(
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );

      const v1 = await registry.getIdentityScriptVersion(packageId, 1);
      expect(v1.script).to.equal(ethers.hexlify(sampleIdentityScript));
      expect(v1.version).to.equal(1);

      const v2 = await registry.getIdentityScriptVersion(packageId, 2);
      expect(v2.script).to.equal(ethers.hexlify(updatedIdentityScript));
      expect(v2.version).to.equal(2);

      const [currentScript, , currentVersion] = await registry.getIdentityScript(packageId);
      expect(currentVersion).to.equal(2);
      expect(currentScript).to.equal(ethers.hexlify(updatedIdentityScript));
    });

    it("should track version count", async function () {
      expect(await registry.getIdentityScriptVersionCount(packageId)).to.equal(1);

      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await registry.connect(relayer).updateIdentityScript(
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );

      expect(await registry.getIdentityScriptVersionCount(packageId)).to.equal(2);
    });
  });

  describe("Record Publishing with Permits", function () {
    let packageId: string;
    const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));
    const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content-hash"));
    const version = 1n << 40n | 2n << 20n | 3n; // v1.2.3

    beforeEach(async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;
    });

    it("should publish a record with valid owner permit", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://metadata",
        sampleSignatures,
        nonce,
        deadline
      );

      const tx = await registry.connect(relayer).publishRecord(
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://metadata",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      const receipt = await tx.wait();

      expect(await registry.totalRecords()).to.equal(1);

      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      expect(event).to.not.be.undefined;

      const parsed = registry.interface.parseLog(event as any);
      expect(parsed?.args.identityScriptVersion).to.equal(1);
      expect(parsed?.args.submitter).to.equal(relayer.address); // Relayer is submitter
    });

    it("should allow relayer to submit on behalf of owner", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      // Relayer submits the transaction
      await expect(
        registry.connect(relayer).publishRecord(
          packageId,
          merkleRoot,
          contentHash,
          version,
          "",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.not.be.reverted;
    });

    it("should fail with invalid permit signature", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      // Sign with wrong signer (owner2 instead of owner1)
      const sig = await signPublishRecord(
        owner2,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).publishRecord(
          packageId,
          merkleRoot,
          contentHash,
          version,
          "",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPermitSignature");
    });

    it("should fail with expired permit", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const block = await ethers.provider.getBlock("latest");
      const expiredDeadline = BigInt(block!.timestamp - 1);

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        expiredDeadline
      );

      await expect(
        registry.connect(relayer).publishRecord(
          packageId,
          merkleRoot,
          contentHash,
          version,
          "",
          sampleSignatures,
          expiredDeadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "PermitExpired");
    });

    it("should fail without signatures", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const emptySignatures = new Uint8Array(0);

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        emptySignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).publishRecord(
          packageId,
          merkleRoot,
          contentHash,
          version,
          "",
          "0x",
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "SignaturesRequired");
    });

    it("should fail with signatures too large", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const largeSignatures = ethers.randomBytes(2049);

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        largeSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).publishRecord(
          packageId,
          merkleRoot,
          contentHash,
          version,
          "",
          largeSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "SignaturesTooLarge");
    });

    it("should fail to publish to non-existent package", async function () {
      const fakePackageId = ethers.keccak256(ethers.toUtf8Bytes("fake"));
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        fakePackageId,
        merkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).publishRecord(
          fakePackageId,
          merkleRoot,
          contentHash,
          version,
          "",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "PackageNotFound");
    });

    it("should store signatures with record", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://metadata",
        sampleSignatures,
        nonce,
        deadline
      );

      const tx = await registry.connect(relayer).publishRecord(
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://metadata",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      const recordHash = registry.interface.parseLog(event as any)?.args.recordHash;

      const [, record] = await registry.verifyRecord(recordHash);
      expect(record.signatures).to.equal(ethers.hexlify(sampleSignatures));
    });

    it("should record which IdentityScript version was used", async function () {
      // Publish first record with IdentityScript version 1
      let nonce = await registry.getNonce(owner1.address);
      let deadline = await getDeadline();

      let sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      let tx = await registry.connect(relayer).publishRecord(
        packageId,
        merkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      let receipt = await tx.wait();
      let event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      const recordHash1 = registry.interface.parseLog(event as any)?.args.recordHash;

      // Update IdentityScript to version 2
      nonce = await registry.getNonce(owner1.address);
      deadline = await getDeadline();

      const updateSig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await registry.connect(relayer).updateIdentityScript(
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        deadline,
        updateSig.v,
        updateSig.r,
        updateSig.s
      );

      // Publish second record with IdentityScript version 2
      nonce = await registry.getNonce(owner1.address);
      deadline = await getDeadline();
      const newMerkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle-root-2"));

      sig = await signPublishRecord(
        owner1,
        packageId,
        newMerkleRoot,
        contentHash,
        version + 1n,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      tx = await registry.connect(relayer).publishRecord(
        packageId,
        newMerkleRoot,
        contentHash,
        version + 1n,
        "",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      receipt = await tx.wait();
      event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      const recordHash2 = registry.interface.parseLog(event as any)?.args.recordHash;

      // Verify records reference correct IdentityScript versions
      const [, record1] = await registry.verifyRecord(recordHash1);
      expect(record1.identityScriptVersion).to.equal(1);

      const [, record2] = await registry.verifyRecord(recordHash2);
      expect(record2.identityScriptVersion).to.equal(2);
    });
  });

  describe("Record Verification", function () {
    let packageId: string;
    let recordHash: string;
    const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));
    const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content-hash"));
    const version = 1n << 40n;

    beforeEach(async function () {
      // Register package
      let tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      let receipt = await tx.wait();
      let event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;

      // Publish record
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://test",
        sampleSignatures,
        nonce,
        deadline
      );

      tx = await registry.connect(relayer).publishRecord(
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://test",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      receipt = await tx.wait();
      event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      recordHash = registry.interface.parseLog(event as any)?.args.recordHash;
    });

    it("should verify valid record", async function () {
      const [valid, record] = await registry.verifyRecord(recordHash);
      expect(valid).to.be.true;
      expect(record.merkleRoot).to.equal(merkleRoot);
      expect(record.contentHash).to.equal(contentHash);
    });

    it("should return invalid for non-existent record", async function () {
      const fakeHash = ethers.keccak256(ethers.toUtf8Bytes("fake"));
      const [valid, _] = await registry.verifyRecord(fakeHash);
      expect(valid).to.be.false;
    });

    it("should get latest record", async function () {
      const [latestHash, record] = await registry.getLatestRecord(packageId);
      expect(latestHash).to.equal(recordHash);
      expect(record.version).to.equal(version);
    });

    it("should get full verification data", async function () {
      const [valid, record, identityScript] = await registry.getVerificationData(recordHash);
      expect(valid).to.be.true;
      expect(record.merkleRoot).to.equal(merkleRoot);
      expect(identityScript).to.equal(ethers.hexlify(sampleIdentityScript));
    });
  });

  describe("Record Revocation with Permits", function () {
    let packageId: string;
    let recordHash: string;

    beforeEach(async function () {
      // Setup package
      let tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      let receipt = await tx.wait();
      let event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;

      // Publish record
      const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle"));
      const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content"));

      let nonce = await registry.getNonce(owner1.address);
      let deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        1n,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      tx = await registry.connect(relayer).publishRecord(
        packageId,
        merkleRoot,
        contentHash,
        1n,
        "",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      receipt = await tx.wait();
      event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      recordHash = registry.interface.parseLog(event as any)?.args.recordHash;
    });

    it("should revoke a record with valid owner permit", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signRevokeRecord(
        owner1,
        packageId,
        recordHash,
        "Security issue",
        sampleSignatures,
        nonce,
        deadline
      );

      await registry.connect(relayer).revokeRecord(
        packageId,
        recordHash,
        "Security issue",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );

      const [valid, record] = await registry.verifyRecord(recordHash);
      expect(valid).to.be.false;
      expect(record.revoked).to.be.true;
    });

    it("should allow relayer to submit revocation on behalf of owner", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signRevokeRecord(
        owner1,
        packageId,
        recordHash,
        "reason",
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).revokeRecord(
          packageId,
          recordHash,
          "reason",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.not.be.reverted;
    });

    it("should fail with invalid permit signature", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      // Sign with wrong signer
      const sig = await signRevokeRecord(
        owner2,
        packageId,
        recordHash,
        "reason",
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).revokeRecord(
          packageId,
          recordHash,
          "reason",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPermitSignature");
    });

    it("should fail to revoke without signatures", async function () {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const emptySignatures = new Uint8Array(0);

      const sig = await signRevokeRecord(
        owner1,
        packageId,
        recordHash,
        "reason",
        emptySignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).revokeRecord(
          packageId,
          recordHash,
          "reason",
          "0x",
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "SignaturesRequired");
    });

    it("should fail to revoke already revoked record", async function () {
      // First revocation
      let nonce = await registry.getNonce(owner1.address);
      let deadline = await getDeadline();

      let sig = await signRevokeRecord(
        owner1,
        packageId,
        recordHash,
        "reason",
        sampleSignatures,
        nonce,
        deadline
      );

      await registry.connect(relayer).revokeRecord(
        packageId,
        recordHash,
        "reason",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );

      // Second revocation attempt
      nonce = await registry.getNonce(owner1.address);
      deadline = await getDeadline();

      sig = await signRevokeRecord(
        owner1,
        packageId,
        recordHash,
        "again",
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).revokeRecord(
          packageId,
          recordHash,
          "again",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "RecordAlreadyRevoked");
    });

    it("should fail to revoke non-existent record", async function () {
      const fakeHash = ethers.keccak256(ethers.toUtf8Bytes("fake"));
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signRevokeRecord(
        owner1,
        packageId,
        fakeHash,
        "reason",
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).revokeRecord(
          packageId,
          fakeHash,
          "reason",
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "RecordNotFound");
    });
  });

  describe("Admin Functions", function () {
    it("should pause and unpause", async function () {
      await registry.connect(admin).pause();
      expect(await registry.paused()).to.be.true;

      await expect(
        registry.connect(owner1).registerPackage("test", sampleIdentityScript)
      ).to.be.revertedWithCustomError(registry, "EnforcedPause");

      await registry.connect(admin).unpause();
      expect(await registry.paused()).to.be.false;
    });

    it("should fail admin functions for non-admin", async function () {
      await expect(
        registry.connect(owner1).pause()
      ).to.be.reverted;
    });
  });

  describe("Upgrade", function () {
    it("should be upgradeable by upgrader", async function () {
      const QosignRegistryV2 = await ethers.getContractFactory("QosignRegistry");
      const upgraded = await upgrades.upgradeProxy(
        await registry.getAddress(),
        QosignRegistryV2
      );
      expect(await upgraded.getAddress()).to.equal(await registry.getAddress());
    });
  });

  describe("Version Monotonicity", function () {
    let packageId: string;
    const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));
    const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content-hash"));

    beforeEach(async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;
    });

    async function publishWithVersion(version: bigint) {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      // Use unique merkle root per version to avoid RecordAlreadyExists
      const versionedMerkleRoot = ethers.keccak256(ethers.toUtf8Bytes(`merkle-${version}`));

      const sig = await signPublishRecord(
        owner1,
        packageId,
        versionedMerkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      return registry.connect(relayer).publishRecord(
        packageId,
        versionedMerkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
    }

    it("should accept first record with any version", async function () {
      const version = 5n << 40n; // v5.0.0
      await expect(publishWithVersion(version)).to.not.be.reverted;
    });

    it("should accept record with higher version", async function () {
      const v1 = 1n << 40n; // v1.0.0
      const v2 = 2n << 40n; // v2.0.0
      await publishWithVersion(v1);
      await expect(publishWithVersion(v2)).to.not.be.reverted;
    });

    it("should reject record with version less than latest", async function () {
      const v2 = 2n << 40n; // v2.0.0
      const v1 = 1n << 40n; // v1.0.0
      await publishWithVersion(v2);
      await expect(publishWithVersion(v1))
        .to.be.revertedWithCustomError(registry, "VersionNotMonotonic");
    });

    it("should reject record with same version as latest", async function () {
      const v1 = 1n << 40n; // v1.0.0
      await publishWithVersion(v1);
      await expect(publishWithVersion(v1))
        .to.be.revertedWithCustomError(registry, "VersionNotMonotonic");
    });

    it("should track latestVersion correctly across multiple publishes", async function () {
      const v1 = 1n << 40n;                    // v1.0.0
      const v1_1 = 1n << 40n | 1n << 20n;      // v1.1.0
      const v2 = 2n << 40n;                    // v2.0.0

      await publishWithVersion(v1);
      let pkg = await registry.packages(packageId);
      expect(pkg.latestVersion).to.equal(v1);

      await publishWithVersion(v1_1);
      pkg = await registry.packages(packageId);
      expect(pkg.latestVersion).to.equal(v1_1);

      await publishWithVersion(v2);
      pkg = await registry.packages(packageId);
      expect(pkg.latestVersion).to.equal(v2);
    });

    it("should still enforce monotonicity after revocation", async function () {
      const v1 = 1n << 40n; // v1.0.0
      const v2 = 2n << 40n; // v2.0.0

      // Publish v1 and v2
      await publishWithVersion(v1);
      const tx = await publishWithVersion(v2);
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      const recordHash = registry.interface.parseLog(event as any)?.args.recordHash;

      // Revoke v2
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const revokeSig = await signRevokeRecord(
        owner1,
        packageId,
        recordHash,
        "revoked",
        sampleSignatures,
        nonce,
        deadline
      );
      await registry.connect(relayer).revokeRecord(
        packageId,
        recordHash,
        "revoked",
        sampleSignatures,
        deadline,
        revokeSig.v,
        revokeSig.r,
        revokeSig.s
      );

      // v2.0.0 is revoked, but latestVersion remains v2.0.0
      // So v1.5.0 should still be rejected
      const v1_5 = 1n << 40n | 5n << 20n; // v1.5.0
      await expect(publishWithVersion(v1_5))
        .to.be.revertedWithCustomError(registry, "VersionNotMonotonic");

      // v2.1.0 should succeed
      const v2_1 = 2n << 40n | 1n << 20n; // v2.1.0
      await expect(publishWithVersion(v2_1)).to.not.be.reverted;
    });
  });

  describe("Record Chaining", function () {
    let packageId: string;
    const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content-hash"));

    beforeEach(async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;
    });

    async function publishAndGetHash(version: bigint): Promise<string> {
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const versionedMerkleRoot = ethers.keccak256(ethers.toUtf8Bytes(`merkle-${version}`));

      const sig = await signPublishRecord(
        owner1,
        packageId,
        versionedMerkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        nonce,
        deadline
      );

      const tx = await registry.connect(relayer).publishRecord(
        packageId,
        versionedMerkleRoot,
        contentHash,
        version,
        "",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      return registry.interface.parseLog(event as any)?.args.recordHash;
    }

    it("should set previousRecordHash to zero for first record", async function () {
      const recordHash = await publishAndGetHash(1n);
      const [, record] = await registry.verifyRecord(recordHash);
      expect(record.previousRecordHash).to.equal(ZERO_BYTES32);
    });

    it("should set previousRecordHash to first record hash for second record", async function () {
      const hash1 = await publishAndGetHash(1n);
      const hash2 = await publishAndGetHash(2n);

      const [, record2] = await registry.verifyRecord(hash2);
      expect(record2.previousRecordHash).to.equal(hash1);
    });

    it("should maintain chain integrity across 3+ records", async function () {
      const hash1 = await publishAndGetHash(1n);
      const hash2 = await publishAndGetHash(2n);
      const hash3 = await publishAndGetHash(3n);

      const [, record1] = await registry.verifyRecord(hash1);
      const [, record2] = await registry.verifyRecord(hash2);
      const [, record3] = await registry.verifyRecord(hash3);

      expect(record1.previousRecordHash).to.equal(ZERO_BYTES32);
      expect(record2.previousRecordHash).to.equal(hash1);
      expect(record3.previousRecordHash).to.equal(hash2);
    });

    it("should maintain chain even after revocation", async function () {
      const hash1 = await publishAndGetHash(1n);

      // Revoke first record
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();
      const revokeSig = await signRevokeRecord(
        owner1,
        packageId,
        hash1,
        "revoked",
        sampleSignatures,
        nonce,
        deadline
      );
      await registry.connect(relayer).revokeRecord(
        packageId,
        hash1,
        "revoked",
        sampleSignatures,
        deadline,
        revokeSig.v,
        revokeSig.r,
        revokeSig.s
      );

      // Publish second record - chain should still point to hash1
      const hash2 = await publishAndGetHash(2n);
      const [, record2] = await registry.verifyRecord(hash2);
      expect(record2.previousRecordHash).to.equal(hash1);
    });
  });

  describe("Edge Cases", function () {
    it("should handle maximum size IdentityScript", async function () {
      const maxScript = ethers.randomBytes(4096);
      await expect(
        registry.connect(owner1).registerPackage("max-script-pkg", maxScript)
      ).to.not.be.reverted;
    });

    it("should handle maximum size signatures", async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      const packageId = registry.interface.parseLog(event as any)?.args.packageId;

      const maxSignatures = ethers.randomBytes(2048);
      const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle"));
      const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content"));

      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner1,
        packageId,
        merkleRoot,
        contentHash,
        1n,
        "",
        maxSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).publishRecord(
          packageId,
          merkleRoot,
          contentHash,
          1n,
          "",
          maxSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.not.be.reverted;
    });

    it("should prevent permit replay after ownership transfer", async function () {
      // Register package
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      const packageId = registry.interface.parseLog(event as any)?.args.packageId;

      // Transfer ownership to owner2 (time-locked)
      await registry.connect(owner1).initiateTransfer(packageId, owner2.address);
      await network.provider.send("evm_increaseTime", [7 * 24 * 60 * 60]);
      await network.provider.send("evm_mine");
      await registry.connect(owner1).completeTransfer(packageId);

      // Old owner's permit should no longer work
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPermitSignature");

      // New owner's permit should work
      const newNonce = await registry.getNonce(owner2.address);
      const newDeadline = await getDeadline();

      const newSig = await signUpdateIdentityScript(
        owner2,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        newNonce,
        newDeadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          sampleSignatures,
          newDeadline,
          newSig.v,
          newSig.r,
          newSig.s
        )
      ).to.not.be.reverted;
    });
  });

  describe("Admin Owner Rotation", function () {
    let packageId: string;

    beforeEach(async function () {
      const tx = await registry.connect(owner1).registerPackage(
        "my-package",
        sampleIdentityScript
      );
      const receipt = await tx.wait();
      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageRegistered"
      );
      packageId = registry.interface.parseLog(event as any)?.args.packageId;
    });

    it("should allow admin to rotate owner on frozen package", async function () {
      await registry.connect(admin).freezePackage(packageId);

      const tx = await registry.connect(admin).adminRotateOwner(packageId, owner2.address);
      const receipt = await tx.wait();

      // Verify new owner
      const pkg = await registry.packages(packageId);
      expect(pkg.owner).to.equal(owner2.address);

      // Verify AdminOwnerRotation event
      const rotationEvent = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "AdminOwnerRotation"
      );
      expect(rotationEvent).to.not.be.undefined;
      const parsed = registry.interface.parseLog(rotationEvent as any);
      expect(parsed?.args.previousOwner).to.equal(owner1.address);
      expect(parsed?.args.newOwner).to.equal(owner2.address);
      expect(parsed?.args.rotatedBy).to.equal(admin.address);

      // Verify PackageTransferred event
      const transferEvent = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "PackageTransferred"
      );
      expect(transferEvent).to.not.be.undefined;
    });

    it("should reject rotation on non-frozen package", async function () {
      await expect(
        registry.connect(admin).adminRotateOwner(packageId, owner2.address)
      ).to.be.revertedWithCustomError(registry, "PackageNotFrozen");
    });

    it("should reject rotation by non-admin", async function () {
      await registry.connect(admin).freezePackage(packageId);

      await expect(
        registry.connect(owner1).adminRotateOwner(packageId, owner2.address)
      ).to.be.reverted;
    });

    it("should reject rotation to zero address", async function () {
      await registry.connect(admin).freezePackage(packageId);

      await expect(
        registry.connect(admin).adminRotateOwner(packageId, ethers.ZeroAddress)
      ).to.be.revertedWithCustomError(registry, "ZeroAddress");
    });

    it("should reject rotation for non-existent package", async function () {
      const fakePackageId = ethers.keccak256(ethers.toUtf8Bytes("fake"));

      await expect(
        registry.connect(admin).adminRotateOwner(fakePackageId, owner2.address)
      ).to.be.revertedWithCustomError(registry, "PackageNotFound");
    });

    it("should cancel pending transfer during rotation", async function () {
      // Initiate a transfer, then freeze (which cancels it)
      await registry.connect(owner1).initiateTransfer(packageId, owner2.address);
      await registry.connect(admin).freezePackage(packageId);

      // Rotate owner
      await registry.connect(admin).adminRotateOwner(packageId, owner2.address);

      const pkg = await registry.packages(packageId);
      expect(pkg.owner).to.equal(owner2.address);
    });

    it("should allow new owner to publish after unfreeze", async function () {
      // Freeze, rotate, unfreeze
      await registry.connect(admin).freezePackage(packageId);
      await registry.connect(admin).adminRotateOwner(packageId, owner2.address);
      await registry.connect(admin).unfreezePackage(packageId);

      // New owner publishes a record
      const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));
      const contentHash = ethers.keccak256(ethers.toUtf8Bytes("content-hash"));
      const version = 1n << 40n;

      const nonce = await registry.getNonce(owner2.address);
      const deadline = await getDeadline();

      const sig = await signPublishRecord(
        owner2,
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://metadata",
        sampleSignatures,
        nonce,
        deadline
      );

      const tx = await registry.connect(relayer).publishRecord(
        packageId,
        merkleRoot,
        contentHash,
        version,
        "ipfs://metadata",
        sampleSignatures,
        deadline,
        sig.v,
        sig.r,
        sig.s
      );
      const receipt = await tx.wait();

      const event = receipt?.logs.find(
        (log) => registry.interface.parseLog(log as any)?.name === "RecordPublished"
      );
      expect(event).to.not.be.undefined;
      expect(await registry.totalRecords()).to.equal(1);
    });

    it("should prevent old owner from signing after rotation", async function () {
      await registry.connect(admin).freezePackage(packageId);
      await registry.connect(admin).adminRotateOwner(packageId, owner2.address);
      await registry.connect(admin).unfreezePackage(packageId);

      // Old owner's permit should fail
      const nonce = await registry.getNonce(owner1.address);
      const deadline = await getDeadline();

      const sig = await signUpdateIdentityScript(
        owner1,
        packageId,
        updatedIdentityScript,
        sampleSignatures,
        nonce,
        deadline
      );

      await expect(
        registry.connect(relayer).updateIdentityScript(
          packageId,
          updatedIdentityScript,
          sampleSignatures,
          deadline,
          sig.v,
          sig.r,
          sig.s
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPermitSignature");
    });
  });

  describe("OPERATOR_ROLE", function () {
    it("should have OPERATOR_ROLE defined", async function () {
      const expectedHash = ethers.keccak256(ethers.toUtf8Bytes("OPERATOR_ROLE"));
      const actualHash = await registry.OPERATOR_ROLE();
      expect(actualHash).to.equal(expectedHash);
    });

    it("should grant OPERATOR_ROLE to admin on initialization", async function () {
      const OPERATOR_ROLE = await registry.OPERATOR_ROLE();
      expect(await registry.hasRole(OPERATOR_ROLE, admin.address)).to.be.true;
    });
  });
});
