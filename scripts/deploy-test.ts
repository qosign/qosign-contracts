/**
 * Deployment script for E2E integration tests.
 * Deploys QosignRegistry and outputs the proxy address to stdout.
 * Usage: npx hardhat run scripts/deploy-test.ts --network localhost
 */
import { ethers, upgrades, network } from "hardhat";

async function main() {
  const [deployer] = await ethers.getSigners();

  // Deploy the upgradeable contract
  const QosignRegistry = await ethers.getContractFactory("QosignRegistry");

  const registry = await upgrades.deployProxy(
    QosignRegistry,
    [deployer.address],  // admin only (no protocol fee in updated contract)
    {
      kind: "uups",
      initializer: "initialize",
    }
  );

  await registry.waitForDeployment();
  const proxyAddress = await registry.getAddress();

  // Output in a simple format that can be parsed by the test
  console.log(`DEPLOYED:${proxyAddress}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error("DEPLOY_ERROR:", error.message);
    process.exit(1);
  });
