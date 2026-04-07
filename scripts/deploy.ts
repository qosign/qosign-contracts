import { ethers, upgrades, network } from "hardhat";

async function main() {
  const [deployer] = await ethers.getSigners();

  console.log("Deploying QosignRegistry with account:", deployer.address);
  console.log("Network:", network.name);
  console.log("Balance:", ethers.formatEther(await ethers.provider.getBalance(deployer.address)), "ETH");

  // Deploy the upgradeable contract
  const QosignRegistry = await ethers.getContractFactory("QosignRegistry");

  console.log("\nDeploying QosignRegistry proxy...");
  const registry = await upgrades.deployProxy(
    QosignRegistry,
    [deployer.address],  // Admin only - no protocol fee in updated contract
    {
      kind: "uups",
      initializer: "initialize",
    }
  );

  await registry.waitForDeployment();
  const proxyAddress = await registry.getAddress();
  const implementationAddress = await upgrades.erc1967.getImplementationAddress(proxyAddress);

  console.log("\n✅ Deployment successful!");
  console.log("Proxy address:", proxyAddress);
  console.log("Implementation address:", implementationAddress);

  // Verify the deployment
  console.log("\nVerifying deployment...");
  const totalPackages = await registry.totalPackages();
  const totalRecords = await registry.totalRecords();

  console.log("Total Packages:", totalPackages.toString());
  console.log("Total Records:", totalRecords.toString());

  // Save deployment info
  const deploymentInfo = {
    network: network.name,
    chainId: network.config.chainId,
    proxyAddress,
    implementationAddress,
    deployer: deployer.address,
    timestamp: new Date().toISOString(),
  };

  console.log("\nDeployment Info (save this):");
  console.log(JSON.stringify(deploymentInfo, null, 2));

  return deploymentInfo;
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
