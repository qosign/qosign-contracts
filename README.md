# Qosign Contracts

Solidity smart contracts for the [Qosign](https://qosign.dev) on-chain registry on the Kaia blockchain.

## Overview

`QosignRegistry` is a UUPS-upgradeable contract that anchors software update records on-chain with IdentityScript-based authorization. It stores identity script hashes, record hashes, and signatures, enabling clients to verify update provenance trustlessly using only on-chain data.

## Features

- **IdentityScript authorization**: Threshold signatures with nested quorums
- **Record chain**: Sequential records with hash-chain linking and version monotonicity
- **EIP-712 permits**: Gasless relaying via signed permits for publish, revoke, and script update
- **Time-locked ownership transfer**: 7-day delay with cancellation and emergency freeze
- **Emergency response**: Package freeze (PAUSER_ROLE) and admin owner rotation for key compromise recovery
- **UUPS upgradeable**: OpenZeppelin proxy pattern with UPGRADER_ROLE gating

## Quick Start

```bash
npm install
npm run compile
npm test
```

## Deployment

```bash
# Local (Hardhat node)
npm run node          # in one terminal
npm run deploy:local  # in another

# Kaia Kairos testnet
# Set PRIVATE_KEY in .env.kairos first
npm run deploy:kairos

# Kaia Cypress mainnet
npm run deploy:cypress
```

## Deployed Addresses

| Network | Proxy Address | Block Explorer |
|---------|--------------|----------------|
| Kairos (testnet) | _TBD_ | [Kaiascope](https://kairos.kaiascope.com) |
| Cypress (mainnet) | _TBD_ | [Kaiascope](https://kaiascope.com) |

## Contract Verification

After deployment, verify the contract source on Kaiascope:

```bash
npx hardhat verify --network kairos <PROXY_ADDRESS>
```

## Architecture

The contract uses OpenZeppelin's UUPS proxy pattern with role-based access control:

| Role | Purpose |
|------|---------|
| `DEFAULT_ADMIN_ROLE` | Can grant/revoke all roles |
| `ADMIN_ROLE` | Pause/unpause, emergency owner rotation |
| `UPGRADER_ROLE` | Authorize contract upgrades |
| `PAUSER_ROLE` | Freeze/unfreeze packages |
| `OPERATOR_ROLE` | Reserved for future operator actions |

## License

[MIT](LICENSE)
