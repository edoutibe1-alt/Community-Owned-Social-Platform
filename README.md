# Community-Owned Social Platform

## Overview

Community-Owned Social Platform is a privacy-first social networking system that avoids corporate data harvesting. It empowers users and communities with transparent, on-chain governance and privacy-preserving features.

## Project Description

This project uses Clarity smart contracts on the Stacks blockchain to coordinate core platform primitives:

- Federated messaging with end-to-end encryption support
- Zero-knowledge identity for authentication without exposing personal data
- Auditability without sacrificing user privacy

## Architecture

Two smart contracts implement the platform’s core on-chain logic:

### 1. Federated Messaging Protocol (`federated-messaging-protocol`)
- Purpose: End-to-end encrypted communication across federated servers
- Highlights:
  - Message registration via encrypted payloads (hashes and sealed blobs)
  - Federation server registry with reputation and health tracking
  - Read-only queries for inbox lookup and message integrity verification

### 2. Zero-Knowledge Identity System (`zero-knowledge-identity-system`)
- Purpose: User authentication without revealing personal information
- Highlights:
  - zk-proof commitment registry for pseudonymous identities
  - Session/nonce issuance and verification windows
  - Revocation and rotation flows for compromised identities

## Key Features

- Privacy-first by design — only encrypted references or commitments are on-chain
- No central authority over user data
- Transparent contract behavior with minimal on-chain footprint

## Development

This repository is scaffolded with Clarinet for local development.

- Validate contracts:
```bash
clarinet check
```
- Run tests:
```bash
clarinet test
```

## Deployment Targets

- Devnet: Local development and integration
- Testnet: Pre-production testing
- Mainnet: Production release

## Contributing

Contributions are welcome. Please:
- Open issues for bugs and proposals
- Submit PRs with tests and clear descriptions

## Security

- Never publish private keys or secrets
- Report security issues responsibly following coordinated disclosure

## License

MIT
