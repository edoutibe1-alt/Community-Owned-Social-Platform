# Community-Owned Social Platform Contracts

## Summary

This PR adds the initial smart contracts for the Community-Owned Social Platform.

## Included Changes

### federated-messaging-protocol
- Federated server registry (register, last-seen, reputation, block/unblock)
- Encrypted message registration with TTLs
- Inbox/outbox indexing for principals
- Delivery acknowledgment and expiry checks

### zero-knowledge-identity-system
- Pseudonymous identity registration via commitments and proof references
- Session issuance with nonce and TTL
- Identity revocation and proof rotation
- Session validity checks

## Technical Notes
- No cross-contract calls or traits
- Uses burn-block-height as time source
- Contracts pass `clarinet check` (warnings only)
- Clean Clarity syntax with simple, purpose-driven state

## Follow-ups
- Add unit tests for critical flows
- Extend reputation and federation health scoring
- Introduce governance for admin actions
