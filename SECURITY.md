# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately to the maintainers (for example,
via the repository's private vulnerability reporting feature) rather than
opening a public issue. Include a minimal reproduction and the impact you
believe it has. We aim to acknowledge reports within 72 hours.

## Scope and threat model

Nanite Swarm is an admission/composition library. It decides whether a
proposed set of micro-agents is lawful under a signed mandate and whether
receipts are structurally consistent. It does **not** prove that the
claimed work or independent verification occurred. It does **not** execute agents, sandbox
tools, issue real credentials, or move money; callers must enforce the
composed swarm's authority at their own tool boundary.

In scope:
- Mandate forgery, tampering, replay, expiry/audience confusion.
- Authority or budget escalation through manifests, tasks, or mandates.
- Composer denial of service via adversarial pools.
- Receipt tampering, omission, duplication, or reordering.

Out of scope:
- Compromise of the HMAC signing key itself. Keys must be at least
  32 bytes of entropy, stored in a secret manager, and rotated via
  `key_id` keyrings. Anyone holding the key can mint mandates.
- Revocation distribution: `revoked` is a signed field, but checking a
  live revocation list is the caller's responsibility.
- Multi-process replay protection: the bundled `ReplayCache` is
  in-memory and synchronizes threads only when they use the same instance.
  Distributed deployments must provide a shared atomic `consume`.
- Runtime budget and expiry enforcement, trustworthy time, delegation
  attenuation, and independent verification of evidence and costs.
- Unsigned receipt chains can be replaced and rehashed. Even signed
  chains do not bind the full mandate or task, or authenticate a verifier
  separately from the holder of the receipt signing key.
- Side channels beyond constant-time signature/hash comparison.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | Yes       |
| < 1.0   | No (prototype) |
