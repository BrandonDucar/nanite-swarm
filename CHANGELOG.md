# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed (breaking)
- Swarm expiry is capped by mandate expiry, receipt completion must precede
  expiry, and agent TTL must strictly outlive task completion.
- Receipt genesis hashes now bind complete manifests for new chains.

### Fixed
- Single-use replay checks are atomic across threads sharing one cache.
- Returned receipts no longer expose mutable chain history.
- Dual-mode receipt verification: `verify_receipts` accepts chains
  anchored at either the current genesis hash or the v1.0.0 legacy
  genesis hash (applying the v1 inclusive expiry window to legacy
  chains), so chains persisted under v1.0.0 verify again instead of
  requiring their original implementation.

## [1.0.0] - 2026-12-15

First production-ready release. Adversarially hardened over two
review-fix-test rounds.

### Added
- HMAC-SHA256 mandate signing/verification (`sign_mandate`,
  `verify_mandate_signature`) over a canonical encoding, with keyring
  support (`key_id`) for rotation and a 32-byte minimum key length.
- Single-use mandates with nonce replay protection (`ReplayCache`);
  nonces are unique per issuer, and a failed composition does not burn
  the nonce.
- Optional mandate-to-task binding (`task_id`).
- Tamper-evident receipt hash chains (`ReceiptChain`, `verify_receipts`)
  anchored to a swarm genesis hash, with optional per-receipt HMAC
  signatures and mandatory completeness (exactly one receipt per agent).
- Strict JSON loading (`loads_json_strict`): duplicate-key, size,
  nesting-depth, and non-finite-constant rejection.
- Hard ceilings everywhere: budgets, mandate lifetime, epoch range,
  string/list lengths, manifest pool size, and composer search nodes
  (exact cover fails closed instead of hanging on adversarial pools).
- Confusable-id folding (`scout-1` / `scout_1` / `scout1` collide) for
  agent ids, verifiers, tools, and swarm rosters; swarm members may not
  verify each other.
- Packaging: `pyproject.toml`, MIT license, CI workflow, SECURITY and
  CONTRIBUTING docs.

### Changed (breaking)
- `compose()` now refuses unsigned mandates by default. Sign mandates
  with `sign_mandate()` and pass `mandate_key=...`, or explicitly opt in
  to `allow_unsigned_mandate=True` for development only.
- Blanket `approved_irreversible: bool` replaced by per-scope
  `approved_irreversible_scopes: [...]` recorded on the signed mandate.
- A mandate must now strictly outlive task completion
  (`expires_at > now + duration_seconds`).
- Direct dataclass construction validates identically to `from_dict`;
  previously it bypassed validation entirely.

### Fixed
- Validators crashed (`TypeError`) on unhashable entries instead of
  reporting violations.
- Unbounded budgets/epochs/lists allowed overflow-style and memory
  exhaustion inputs.
- Internal `assert` checks (stripped under `python -O`) replaced with
  explicit fail-closed errors.
