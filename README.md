# Nanite Swarm

Disposable micro-agent manifests, HMAC-signed mandates, fail-closed swarm
composition, and tamper-evident receipt chains. Dependency-free Python
3.10+ (standard library only).

Nanite Swarm is the admission layer for agent work: given a task, a pool
of candidate micro-agents, and a signed mandate, it assembles the
*minimum* lawful swarm — or refuses. There is no partial or best-effort
mode. It does not execute agents; it decides what may run, under what
authority and budget, and what proof is owed afterward. It does not enforce runtime spending, expiry,
delegation, or independent verification; callers must provide those controls.

## Quickstart

```python
import secrets
from nanite import Mandate, Task, compose, sign_mandate

key = secrets.token_bytes(32)  # in production: load from a secret manager

manifests = [
    {"id": "scout-1", "skill": "research", "tools": ["web-search"],
     "authority": ["read"], "budget_cents": 50, "ttl_seconds": 3600,
     "verifier": "challenger-1",
     "receipt": {"required_fields":
                 ["agent_id", "task_id", "status", "evidence"]}},
    {"id": "scribe-1", "skill": "draft", "tools": ["docs"],
     "authority": ["read", "write"], "budget_cents": 80,
     "ttl_seconds": 3600, "verifier": "challenger-1",
     "receipt": {"required_fields":
                 ["agent_id", "task_id", "status", "evidence"]}},
]

task = Task.from_dict({
    "id": "brief-1", "required_skills": ["research", "draft"],
    "budget_cents": 200, "duration_seconds": 1800,
    "audience": "example-internal",
})

mandate = Mandate.from_dict(sign_mandate({
    "id": "mandate-1", "issuer": "example-issuer",
    "audience": "example-internal",
    "scopes": ["read", "write"], "budget_cents": 500,
    "issued_at": 0, "expires_at": 10_000,
}, key), key=key, require_signature=True)

swarm = compose(task, manifests, mandate, now=100, mandate_key=key)
print(swarm.agent_ids, swarm.total_budget_cents)
print(swarm.receipt_skeleton())
```

## Concepts

**Manifest** — one disposable agent: a single `skill`, scoped `tools`,
`authority` scopes, `budget_cents`, `ttl_seconds` (24h ceiling), an
independent `verifier` (never itself, never a swarm-mate), and a receipt
schema that must promise `agent_id`, `task_id`, `status`, `evidence`.
Unknown fields reject; validation reports every violation at once.

Authority scopes: `read`, `write`, `message`, `publish`, `spend`,
`deploy`, `admin`. The last five are *irreversible* and additionally
require per-scope approval on the mandate.

**Mandate** — a signed authority container: `issuer`, `audience`,
`scopes`, `budget_cents`, `issued_at`/`expires_at`, optional
`approved_irreversible_scopes`, `proof_requirements`, `task_id` binding,
and `single_use` + `nonce` for replay protection. Signatures are
HMAC-SHA256 over a canonical encoding; `key_id` keyrings support
rotation. `compose()` refuses unsigned mandates by default
(`allow_unsigned_mandate=True` exists for development only).

**Task** — `required_skills`, optional `required_tools` and an
`allowed_tools` fence, `budget_cents`, `duration_seconds`, `audience`.

**Composer** — exact minimum set cover over required skills+tools
(fewest agents, then cheapest, then smallest ids), subject to every
fence: authority ⊆ mandate scopes, irreversible scopes approved
per-scope, tools ⊆ allowed tools, TTL > task duration, receipt schema
covers proof requirements, combined budget ≤ min(task, mandate) budget,
mandate strictly outlives the task. The swarm expires at the earlier of
the mandate expiry and its shortest agent TTL. Search effort and pool size are
hard-capped: adversarial pools fail closed instead of hanging.

**Receipts** — after execution, each agent owes one receipt.
`ReceiptChain` hash-chains them (SHA-256) from a genesis hash binding
task and mandate IDs, complete manifests, budget, and window; optional
per-receipt HMAC signatures. `verify_receipts()` enforces completeness
and chain consistency. An unsigned chain can be replaced and rehashed;
use signatures with a trusted key to authenticate it. The genesis does not
bind the full mandate or task, and a verifier name is not proof of an
independent verification.

```python
from nanite import ReceiptChain, verify_receipts

chain = ReceiptChain(swarm, key=key)
chain.append(agent_id="scout-1", status="success",
             evidence="3 sources cited", verifier="challenger-1",
             completed_at=500)
chain.append(agent_id="scribe-1", status="success",
             evidence="draft written", verifier="challenger-1",
             completed_at=600)
verify_receipts(swarm, [r.to_dict() for r in chain.receipts],
                key=key, require_signatures=True)
```

## Hardening

- Direct dataclass construction validates identically to `from_dict` —
  no unvalidated construction path.
- Hard ceilings on budgets, lifetimes, epochs, string/list lengths,
  pool size, and search nodes; validators never crash on hostile input
  (unhashable entries, wrong types, oversized values all report cleanly).
- Confusable-id folding: `scout-1`, `scout_1`, and `scout1` collide.
- Single-use nonces are unique per issuer, consumed only after a
  successful composition, and require a replay cache. Threads must share
  one cache instance; processes require an atomic shared implementation.
- `loads_json_strict()` rejects duplicate keys, oversized input, deep
  nesting, and non-finite constants.
- Constant-time signature/hash comparison; minimum 32-byte keys.

See `SECURITY.md` for the threat model and its explicit limits
(key custody, revocation distribution, distributed replay storage).

## Development

```sh
python3 -m unittest -v
python3 -O -m unittest -q  # optimized mode must pass too
python3 nanite.py          # demo composition
```

## License

MIT — see `LICENSE`.
