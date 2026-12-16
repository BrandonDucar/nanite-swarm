"""Nanite Swarm: disposable micro-agent manifests, signed mandates, composer.

Dependency-free Python 3.10+ (standard library only). Admission and
composition layer only: this library does not execute agents, issue real
credentials, or move money. It decides whether a proposed swarm is lawful
under a mandate, and emits receipt obligations that can later be verified
against a tamper-evident hash chain.

Security model (fail-closed everywhere):
- Manifests, mandates, and tasks validate identically whether built from
  dicts or constructed directly; there is no unvalidated construction path.
- Mandates are HMAC-SHA256 signed over a canonical encoding. ``compose``
  requires a valid signature by default; unsigned mandates are accepted
  only with an explicit ``allow_unsigned_mandate=True`` (development only).
- Irreversible authority scopes require per-scope approval recorded on the
  signed mandate (``approved_irreversible_scopes``), not a blanket flag.
- Single-use mandates require a replay cache; without one they refuse.
- All numeric fields, string lengths, list lengths, pool size, and search
  effort are hard-capped so hostile input cannot exhaust memory or CPU.
- Receipts form a SHA-256 hash chain bound to the swarm; optional HMAC
  signing per receipt. Tampering, omission, duplication, or reordering
  fails verification.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, MutableMapping, Optional, Sequence

__version__ = "1.0.0"

__all__ = [
    "AUTHORITY_SCOPES",
    "IRREVERSIBLE_SCOPES",
    "REQUIRED_RECEIPT_FIELDS",
    "RECEIPT_STATUSES",
    "MAX_TTL_SECONDS",
    "MAX_BUDGET_CENTS",
    "MAX_MANDATE_LIFETIME_SECONDS",
    "MAX_MANIFESTS",
    "MAX_SEARCH_NODES",
    "ManifestError",
    "MandateError",
    "CompositionError",
    "ReceiptError",
    "Manifest",
    "Mandate",
    "Task",
    "Swarm",
    "Receipt",
    "ReceiptChain",
    "ReplayCache",
    "validate_manifest",
    "validate_mandate",
    "sign_mandate",
    "verify_mandate_signature",
    "compose",
    "verify_receipts",
    "loads_json_strict",
    "__version__",
]

AUTHORITY_SCOPES = frozenset(
    {"read", "write", "message", "publish", "spend", "deploy", "admin"}
)
IRREVERSIBLE_SCOPES = frozenset({"message", "publish", "spend", "deploy", "admin"})
REQUIRED_RECEIPT_FIELDS = frozenset({"agent_id", "task_id", "status", "evidence"})
RECEIPT_STATUSES = frozenset({"success", "failure"})

MAX_TTL_SECONDS = 86_400                 # disposable: 24h hard ceiling
MAX_TASK_DURATION_SECONDS = MAX_TTL_SECONDS
MAX_MANDATE_LIFETIME_SECONDS = 7 * 86_400
MAX_BUDGET_CENTS = 10**12                # $10B ceiling; kills overflow games
MAX_EPOCH_SECONDS = 4_102_444_800        # 2100-01-01 UTC
MAX_MANIFESTS = 256
MAX_REQUIREMENTS = 64
MAX_TOOLS_PER_AGENT = 64
MAX_LIST_ITEMS = 128
MAX_SLUG_LENGTH = 64
MAX_NAME_LENGTH = 128
MAX_SEARCH_NODES = 200_000
MAX_JSON_BYTES = 1_048_576
MAX_EVIDENCE_BYTES = 65_536
MAX_EVIDENCE_DEPTH = 32
MAX_REPLAY_ENTRIES = 100_000
MIN_KEY_BYTES = 32

_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_FIELDS = {
    "id", "skill", "tools", "authority", "budget_cents",
    "ttl_seconds", "verifier", "receipt",
}
_MANDATE_FIELDS = {
    "id", "issuer", "audience", "scopes", "budget_cents",
    "issued_at", "expires_at", "approved_irreversible_scopes", "revoked",
    "proof_requirements", "nonce", "key_id", "single_use", "task_id",
    "signature",
}
# Fields covered by the signature: everything except the signature itself.
_MANDATE_SIGNED_FIELDS = _MANDATE_FIELDS - {"signature"}
_TASK_FIELDS = {
    "id", "required_skills", "required_tools", "allowed_tools",
    "budget_cents", "duration_seconds", "audience",
}
_RECEIPT_FIELDS = {
    "agent_id", "task_id", "status", "evidence", "verifier",
    "completed_at", "prev_hash", "hash", "signature",
}


class ManifestError(ValueError):
    """Manifest failed validation. Carries every violation found."""

    def __init__(self, errors: Sequence[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


class MandateError(ValueError):
    """Mandate is forged, expired, revoked, replayed, or malformed."""


class CompositionError(ValueError):
    """No lawful swarm exists for the task. Nothing is composed."""


class ReceiptError(ValueError):
    """Receipt chain is incomplete, tampered with, or unverifiable."""


# --------------------------------------------------------------------------
# Small validation helpers (never raise on hostile input)
# --------------------------------------------------------------------------

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_slug(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_SLUG_LENGTH
        and _SLUG.match(value) is not None
    )


def _canonical_id(value: str) -> str:
    """Confusable-folded id: 'scout-1', 'scout_1', 'scout1' collide."""
    return value.replace("-", "").replace("_", "")


def _is_name(value: Any) -> bool:
    """Issuer/audience style string: printable, trimmed, NFC, bounded."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_NAME_LENGTH
        and value == value.strip()
        and value == unicodedata.normalize("NFC", value)
        and all(ch.isprintable() for ch in value)
    )


def _snapshot(data: Any) -> Optional[dict]:
    if not isinstance(data, Mapping):
        return None
    try:
        return dict(data)
    except Exception:
        return None


def _field_errors(data: dict, allowed: set, required: set) -> list:
    errors = []
    keys = set(data)
    unknown = keys - allowed
    if unknown:
        errors.append(f"unknown fields: {sorted(map(repr, unknown))}")
    missing = required - keys
    if missing:
        errors.append(f"missing fields: {sorted(missing)}")
    return errors


def _slug_list(value: Any, name: str, errors: list, *, allow_empty: bool,
               max_items: int = MAX_LIST_ITEMS) -> None:
    if not isinstance(value, (list, tuple)):
        errors.append(f"{name} must be a list")
        return
    if len(value) > max_items:
        errors.append(f"{name} exceeds {max_items} items")
        return
    if not allow_empty and not value:
        errors.append(f"{name} must not be empty")
    seen: set = set()
    seen_canonical: set = set()
    for item in value:
        if not _is_slug(item):
            errors.append(f"{name} entry {item!r} is not a valid slug")
            continue
        if item in seen:
            errors.append(f"{name} entry {item!r} is duplicated")
        elif _canonical_id(item) in seen_canonical:
            errors.append(f"{name} entry {item!r} is confusable with another entry")
        seen.add(item)
        seen_canonical.add(_canonical_id(item))


def _scope_list(value: Any, name: str, errors: list, *,
                allow_empty: bool = False) -> None:
    if not isinstance(value, (list, tuple)):
        errors.append(f"{name} must be a list")
        return
    if len(value) > len(AUTHORITY_SCOPES):
        errors.append(f"{name} has too many scopes")
        return
    if not allow_empty and not value:
        errors.append(f"{name} must not be empty")
    seen: set = set()
    for scope in value:
        if not isinstance(scope, str) or scope not in AUTHORITY_SCOPES:
            errors.append(f"{name} scope {scope!r} is not recognized")
            continue
        if scope in seen:
            errors.append(f"{name} scope {scope!r} is duplicated")
        seen.add(scope)


def _budget_errors(value: Any, name: str = "budget_cents") -> list:
    if not _is_int(value) or value < 0:
        return [f"{name} must be a non-negative integer (cents)"]
    if value > MAX_BUDGET_CENTS:
        return [f"{name} exceeds ceiling {MAX_BUDGET_CENTS}"]
    return []


def _epoch_errors(value: Any, name: str) -> list:
    if not _is_int(value) or value < 0 or value > MAX_EPOCH_SECONDS:
        return [f"{name} must be epoch seconds in [0, {MAX_EPOCH_SECONDS}]"]
    return []


# --------------------------------------------------------------------------
# Canonical encoding + HMAC
# --------------------------------------------------------------------------

def _canonical_json(payload: Any) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")


def _key_bytes(key: Any) -> bytes:
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise MandateError("signing key must be str or bytes")
    if len(raw) < MIN_KEY_BYTES:
        raise MandateError(
            f"signing key too short: need at least {MIN_KEY_BYTES} bytes"
        )
    return raw


def _hmac_hex(key: Any, payload: Any) -> str:
    return hmac.new(_key_bytes(key), _canonical_json(payload),
                    hashlib.sha256).hexdigest()


def _resolve_key(key: Any, key_id: Optional[str]) -> Any:
    """Accept a single key or a {key_id: key} keyring for rotation."""
    if isinstance(key, Mapping):
        if key_id is None:
            raise MandateError("mandate has no key_id but a keyring was given")
        if key_id not in key:
            raise MandateError(f"unknown mandate key_id {key_id!r}")
        return key[key_id]
    return key


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------

def validate_manifest(data: Any) -> list:
    """Return schema violations (empty == valid). Never raises."""
    snap = _snapshot(data)
    if snap is None:
        return ["manifest must be an object"]
    errors = _field_errors(snap, _MANIFEST_FIELDS, _MANIFEST_FIELDS)
    if any("missing" in e for e in errors):
        return errors

    if not _is_slug(snap["id"]):
        errors.append("id must be a slug string")
    if not _is_slug(snap["skill"]):
        errors.append("skill must be a single slug string (one skill per agent)")
    _slug_list(snap["tools"], "tools", errors, allow_empty=True,
               max_items=MAX_TOOLS_PER_AGENT)
    _scope_list(snap["authority"], "authority", errors)
    errors += _budget_errors(snap["budget_cents"])

    ttl = snap["ttl_seconds"]
    if not _is_int(ttl) or ttl <= 0:
        errors.append("ttl_seconds must be a positive integer")
    elif ttl > MAX_TTL_SECONDS:
        errors.append(f"ttl_seconds exceeds disposable ceiling {MAX_TTL_SECONDS}")

    verifier = snap["verifier"]
    if not _is_slug(verifier):
        errors.append("verifier must be a slug string")
    elif _is_slug(snap["id"]) and (
        _canonical_id(verifier) == _canonical_id(snap["id"])
    ):
        errors.append("verifier must differ from id (executor never grades itself)")

    receipt = _snapshot(snap["receipt"])
    if receipt is None:
        errors.append("receipt must be an object with required_fields")
    else:
        errors += [f"receipt {e}" for e in _field_errors(
            receipt, {"required_fields"}, {"required_fields"})]
        fields = receipt.get("required_fields")
        _slug_list(fields, "receipt.required_fields", errors, allow_empty=False)
        if isinstance(fields, (list, tuple)):
            present = {f for f in fields if isinstance(f, str)}
            lacking = REQUIRED_RECEIPT_FIELDS - present
            if lacking:
                errors.append(f"receipt.required_fields missing {sorted(lacking)}")
    return errors


@dataclass(frozen=True)
class Manifest:
    id: str
    skill: str
    tools: frozenset
    authority: frozenset
    budget_cents: int
    ttl_seconds: int
    verifier: str
    receipt_fields: frozenset

    def __post_init__(self) -> None:
        # Direct construction gets exactly the same validation as from_dict.
        for name in ("tools", "authority", "receipt_fields"):
            value = getattr(self, name)
            if isinstance(value, (list, tuple, set, frozenset)):
                object.__setattr__(self, name, frozenset(value))
        errors = validate_manifest({
            "id": self.id, "skill": self.skill,
            "tools": sorted(self.tools) if isinstance(self.tools, frozenset) else self.tools,
            "authority": sorted(self.authority) if isinstance(self.authority, frozenset) else self.authority,
            "budget_cents": self.budget_cents,
            "ttl_seconds": self.ttl_seconds,
            "verifier": self.verifier,
            "receipt": {"required_fields":
                        sorted(self.receipt_fields)
                        if isinstance(self.receipt_fields, frozenset)
                        else self.receipt_fields},
        })
        if errors:
            raise ManifestError(errors)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Manifest":
        errors = validate_manifest(data)
        if errors:
            raise ManifestError(errors)
        return cls(
            id=data["id"], skill=data["skill"],
            tools=frozenset(data["tools"]),
            authority=frozenset(data["authority"]),
            budget_cents=data["budget_cents"],
            ttl_seconds=data["ttl_seconds"],
            verifier=data["verifier"],
            receipt_fields=frozenset(data["receipt"]["required_fields"]),
        )


# --------------------------------------------------------------------------
# Mandate (signed authority container)
# --------------------------------------------------------------------------

def validate_mandate(data: Any) -> list:
    """Return mandate violations (empty == well-formed). Never raises.

    Well-formed is not the same as authentic: authenticity is the HMAC
    signature, checked by :func:`verify_mandate_signature` / ``compose``.
    """
    snap = _snapshot(data)
    if snap is None:
        return ["mandate must be an object"]
    required = {"id", "issuer", "audience", "scopes",
                "budget_cents", "issued_at", "expires_at"}
    errors = _field_errors(snap, _MANDATE_FIELDS, required)
    if any("missing" in e for e in errors):
        return errors

    if not _is_slug(snap["id"]):
        errors.append("id must be a slug string")
    for name in ("issuer", "audience"):
        if not _is_name(snap[name]):
            errors.append(f"{name} must be a trimmed printable string "
                          f"(1-{MAX_NAME_LENGTH} chars)")
    _scope_list(snap["scopes"], "scopes", errors)
    errors += _budget_errors(snap["budget_cents"])
    errors += _epoch_errors(snap["issued_at"], "issued_at")
    errors += _epoch_errors(snap["expires_at"], "expires_at")
    if _is_int(snap.get("issued_at")) and _is_int(snap.get("expires_at")):
        if snap["expires_at"] <= snap["issued_at"]:
            errors.append("expires_at must be after issued_at")
        elif snap["expires_at"] - snap["issued_at"] > MAX_MANDATE_LIFETIME_SECONDS:
            errors.append(
                f"mandate lifetime exceeds {MAX_MANDATE_LIFETIME_SECONDS} seconds")

    if "approved_irreversible_scopes" in snap:
        _scope_list(snap["approved_irreversible_scopes"],
                    "approved_irreversible_scopes", errors, allow_empty=True)
        approved = snap["approved_irreversible_scopes"]
        if isinstance(approved, (list, tuple)):
            extra = {s for s in approved if isinstance(s, str)} - IRREVERSIBLE_SCOPES
            if extra:
                errors.append(
                    "approved_irreversible_scopes must be irreversible "
                    f"scopes only: {sorted(extra)}")
            scopes = snap["scopes"]
            if isinstance(scopes, (list, tuple)):
                outside = {s for s in approved if isinstance(s, str)} - {
                    s for s in scopes if isinstance(s, str)}
                if outside:
                    errors.append(
                        "approved_irreversible_scopes outside mandate "
                        f"scopes: {sorted(outside)}")
    for name in ("revoked", "single_use"):
        if name in snap and not isinstance(snap[name], bool):
            errors.append(f"{name} must be a boolean")
    if "proof_requirements" in snap:
        _slug_list(snap["proof_requirements"], "proof_requirements",
                   errors, allow_empty=True)
    if "nonce" in snap and not _is_slug(snap["nonce"]):
        errors.append("nonce must be a slug string")
    if "key_id" in snap and not _is_slug(snap["key_id"]):
        errors.append("key_id must be a slug string")
    if "task_id" in snap and snap["task_id"] is not None \
            and not _is_slug(snap["task_id"]):
        errors.append("task_id must be a slug string or null")
    if "signature" in snap and not (
        isinstance(snap["signature"], str) and _HEX64.match(snap["signature"])
    ):
        errors.append("signature must be 64 lowercase hex chars")
    if snap.get("single_use") and "nonce" not in snap:
        errors.append("single_use mandates require a nonce")
    return errors


def _mandate_payload(data: Mapping[str, Any]) -> dict:
    """Normalized signed payload: defaults filled, sets sorted."""
    return {
        "v": 1,
        "alg": "HS256",
        "id": data["id"],
        "issuer": data["issuer"],
        "audience": data["audience"],
        "scopes": sorted(data["scopes"]),
        "budget_cents": data["budget_cents"],
        "issued_at": data["issued_at"],
        "expires_at": data["expires_at"],
        "approved_irreversible_scopes": sorted(
            data.get("approved_irreversible_scopes", [])),
        "revoked": data.get("revoked", False),
        "proof_requirements": sorted(data.get("proof_requirements", [])),
        "nonce": data.get("nonce"),
        "key_id": data.get("key_id"),
        "single_use": data.get("single_use", False),
        "task_id": data.get("task_id"),
    }


def sign_mandate(data: Mapping[str, Any], key: Any, *,
                 key_id: Optional[str] = None,
                 nonce: Optional[str] = None) -> dict:
    """Return a copy of the mandate dict with an HMAC-SHA256 signature.

    Adds a random nonce unless one is supplied (nonce uniqueness is what
    makes single-use replay detection meaningful). The signing key must be
    at least 32 bytes; keep it in a secret store, never in the mandate.
    """
    snap = _snapshot(data)
    if snap is None:
        raise MandateError("mandate must be an object")
    snap = copy.deepcopy(snap)
    snap.pop("signature", None)
    if key_id is not None:
        snap["key_id"] = key_id
    if nonce is not None:
        snap["nonce"] = nonce
    elif "nonce" not in snap:
        snap["nonce"] = secrets.token_hex(16)
    errors = validate_mandate(snap)
    if errors:
        raise MandateError("; ".join(errors))
    snap["signature"] = _hmac_hex(key, _mandate_payload(snap))
    return snap


def verify_mandate_signature(data: Mapping[str, Any], key: Any) -> bool:
    """Constant-time signature check. False on any malformation."""
    snap = _snapshot(data)
    if snap is None or validate_mandate(snap):
        return False
    signature = snap.get("signature")
    if not isinstance(signature, str):
        return False
    try:
        resolved = _resolve_key(key, snap.get("key_id"))
        expected = _hmac_hex(resolved, _mandate_payload(snap))
    except MandateError:
        return False
    return hmac.compare_digest(expected, signature)


@dataclass(frozen=True)
class Mandate:
    id: str
    issuer: str
    audience: str
    scopes: frozenset
    budget_cents: int
    issued_at: int
    expires_at: int
    approved_irreversible_scopes: frozenset = frozenset()
    revoked: bool = False
    proof_requirements: frozenset = frozenset()
    nonce: Optional[str] = None
    key_id: Optional[str] = None
    single_use: bool = False
    task_id: Optional[str] = None
    signature: Optional[str] = None

    def __post_init__(self) -> None:
        for name in ("scopes", "approved_irreversible_scopes",
                     "proof_requirements"):
            value = getattr(self, name)
            if isinstance(value, (list, tuple, set, frozenset)):
                object.__setattr__(self, name, frozenset(value))
        errors = validate_mandate(self.to_dict())
        if errors:
            raise MandateError("; ".join(errors))

    def to_dict(self) -> dict:
        data = {
            "id": self.id, "issuer": self.issuer, "audience": self.audience,
            "scopes": sorted(self.scopes) if isinstance(self.scopes, frozenset) else self.scopes,
            "budget_cents": self.budget_cents,
            "issued_at": self.issued_at, "expires_at": self.expires_at,
            "approved_irreversible_scopes":
                sorted(self.approved_irreversible_scopes)
                if isinstance(self.approved_irreversible_scopes, frozenset)
                else self.approved_irreversible_scopes,
            "revoked": self.revoked,
            "proof_requirements":
                sorted(self.proof_requirements)
                if isinstance(self.proof_requirements, frozenset)
                else self.proof_requirements,
            "single_use": self.single_use,
        }
        if self.nonce is not None:
            data["nonce"] = self.nonce
        if self.key_id is not None:
            data["key_id"] = self.key_id
        if self.task_id is not None:
            data["task_id"] = self.task_id
        if self.signature is not None:
            data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, key: Any = None,
                  require_signature: bool = False) -> "Mandate":
        errors = validate_mandate(data)
        if errors:
            raise MandateError("; ".join(errors))
        if require_signature:
            if key is None:
                raise MandateError("require_signature needs a verification key")
            if not verify_mandate_signature(data, key):
                raise MandateError("mandate signature verification failed")
        elif key is not None and not verify_mandate_signature(data, key):
            raise MandateError("mandate signature verification failed")
        return cls(
            id=data["id"], issuer=data["issuer"], audience=data["audience"],
            scopes=frozenset(data["scopes"]),
            budget_cents=data["budget_cents"],
            issued_at=data["issued_at"], expires_at=data["expires_at"],
            approved_irreversible_scopes=frozenset(
                data.get("approved_irreversible_scopes", [])),
            revoked=data.get("revoked", False),
            proof_requirements=frozenset(data.get("proof_requirements", [])),
            nonce=data.get("nonce"), key_id=data.get("key_id"),
            single_use=data.get("single_use", False),
            task_id=data.get("task_id"), signature=data.get("signature"),
        )

    def check(self, *, audience: str, now: int) -> None:
        if not _is_int(now) or now < 0 or now > MAX_EPOCH_SECONDS:
            raise MandateError("now must be epoch seconds (integer)")
        if self.revoked:
            raise MandateError(f"mandate {self.id!r} is revoked")
        if now < self.issued_at:
            raise MandateError(f"mandate {self.id!r} is not yet valid")
        if now >= self.expires_at:
            raise MandateError(f"mandate {self.id!r} expired at {self.expires_at}")
        if audience != self.audience:
            raise MandateError(
                f"mandate {self.id!r} audience {self.audience!r} "
                f"!= task audience {audience!r}")


class ReplayCache:
    """In-memory single-use nonce registry with expiry pruning.

    For multi-process deployments back this interface with shared storage;
    ``consume`` must be atomic there (check-and-set), or replay protection
    is only as strong as the weakest replica.
    """

    def __init__(self, store: Optional[MutableMapping] = None):
        self._store: MutableMapping = {} if store is None else store
        self._lock = threading.Lock()

    def consume(self, mandate: Mandate, *, now: int) -> None:
        key = (mandate.issuer, mandate.nonce)
        with self._lock:
            # Prune expired entries so the cache cannot grow without bound.
            for stale in [k for k, exp in list(self._store.items()) if exp <= now]:
                del self._store[stale]
            if key in self._store:
                raise MandateError(
                    f"mandate {mandate.id!r} nonce already used (replay)")
            if len(self._store) >= MAX_REPLAY_ENTRIES:
                raise MandateError("replay cache full (fail-closed)")
            self._store[key] = mandate.expires_at


# --------------------------------------------------------------------------
# Task
# --------------------------------------------------------------------------

def _validate_task(data: Any) -> list:
    snap = _snapshot(data)
    if snap is None:
        return ["task must be an object"]
    required = {"id", "required_skills", "budget_cents",
                "duration_seconds", "audience"}
    errors = _field_errors(snap, _TASK_FIELDS, required)
    if any("missing" in e for e in errors):
        return errors
    if not _is_slug(snap["id"]):
        errors.append("id must be a slug string")
    _slug_list(snap["required_skills"], "required_skills", errors,
               allow_empty=False, max_items=MAX_REQUIREMENTS)
    if "required_tools" in snap:
        _slug_list(snap["required_tools"], "required_tools", errors,
                   allow_empty=True, max_items=MAX_REQUIREMENTS)
    if "allowed_tools" in snap and snap["allowed_tools"] is not None:
        _slug_list(snap["allowed_tools"], "allowed_tools", errors,
                   allow_empty=True)
        allowed = snap["allowed_tools"]
        required_tools = snap.get("required_tools", [])
        if isinstance(allowed, (list, tuple)) and isinstance(required_tools, (list, tuple)):
            outside = {t for t in required_tools if isinstance(t, str)} - {
                t for t in allowed if isinstance(t, str)}
            if outside:
                errors.append(
                    f"required_tools outside allowed_tools: {sorted(outside)}")
    errors += _budget_errors(snap["budget_cents"])
    duration = snap["duration_seconds"]
    if not _is_int(duration) or duration <= 0:
        errors.append("duration_seconds must be a positive integer")
    elif duration > MAX_TASK_DURATION_SECONDS:
        errors.append(
            f"duration_seconds exceeds ceiling {MAX_TASK_DURATION_SECONDS}")
    if not _is_name(snap["audience"]):
        errors.append("audience must be a trimmed printable string")
    return errors


@dataclass(frozen=True)
class Task:
    id: str
    required_skills: frozenset
    budget_cents: int
    duration_seconds: int
    audience: str
    required_tools: frozenset = frozenset()
    allowed_tools: Optional[frozenset] = None

    def __post_init__(self) -> None:
        for name in ("required_skills", "required_tools", "allowed_tools"):
            value = getattr(self, name)
            if isinstance(value, (list, tuple, set, frozenset)):
                object.__setattr__(self, name, frozenset(value))
        data = {
            "id": self.id,
            "required_skills": sorted(self.required_skills)
                if isinstance(self.required_skills, frozenset) else self.required_skills,
            "required_tools": sorted(self.required_tools)
                if isinstance(self.required_tools, frozenset) else self.required_tools,
            "budget_cents": self.budget_cents,
            "duration_seconds": self.duration_seconds,
            "audience": self.audience,
        }
        if self.allowed_tools is not None:
            data["allowed_tools"] = (
                sorted(self.allowed_tools)
                if isinstance(self.allowed_tools, frozenset) else self.allowed_tools)
        errors = _validate_task(data)
        if errors:
            raise CompositionError("; ".join(errors))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Task":
        errors = _validate_task(data)
        if errors:
            raise CompositionError("; ".join(errors))
        allowed = data.get("allowed_tools")
        return cls(
            id=data["id"],
            required_skills=frozenset(data["required_skills"]),
            budget_cents=data["budget_cents"],
            duration_seconds=data["duration_seconds"],
            audience=data["audience"],
            required_tools=frozenset(data.get("required_tools", [])),
            allowed_tools=None if allowed is None else frozenset(allowed),
        )


# --------------------------------------------------------------------------
# Swarm + receipts
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Swarm:
    task_id: str
    mandate_id: str
    agents: tuple
    total_budget_cents: int
    expires_at: int
    composed_at: int = 0

    def __post_init__(self) -> None:
        if not _is_slug(self.task_id) or not _is_slug(self.mandate_id):
            raise CompositionError("swarm ids must be slugs")
        if not isinstance(self.agents, tuple) or not self.agents or \
                not all(isinstance(a, Manifest) for a in self.agents):
            raise CompositionError("swarm agents must be a non-empty tuple of Manifest")
        ids = [a.id for a in self.agents]
        if len({_canonical_id(i) for i in ids}) != len(ids):
            raise CompositionError("swarm agent ids must be unique (confusable-folded)")
        if ids != sorted(ids):
            object.__setattr__(self, "agents",
                               tuple(sorted(self.agents, key=lambda a: a.id)))
        if self.total_budget_cents != sum(a.budget_cents for a in self.agents):
            raise CompositionError("swarm total_budget_cents != sum of agent budgets")
        if not _is_int(self.expires_at) or not _is_int(self.composed_at) \
                or self.expires_at <= self.composed_at:
            raise CompositionError("swarm expiry must be after composition time")

    @property
    def agent_ids(self) -> tuple:
        return tuple(a.id for a in self.agents)

    def genesis_hash(self) -> str:
        """Chain anchor binding task, mandate, roster, budget, window."""
        payload = {
            "task_id": self.task_id, "mandate_id": self.mandate_id,
            "agents": [{"id": a.id, "skill": a.skill, "verifier": a.verifier,
                        "budget_cents": a.budget_cents,
                        "tools": sorted(a.tools), "authority": sorted(a.authority),
                        "ttl_seconds": a.ttl_seconds,
                        "receipt_fields": sorted(a.receipt_fields)}
                       for a in self.agents],
            "total_budget_cents": self.total_budget_cents,
            "composed_at": self.composed_at, "expires_at": self.expires_at,
        }
        return hashlib.sha256(_canonical_json(payload)).hexdigest()

    def legacy_genesis_hash(self) -> str:
        """The v1.0.0 chain anchor: per-agent entries bound only id,
        skill, verifier and budget_cents. Chains persisted under
        v1.0.0 are anchored here; verify_receipts accepts either
        anchor (dual-mode) so persisted chains keep verifying. New
        chains are always anchored at genesis_hash()."""
        payload = {
            "task_id": self.task_id, "mandate_id": self.mandate_id,
            "agents": [{"id": a.id, "skill": a.skill, "verifier": a.verifier,
                        "budget_cents": a.budget_cents}
                       for a in self.agents],
            "total_budget_cents": self.total_budget_cents,
            "composed_at": self.composed_at, "expires_at": self.expires_at,
        }
        return hashlib.sha256(_canonical_json(payload)).hexdigest()

    def receipt_skeleton(self) -> dict:
        return {
            "task_id": self.task_id,
            "mandate_id": self.mandate_id,
            "total_budget_cents": self.total_budget_cents,
            "composed_at": self.composed_at,
            "expires_at": self.expires_at,
            "genesis_hash": self.genesis_hash(),
            "receipts": [
                {
                    "agent_id": a.id, "skill": a.skill,
                    "verifier": a.verifier,
                    "required_fields": sorted(a.receipt_fields),
                    "status": "pending",
                }
                for a in self.agents
            ],
        }


def _check_evidence_shape(value: Any, depth: int = 0) -> None:
    if depth > MAX_EVIDENCE_DEPTH:
        raise ReceiptError(f"evidence nested deeper than {MAX_EVIDENCE_DEPTH}")
    if isinstance(value, Mapping):
        if len(value) > MAX_LIST_ITEMS:
            raise ReceiptError("evidence object too large")
        for k, v in value.items():
            if not isinstance(k, str):
                raise ReceiptError("evidence object keys must be strings")
            _check_evidence_shape(v, depth + 1)
    elif isinstance(value, (list, tuple)):
        if len(value) > MAX_LIST_ITEMS:
            raise ReceiptError("evidence array too large")
        for item in value:
            _check_evidence_shape(item, depth + 1)
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ReceiptError("evidence numbers must be finite")
    elif not isinstance(value, (str, int, bool, type(None))):
        raise ReceiptError(f"evidence type {type(value).__name__} not allowed")


@dataclass(frozen=True)
class Receipt:
    agent_id: str
    task_id: str
    status: str
    evidence: Any
    verifier: str
    completed_at: int
    prev_hash: str
    hash: str
    signature: Optional[str] = None

    def __post_init__(self) -> None:
        # Caller mutation after construction must not rewrite history.
        object.__setattr__(self, "evidence", copy.deepcopy(self.evidence))

    def payload(self) -> dict:
        return {
            "agent_id": self.agent_id, "task_id": self.task_id,
            "status": self.status, "evidence": copy.deepcopy(self.evidence),
            "verifier": self.verifier, "completed_at": self.completed_at,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict:
        data = self.payload()
        data["hash"] = self.hash
        if self.signature is not None:
            data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Receipt":
        snap = _snapshot(data)
        if snap is None:
            raise ReceiptError("receipt must be an object")
        errors = _field_errors(snap, _RECEIPT_FIELDS,
                               _RECEIPT_FIELDS - {"signature"})
        if errors:
            raise ReceiptError("; ".join(errors))
        return cls(
            agent_id=snap["agent_id"], task_id=snap["task_id"],
            status=snap["status"], evidence=snap["evidence"],
            verifier=snap["verifier"], completed_at=snap["completed_at"],
            prev_hash=snap["prev_hash"], hash=snap["hash"],
            signature=snap.get("signature"),
        )


def _validate_receipt_fields(receipt: Receipt, swarm: Swarm,
                             *, legacy_window: bool = False) -> None:
    agent = next((a for a in swarm.agents if a.id == receipt.agent_id), None)
    if agent is None:
        raise ReceiptError(f"receipt from unknown agent {receipt.agent_id!r}")
    if receipt.task_id != swarm.task_id:
        raise ReceiptError("receipt task_id does not match swarm")
    if receipt.status not in RECEIPT_STATUSES:
        raise ReceiptError(f"receipt status {receipt.status!r} not recognized")
    if receipt.verifier != agent.verifier:
        raise ReceiptError(
            f"receipt verifier {receipt.verifier!r} != manifest verifier "
            f"{agent.verifier!r}")
    # v1.0.0 admitted a receipt landing exactly at expires_at
    # (inclusive bound); the current rule is exclusive. Legacy-mode
    # verification of a persisted v1 chain applies the rule the
    # chain was built under.
    if legacy_window:
        in_window = _is_int(receipt.completed_at) and (
            swarm.composed_at <= receipt.completed_at <= swarm.expires_at)
    else:
        in_window = _is_int(receipt.completed_at) and (
            swarm.composed_at <= receipt.completed_at < swarm.expires_at)
    if not in_window:
        raise ReceiptError("receipt completed_at outside swarm window")
    if receipt.evidence is None or receipt.evidence == "" or receipt.evidence == {}:
        raise ReceiptError("receipt evidence must be non-empty")
    _check_evidence_shape(receipt.evidence)
    try:
        encoded = _canonical_json(receipt.payload())
    except (TypeError, ValueError) as exc:
        raise ReceiptError(f"receipt evidence is not canonical JSON: {exc}") from exc
    if len(encoded) > MAX_EVIDENCE_BYTES:
        raise ReceiptError("receipt evidence too large")
    for name in ("prev_hash", "hash"):
        value = getattr(receipt, name)
        if not isinstance(value, str) or not _HEX64.match(value):
            raise ReceiptError(f"receipt {name} must be 64 lowercase hex chars")
    if receipt.signature is not None and not (
        isinstance(receipt.signature, str) and _HEX64.match(receipt.signature)
    ):
        raise ReceiptError("receipt signature must be 64 lowercase hex chars")
    # Extra promised fields must actually be present inside evidence dicts.
    extra = agent.receipt_fields - REQUIRED_RECEIPT_FIELDS
    if extra:
        if not isinstance(receipt.evidence, Mapping) or not extra <= set(receipt.evidence) \
                or any(receipt.evidence[f] in (None, "", {}, [])
                       for f in extra):
            raise ReceiptError(
                f"receipt evidence missing promised fields {sorted(extra)}")


class ReceiptChain:
    """Append-only hash chain of receipts for one swarm."""

    def __init__(self, swarm: Swarm, *, key: Any = None):
        if key is not None:
            try:
                _key_bytes(key)
            except MandateError as exc:
                raise ReceiptError(str(exc)) from exc
        self.swarm = swarm
        self._key = key
        self._receipts: list = []
        self._seen_agents: set = set()

    @property
    def receipts(self) -> tuple:
        return tuple(copy.deepcopy(self._receipts))

    @property
    def head_hash(self) -> str:
        return self._receipts[-1].hash if self._receipts else self.swarm.genesis_hash()

    def append(self, *, agent_id: str, status: str, evidence: Any,
               verifier: str, completed_at: int) -> Receipt:
        if agent_id in self._seen_agents:
            raise ReceiptError(f"duplicate receipt for agent {agent_id!r}")
        prev_hash = self.head_hash
        payload = {
            "agent_id": agent_id, "task_id": self.swarm.task_id,
            "status": status, "evidence": evidence, "verifier": verifier,
            "completed_at": completed_at, "prev_hash": prev_hash,
        }
        try:
            digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
        except (TypeError, ValueError) as exc:
            raise ReceiptError(f"evidence is not canonical JSON: {exc}") from exc
        signature = None
        if self._key is not None:
            signature = _hmac_hex(self._key, {**payload, "hash": digest})
        receipt = Receipt(
            agent_id=agent_id, task_id=self.swarm.task_id, status=status,
            evidence=evidence, verifier=verifier,
            completed_at=completed_at, prev_hash=prev_hash, hash=digest,
            signature=signature,
        )
        _validate_receipt_fields(receipt, self.swarm)
        self._receipts.append(receipt)
        self._seen_agents.add(agent_id)
        return copy.deepcopy(receipt)


def verify_receipts(swarm: Swarm, receipts: Iterable[Mapping[str, Any] | Receipt],
                    *, key: Any = None, require_signatures: bool = False) -> tuple:
    """Verify a complete receipt set against the swarm. Raises ReceiptError.

    Completeness is mandatory: exactly one receipt per agent, chain order
    intact from the swarm genesis hash, no extras, no duplicates.

    Dual-mode genesis: the chain anchor is whichever genesis the first
    receipt's prev_hash matches — the current genesis_hash() or the
    v1.0.0 legacy_genesis_hash() — and that single anchor pins the
    whole chain (no mixing). Legacy-anchored chains are also field-
    validated under the v1 window rule (inclusive expiry bound), so
    chains persisted under v1.0.0 keep verifying.
    """
    if isinstance(receipts, (str, bytes, Mapping)):
        raise ReceiptError("receipts must be an iterable of receipt objects")
    parsed: list = []
    for raw in receipts:
        if len(parsed) > len(swarm.agents):
            raise ReceiptError("more receipts than agents")
        parsed.append(raw if isinstance(raw, Receipt) else Receipt.from_dict(raw))
    if len(parsed) != len(swarm.agents):
        raise ReceiptError(
            f"expected {len(swarm.agents)} receipts, got {len(parsed)}")
    if {r.agent_id for r in parsed} != set(swarm.agent_ids):
        raise ReceiptError("receipt agents do not match swarm roster")
    legacy_anchor = swarm.legacy_genesis_hash()
    legacy_mode = hmac.compare_digest(parsed[0].prev_hash, legacy_anchor)
    prev_hash = legacy_anchor if legacy_mode else swarm.genesis_hash()
    for receipt in parsed:
        _validate_receipt_fields(receipt, swarm, legacy_window=legacy_mode)
        if receipt.prev_hash != prev_hash:
            raise ReceiptError("receipt chain broken (prev_hash mismatch)")
        digest = hashlib.sha256(_canonical_json(receipt.payload())).hexdigest()
        if not hmac.compare_digest(digest, receipt.hash):
            raise ReceiptError("receipt hash mismatch (tampered)")
        if require_signatures and receipt.signature is None:
            raise ReceiptError("receipt signature required but missing")
        if receipt.signature is not None:
            if key is None:
                raise ReceiptError("signed receipt but no verification key given")
            try:
                expected = _hmac_hex(key, {**receipt.payload(), "hash": receipt.hash})
            except MandateError as exc:
                raise ReceiptError(str(exc)) from exc
            if not hmac.compare_digest(expected, receipt.signature):
                raise ReceiptError("receipt signature verification failed")
        prev_hash = receipt.hash
    return tuple(parsed)


# --------------------------------------------------------------------------
# Composer
# --------------------------------------------------------------------------

def _eligible(agent: Manifest, task: Task, mandate: Mandate,
              budget_cap: int, reasons: dict) -> bool:
    if not agent.authority <= mandate.scopes:
        reasons[agent.id] = (
            f"authority {sorted(agent.authority - mandate.scopes)} "
            "outside mandate scopes")
        return False
    irreversible = agent.authority & IRREVERSIBLE_SCOPES
    unapproved = irreversible - mandate.approved_irreversible_scopes
    if unapproved:
        reasons[agent.id] = (
            f"irreversible scopes {sorted(unapproved)} lack per-scope "
            "mandate approval")
        return False
    if task.allowed_tools is not None and not agent.tools <= task.allowed_tools:
        reasons[agent.id] = (
            f"tools {sorted(agent.tools - task.allowed_tools)} "
            "outside task allowed_tools")
        return False
    if agent.ttl_seconds <= task.duration_seconds:
        reasons[agent.id] = "ttl_seconds must outlive task duration"
        return False
    if agent.budget_cents > budget_cap:
        reasons[agent.id] = "budget_cents alone exceeds budget cap"
        return False
    if mandate.proof_requirements and not (
        mandate.proof_requirements <= agent.receipt_fields
    ):
        reasons[agent.id] = (
            "receipt schema lacks mandate proof requirements "
            f"{sorted(mandate.proof_requirements - agent.receipt_fields)}")
        return False
    return True


def _minimum_cover(candidates: Sequence[Manifest], task: Task,
                   budget_cap: int, *, max_nodes: int) -> Optional[tuple]:
    """Exact minimum set cover; node-capped so hostile pools cannot hang us."""
    needs = {("skill", s) for s in task.required_skills}
    needs |= {("tool", t) for t in task.required_tools}
    if len(needs) > MAX_REQUIREMENTS * 2:
        raise CompositionError("task requirements exceed composer ceiling")

    def covers(agent: Manifest) -> frozenset:
        got = {("skill", agent.skill)}
        got |= {("tool", t) for t in agent.tools}
        return frozenset(got & needs)

    useful = [(a, covers(a)) for a in candidates]
    useful = [(a, c) for a, c in useful if c]
    by_need: dict = {need: [(a, c) for a, c in useful if need in c]
                     for need in needs}
    if any(not covering for covering in by_need.values()):
        return None

    best: dict = {"key": None, "agents": None}
    nodes = [0]

    def search(chosen: tuple, chosen_ids: frozenset,
               covered: frozenset, spent: int) -> None:
        nodes[0] += 1
        if nodes[0] > max_nodes:
            raise CompositionError(
                "composer search budget exhausted; pool too adversarial "
                "for exact cover (fail-closed)")
        if covered >= needs:
            # Verifier independence across the whole swarm: nobody in the
            # swarm may be graded by another swarm member.
            if any(_canonical_id(a.verifier) in
                   {_canonical_id(i) for i in chosen_ids} for a in chosen):
                return
            key = (len(chosen), spent, tuple(sorted(chosen_ids)))
            if best["key"] is None or key < best["key"]:
                best["key"], best["agents"] = key, chosen
            return
        if best["key"] is not None and len(chosen) + 1 > best["key"][0]:
            return
        uncovered = needs - covered
        # Branch on the uncovered need with fewest remaining covering agents.
        branch = min(
            ([(a, c) for a, c in by_need[need] if a.id not in chosen_ids]
             for need in uncovered),
            key=len,
        )
        if not branch:
            return
        for agent, agent_covers in branch:
            if spent + agent.budget_cents > budget_cap:
                continue
            search(chosen + (agent,), chosen_ids | {agent.id},
                   covered | agent_covers, spent + agent.budget_cents)

    search((), frozenset(), frozenset(), 0)
    if best["agents"] is None:
        return None
    return tuple(sorted(best["agents"], key=lambda a: a.id))


def compose(task: Task, manifests: Iterable[Mapping[str, Any] | Manifest],
            mandate: Mandate, *, now: int, mandate_key: Any = None,
            allow_unsigned_mandate: bool = False,
            replay_cache: Optional[ReplayCache] = None,
            max_search_nodes: int = MAX_SEARCH_NODES) -> Swarm:
    """Assemble the minimum lawful swarm, or raise. Fail-closed.

    By default the mandate must carry a valid HMAC signature verifiable
    with ``mandate_key`` (a key or {key_id: key} keyring). Unsigned
    mandates require the explicit development-only opt-in.
    """
    if not isinstance(task, Task):
        raise CompositionError("task must be a Task")
    if not isinstance(mandate, Mandate):
        raise MandateError("mandate must be a Mandate")
    if not _is_int(max_search_nodes) or not (1 <= max_search_nodes <= MAX_SEARCH_NODES):
        raise CompositionError(
            f"max_search_nodes must be in [1, {MAX_SEARCH_NODES}]")

    if mandate.signature is None:
        if not allow_unsigned_mandate:
            raise MandateError(
                "unsigned mandate refused; sign it with sign_mandate() "
                "(allow_unsigned_mandate=True is development-only)")
    else:
        if mandate_key is None:
            raise MandateError("signed mandate requires mandate_key to verify")
        if not verify_mandate_signature(mandate.to_dict(), mandate_key):
            raise MandateError("mandate signature verification failed")

    mandate.check(audience=task.audience, now=now)
    if mandate.task_id is not None and mandate.task_id != task.id:
        raise MandateError(
            f"mandate bound to task {mandate.task_id!r}, not {task.id!r}")
    if now + task.duration_seconds >= mandate.expires_at:
        raise MandateError(
            f"mandate {mandate.id!r} must outlive task {task.id!r} "
            "completion (strictly)")

    if mandate.single_use and replay_cache is None:
        raise MandateError(
            "single-use mandate requires a replay_cache (fail-closed)")

    if isinstance(manifests, (str, bytes, Mapping)):
        raise CompositionError("manifests must be an iterable of manifests")
    agents: list = []
    seen_canonical: dict = {}
    for raw in manifests:
        if len(agents) >= MAX_MANIFESTS:
            raise CompositionError(
                f"manifest pool exceeds {MAX_MANIFESTS} (DoS ceiling)")
        agent = raw if isinstance(raw, Manifest) else Manifest.from_dict(raw)
        canonical = _canonical_id(agent.id)
        if canonical in seen_canonical:
            raise CompositionError(
                f"duplicate/confusable manifest id {agent.id!r} "
                f"(collides with {seen_canonical[canonical]!r})")
        seen_canonical[canonical] = agent.id
        agents.append(agent)

    budget_cap = min(task.budget_cents, mandate.budget_cents)
    reasons: dict = {}
    eligible = [a for a in agents
                if _eligible(a, task, mandate, budget_cap, reasons)]
    chosen = _minimum_cover(eligible, task, budget_cap,
                            max_nodes=max_search_nodes)
    if chosen is None:
        detail = "; ".join(f"{k}: {v}" for k, v in sorted(reasons.items()))
        raise CompositionError(
            f"no lawful swarm covers task {task.id!r} within "
            f"budget_cap={budget_cap} cents"
            + (f"; excluded agents — {detail}" if detail else ""))

    total = sum(a.budget_cents for a in chosen)
    # Explicit re-verification (asserts vanish under `python -O`).
    if total > budget_cap:
        raise CompositionError("internal: assembled swarm exceeds budget cap")
    for agent in chosen:
        if not agent.authority <= mandate.scopes:
            raise CompositionError("internal: authority fence violated")
        if agent.ttl_seconds <= task.duration_seconds:
            raise CompositionError("internal: ttl fence violated")

    if mandate.single_use:
        # Consume last: a failed composition must not burn the nonce, and
        # the atomic check-and-set still lets exactly one racer win.
        replay_cache.consume(mandate, now=now)
    return Swarm(
        task_id=task.id, mandate_id=mandate.id, agents=chosen,
        total_budget_cents=total,
        expires_at=min(mandate.expires_at,
                       now + min(a.ttl_seconds for a in chosen)),
        composed_at=now,
    )


# --------------------------------------------------------------------------
# Strict JSON loading (duplicate keys, size cap)
# --------------------------------------------------------------------------

def loads_json_strict(text: str | bytes) -> Any:
    """json.loads that rejects duplicate object keys and oversized input."""
    if isinstance(text, str):
        raw = text.encode("utf-8")
    elif isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
    else:
        raise ValueError("input must be str or bytes")
    if len(raw) > MAX_JSON_BYTES:
        raise ValueError(f"JSON input exceeds {MAX_JSON_BYTES} bytes")

    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    # Pre-scan nesting depth (outside strings) so deeply nested input is
    # rejected deterministically on every Python build.
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        ch = chr(byte)
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > 100:
                raise ValueError("JSON nested too deeply")
        elif ch in "]}":
            depth -= 1

    def reject_constant(name):
        raise ValueError(f"non-finite JSON constant {name!r} not allowed")

    try:
        return json.loads(raw, object_pairs_hook=no_duplicates,
                          parse_constant=reject_constant)
    except RecursionError as exc:
        raise ValueError("JSON nested too deeply") from exc


if __name__ == "__main__":  # pragma: no cover - demo
    demo_key = secrets.token_bytes(32)  # ephemeral; real keys live in a vault
    demo_manifests = [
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
    demo_task = Task.from_dict({
        "id": "brief-1", "required_skills": ["research", "draft"],
        "budget_cents": 200, "duration_seconds": 1800,
        "audience": "example-internal",
    })
    demo_mandate = Mandate.from_dict(sign_mandate({
        "id": "mandate-1", "issuer": "example-issuer",
        "audience": "example-internal",
        "scopes": ["read", "write"], "budget_cents": 500,
        "issued_at": 0, "expires_at": 10_000,
    }, demo_key), key=demo_key, require_signature=True)
    print(json.dumps(
        compose(demo_task, demo_manifests, demo_mandate, now=100,
                mandate_key=demo_key).receipt_skeleton(), indent=2))
