"""Tests for nanite.py — run: python3 -m unittest -v"""

import copy
import unittest

from nanite import (
    CompositionError,
    Mandate,
    MandateError,
    Manifest,
    ManifestError,
    Task,
    sign_mandate,
    validate_manifest,
    validate_mandate,
)
from nanite import compose as _compose

KEY = b"test-signing-key-at-least-32-bytes!!"


def compose(task, manifests, mandate, **kw):
    kw.setdefault("mandate_key", KEY)
    return _compose(task, manifests, mandate, **kw)

RECEIPT = {"required_fields": ["agent_id", "task_id", "status", "evidence"]}


def manifest(agent_id="scout-1", skill="research", tools=("web-search",),
             authority=("read",), budget=50, ttl=3600,
             verifier="challenger-1", receipt=None):
    return {
        "id": agent_id, "skill": skill, "tools": list(tools),
        "authority": list(authority), "budget_cents": budget,
        "ttl_seconds": ttl, "verifier": verifier,
        "receipt": copy.deepcopy(receipt or RECEIPT),
    }


def mandate(scopes=("read", "write"), budget=500, issued=0, expires=10_000,
            audience="example-internal", **extra):
    data = {
        "id": "mandate-1", "issuer": "example-issuer", "audience": audience,
        "scopes": list(scopes), "budget_cents": budget,
        "issued_at": issued, "expires_at": expires,
    }
    data.update(extra)
    return Mandate.from_dict(sign_mandate(data, KEY), key=KEY,
                             require_signature=True)


def task(skills=("research",), budget=200, duration=1800, **extra):
    data = {
        "id": "task-1", "required_skills": list(skills),
        "budget_cents": budget, "duration_seconds": duration,
        "audience": "example-internal",
    }
    data.update(extra)
    return Task.from_dict(data)


class ManifestValidation(unittest.TestCase):
    def test_valid_manifest(self):
        self.assertEqual(validate_manifest(manifest()), [])
        agent = Manifest.from_dict(manifest())
        self.assertEqual(agent.skill, "research")
        self.assertEqual(agent.tools, frozenset({"web-search"}))

    def test_unknown_and_missing_fields_reject(self):
        bad = manifest()
        bad["root_access"] = True
        self.assertTrue(any("unknown" in e for e in validate_manifest(bad)))
        del bad["root_access"], bad["verifier"]
        self.assertTrue(any("missing" in e for e in validate_manifest(bad)))

    def test_one_skill_only(self):
        self.assertTrue(validate_manifest(manifest(skill=["a", "b"])))
        self.assertTrue(validate_manifest(manifest(skill="Not A Slug")))

    def test_authority_must_be_known_scopes(self):
        self.assertTrue(validate_manifest(manifest(authority=("god-mode",))))
        self.assertTrue(validate_manifest(manifest(authority=())))

    def test_budget_and_ttl_bounds(self):
        self.assertTrue(validate_manifest(manifest(budget=-1)))
        self.assertTrue(validate_manifest(manifest(budget=True)))  # bool != int
        self.assertTrue(validate_manifest(manifest(budget=1.5)))
        self.assertTrue(validate_manifest(manifest(ttl=0)))
        self.assertTrue(validate_manifest(manifest(ttl=86_401)))  # ceiling

    def test_verifier_must_be_independent(self):
        errors = validate_manifest(manifest(verifier="scout-1"))
        self.assertTrue(any("grades itself" in e for e in errors))

    def test_receipt_schema_mandatory_fields(self):
        bad = manifest(receipt={"required_fields": ["status"]})
        errors = validate_manifest(bad)
        self.assertTrue(any("receipt" in e for e in errors))
        with self.assertRaises(ManifestError):
            Manifest.from_dict(bad)

    def test_duplicate_tools_reject(self):
        self.assertTrue(validate_manifest(
            manifest(tools=("web-search", "web-search"))))


class MandateValidation(unittest.TestCase):
    def test_valid_mandate(self):
        self.assertEqual(validate_mandate({
            "id": "m", "issuer": "example-issuer", "audience": "x",
            "scopes": ["read"], "budget_cents": 1,
            "issued_at": 0, "expires_at": 10}), [])

    def test_expiry_must_follow_issue(self):
        with self.assertRaises(MandateError):
            mandate(issued=100, expires=100)

    def test_unknown_scope_rejects(self):
        with self.assertRaises(MandateError):
            mandate(scopes=("read", "teleport"))


class Composer(unittest.TestCase):
    def test_minimum_swarm_prefers_fewest_then_cheapest(self):
        manifests = [
            manifest("a-research", budget=90),
            manifest("b-research", budget=40),   # cheaper, same skill
            manifest("c-draft", skill="draft", tools=("docs",),
                     authority=("read", "write"), budget=80),
            manifest("d-draft", skill="draft", tools=("docs",),
                     authority=("read", "write"), budget=120),
        ]
        swarm = compose(task(skills=("research", "draft")), manifests,
                        mandate(), now=100)
        self.assertEqual(swarm.agent_ids, ("b-research", "c-draft"))
        self.assertEqual(swarm.total_budget_cents, 120)
        self.assertEqual(swarm.expires_at, 100 + 3600)

    def test_tool_coverage_can_reduce_swarm_size(self):
        # One agent covers research + both required tools; a second agent
        # would be needed if tools were ignored, so minimum is 1... but
        # draft skill still forces a second agent. Verify tools count.
        manifests = [
            manifest("multi", tools=("web-search", "docs"), budget=70),
            manifest("plain", tools=("web-search",), budget=10),
            manifest("scribe", skill="draft", tools=("docs",),
                     authority=("read", "write"), budget=80),
        ]
        swarm = compose(
            task(skills=("research", "draft"),
                 required_tools=["web-search", "docs"]),
            manifests, mandate(), now=100)
        # plain+scribe covers skills and tools for 90 < multi+scribe 150.
        self.assertEqual(swarm.agent_ids, ("plain", "scribe"))

    def test_uncoverable_skill_fails_closed(self):
        with self.assertRaises(CompositionError):
            compose(task(skills=("research", "teleport")), [manifest()],
                    mandate(), now=100)

    def test_authority_outside_mandate_excluded(self):
        rogue = manifest("rogue", authority=("read", "admin"))
        with self.assertRaises(CompositionError) as ctx:
            compose(task(), [rogue], mandate(), now=100)
        self.assertIn("outside mandate", str(ctx.exception))

    def test_irreversible_scope_needs_approval(self):
        publisher = manifest("pub-1", skill="publish-post",
                             authority=("read", "publish"))
        m = mandate(scopes=("read", "publish"))  # scope present, no approval
        with self.assertRaises(CompositionError) as ctx:
            compose(task(skills=("publish-post",)), [publisher], m, now=100)
        self.assertIn("lack per-scope", str(ctx.exception))
        # With approval recorded, the same swarm composes.
        m2 = mandate(scopes=("read", "publish"),
                approved_irreversible_scopes=["publish"])
        swarm = compose(task(skills=("publish-post",)), [publisher], m2,
                        now=100)
        self.assertEqual(swarm.agent_ids, ("pub-1",))

    def test_budget_cap_is_min_of_task_and_mandate(self):
        pricey = manifest(budget=300)
        with self.assertRaises(CompositionError):  # task cap 200
            compose(task(budget=200), [pricey], mandate(budget=500), now=100)
        with self.assertRaises(CompositionError):  # mandate cap 100
            compose(task(budget=500), [pricey], mandate(budget=100), now=100)

    def test_combined_budget_enforced_not_just_per_agent(self):
        manifests = [
            manifest("r", budget=150),
            manifest("d", skill="draft", tools=("docs",),
                     authority=("read", "write"), budget=150),
        ]
        with self.assertRaises(CompositionError):  # 150+150 > 200
            compose(task(skills=("research", "draft"), budget=200),
                    manifests, mandate(), now=100)

    def test_expired_revoked_wrong_audience_mandates(self):
        with self.assertRaises(MandateError):
            compose(task(), [manifest()], mandate(expires=50), now=100)
        with self.assertRaises(MandateError):
            compose(task(), [manifest()], mandate(revoked=True), now=100)
        with self.assertRaises(MandateError):
            compose(task(), [manifest()],
                    mandate(audience="someone-else"), now=100)
        with self.assertRaises(MandateError):  # not yet valid
            compose(task(), [manifest()], mandate(issued=500), now=100)

    def test_mandate_must_outlive_task(self):
        # Mandate live at start (now=100) but dies before task ends.
        with self.assertRaises(MandateError):
            compose(task(duration=1800), [manifest()],
                    mandate(expires=1000), now=100)

    def test_ttl_shorter_than_task_excluded(self):
        short = manifest(ttl=60)
        with self.assertRaises(CompositionError) as ctx:
            compose(task(duration=1800), [short], mandate(), now=100)
        self.assertIn("ttl", str(ctx.exception))

    def test_allowed_tools_fence(self):
        agent = manifest(tools=("web-search", "shell"))
        with self.assertRaises(CompositionError) as ctx:
            compose(task(allowed_tools=["web-search"]), [agent],
                    mandate(), now=100)
        self.assertIn("allowed_tools", str(ctx.exception))

    def test_proof_requirements_must_be_in_receipt_schema(self):
        m = mandate(proof_requirements=["evidence", "screenshot"])
        with self.assertRaises(CompositionError) as ctx:
            compose(task(), [manifest()], m, now=100)
        self.assertIn("proof requirements", str(ctx.exception))
        rich = manifest(receipt={"required_fields": [
            "agent_id", "task_id", "status", "evidence", "screenshot"]})
        swarm = compose(task(), [rich], m, now=100)
        self.assertEqual(swarm.agent_ids, ("scout-1",))

    def test_duplicate_manifest_ids_reject(self):
        with self.assertRaises(CompositionError):
            compose(task(), [manifest(), manifest()], mandate(), now=100)

    def test_invalid_manifest_in_pool_rejects_whole_compose(self):
        with self.assertRaises(ManifestError):
            compose(task(), [manifest(), manifest("bad", budget=-5)],
                    mandate(), now=100)

    def test_receipt_skeleton_lists_obligations(self):
        swarm = compose(task(), [manifest()], mandate(), now=100)
        skeleton = swarm.receipt_skeleton()
        self.assertEqual(skeleton["task_id"], "task-1")
        self.assertEqual(skeleton["receipts"][0]["agent_id"], "scout-1")
        self.assertEqual(skeleton["receipts"][0]["status"], "pending")
        self.assertIn("evidence",
                      skeleton["receipts"][0]["required_fields"])


if __name__ == "__main__":
    unittest.main()
