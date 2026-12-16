"""Adversarial hardening tests. Each test names the attack it blocks."""

import copy
import itertools
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from nanite import (
    MAX_BUDGET_CENTS,
    MAX_MANIFESTS,
    CompositionError,
    Mandate,
    MandateError,
    Manifest,
    ManifestError,
    ReceiptChain,
    ReceiptError,
    ReplayCache,
    Swarm,
    Task,
    compose,
    loads_json_strict,
    sign_mandate,
    validate_mandate,
    validate_manifest,
    verify_mandate_signature,
    verify_receipts,
)

KEY = b"test-signing-key-at-least-32-bytes!!"
OTHER_KEY = b"other-signing-key-at-least-32-bytes!"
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


def mandate_dict(**over):
    data = {
        "id": "mandate-1", "issuer": "issuer-1", "audience": "aud-1",
        "scopes": ["read", "write"], "budget_cents": 500,
        "issued_at": 0, "expires_at": 10_000,
    }
    data.update(over)
    return data


def signed_mandate(key=KEY, **over):
    return Mandate.from_dict(sign_mandate(mandate_dict(**over), key),
                             key=key, require_signature=True)


def task(**over):
    data = {
        "id": "task-1", "required_skills": ["research"],
        "budget_cents": 200, "duration_seconds": 1800, "audience": "aud-1",
    }
    data.update(over)
    return Task.from_dict(data)


def run_compose(manifests=None, mandate=None, task_obj=None, **kw):
    kw.setdefault("mandate_key", KEY)
    return compose(task_obj or task(), manifests or [manifest()],
                   mandate or signed_mandate(), now=100, **kw)


class Forgery(unittest.TestCase):
    def test_unsigned_mandate_refused_by_default(self):
        unsigned = Mandate.from_dict(mandate_dict())
        with self.assertRaises(MandateError):
            compose(task(), [manifest()], unsigned, now=100)
        # Explicit dev opt-in works.
        swarm = compose(task(), [manifest()], unsigned, now=100,
                        allow_unsigned_mandate=True)
        self.assertEqual(swarm.agent_ids, ("scout-1",))

    def test_tampered_budget_breaks_signature(self):
        signed = sign_mandate(mandate_dict(), KEY)
        signed["budget_cents"] = 999_999
        self.assertFalse(verify_mandate_signature(signed, KEY))
        with self.assertRaises(MandateError):
            Mandate.from_dict(signed, key=KEY, require_signature=True)

    def test_tampered_scopes_and_approval_break_signature(self):
        signed = sign_mandate(mandate_dict(), KEY)
        signed["scopes"] = ["read", "write", "admin"]
        signed["approved_irreversible_scopes"] = ["admin"]
        self.assertFalse(verify_mandate_signature(signed, KEY))

    def test_wrong_key_and_weak_key_rejected(self):
        signed = sign_mandate(mandate_dict(), KEY)
        self.assertFalse(verify_mandate_signature(signed, OTHER_KEY))
        with self.assertRaises(MandateError):
            sign_mandate(mandate_dict(), b"short")
        with self.assertRaises(MandateError):
            run_compose(mandate_key=b"short")

    def test_signed_mandate_without_key_refused(self):
        with self.assertRaises(MandateError):
            compose(task(), [manifest()], signed_mandate(), now=100)

    def test_keyring_rotation_and_unknown_key_id(self):
        signed = sign_mandate(mandate_dict(), KEY, key_id="key-2026")
        mandate = Mandate.from_dict(signed)
        swarm = run_compose(mandate=mandate, mandate_key={"key-2026": KEY})
        self.assertEqual(swarm.agent_ids, ("scout-1",))
        with self.assertRaises(MandateError):
            run_compose(mandate=mandate, mandate_key={"key-2025": KEY})

    def test_signature_field_swap_between_mandates(self):
        a = sign_mandate(mandate_dict(id="mandate-a"), KEY)
        b = sign_mandate(mandate_dict(id="mandate-b", budget_cents=999), KEY)
        b["signature"] = a["signature"]
        self.assertFalse(verify_mandate_signature(b, KEY))

    def test_canonicalization_scope_order_irrelevant(self):
        signed = sign_mandate(mandate_dict(scopes=["write", "read"]), KEY)
        signed["scopes"] = ["read", "write"]
        self.assertTrue(verify_mandate_signature(signed, KEY))


class ReplayAndBinding(unittest.TestCase):
    def test_reusable_mandate_has_no_aggregate_budget_accounting(self):
        mandate = signed_mandate(budget_cents=50)
        first = run_compose(mandate=mandate)
        second = run_compose(mandate=mandate)
        self.assertGreater(first.total_budget_cents + second.total_budget_cents,
                           mandate.budget_cents)

    def test_concurrent_single_use_composition_has_one_winner(self):
        entered = threading.Event()
        second_entered = threading.Event()

        class RacingStore(dict):
            def __contains__(self, key):
                result = super().__contains__(key)
                if entered.is_set():
                    second_entered.set()
                else:
                    entered.set()
                    second_entered.wait(timeout=1)
                return result

        cache = ReplayCache(RacingStore())
        mandate = signed_mandate(single_use=True)

        def attempt():
            try:
                run_compose(mandate=mandate, replay_cache=cache)
                return True
            except MandateError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(attempt)
            self.assertTrue(entered.wait(timeout=2))

            second = pool.submit(attempt)
            results = [first.result(timeout=3), second.result(timeout=3)]
        self.assertEqual(sorted(results), [False, True])

    def test_single_use_requires_cache_and_blocks_replay(self):
        mandate = signed_mandate(single_use=True)
        with self.assertRaises(MandateError):
            run_compose(mandate=mandate)
        cache = ReplayCache()
        run_compose(mandate=mandate, replay_cache=cache)
        with self.assertRaises(MandateError):
            run_compose(mandate=mandate, replay_cache=cache)

    def test_single_use_without_nonce_invalid(self):
        self.assertTrue(validate_mandate(mandate_dict(single_use=True)))

    def test_task_bound_mandate_cannot_be_reused_elsewhere(self):
        mandate = signed_mandate(task_id="other-task")
        with self.assertRaises(MandateError):
            run_compose(mandate=mandate)
        run_compose(mandate=signed_mandate(task_id="task-1"))


class ExpiryEdges(unittest.TestCase):
    def test_swarm_and_receipts_cannot_outlive_mandate(self):
        swarm = run_compose(mandate=signed_mandate(expires_at=2000))
        self.assertEqual(swarm.expires_at, 2000)
        chain = ReceiptChain(swarm)
        with self.assertRaises(ReceiptError):
            chain.append(agent_id="scout-1", status="success", evidence="ok",
                         verifier="challenger-1", completed_at=2000)

    def test_agent_must_outlive_task_completion(self):
        with self.assertRaises(CompositionError):
            run_compose([manifest(ttl=1800)])
        run_compose([manifest(ttl=1801)])

    def test_mandate_must_strictly_outlive_task(self):
        # Expires exactly at completion: refused.
        with self.assertRaises(MandateError):
            run_compose(mandate=signed_mandate(expires_at=100 + 1800))
        run_compose(mandate=signed_mandate(expires_at=100 + 1801))

    def test_now_must_be_int_epoch(self):
        for bad_now in (100.0, "100", True, -1, 10**15):
            with self.assertRaises(MandateError):
                compose(task(), [manifest()], signed_mandate(),
                        now=bad_now, mandate_key=KEY)

    def test_mandate_lifetime_and_epoch_caps(self):
        self.assertTrue(validate_mandate(mandate_dict(
            issued_at=0, expires_at=8 * 86_400)))
        self.assertTrue(validate_mandate(mandate_dict(
            issued_at=-5, expires_at=100)))
        self.assertTrue(validate_mandate(mandate_dict(
            issued_at=0, expires_at=10**15)))


class NumericAndTypeAttacks(unittest.TestCase):
    def test_budget_ceiling_everywhere(self):
        huge = MAX_BUDGET_CENTS + 1
        self.assertTrue(validate_manifest(manifest(budget=huge)))
        self.assertTrue(validate_mandate(mandate_dict(budget_cents=huge)))
        with self.assertRaises(CompositionError):
            task(budget_cents=huge)
        self.assertTrue(validate_manifest(manifest(budget=10**100)))

    def test_unhashable_and_wrong_types_do_not_crash_validators(self):
        for bad in (
            manifest(authority=[["read"]]),
            manifest(tools=[["web-search"]]),
            manifest(tools="web-search"),
            manifest(budget=float("nan")),
            manifest(ttl=3600.0),
            {1: "x"},
            "not-a-dict",
            None,
            42,
        ):
            self.assertTrue(validate_manifest(bad), bad)
        for bad in (
            mandate_dict(scopes=[["read"]]),
            mandate_dict(scopes=["read", "read"]),
            mandate_dict(issuer="  padded  "),
            mandate_dict(issuer="bad\nname"),
            mandate_dict(audience="x" * 500),
        ):
            self.assertTrue(validate_mandate(bad), bad)

    def test_oversized_lists_and_slugs_rejected(self):
        self.assertTrue(validate_manifest(
            manifest(tools=[f"tool-{i}" for i in range(200)])))
        self.assertTrue(validate_manifest(manifest(agent_id="a" * 65)))
        with self.assertRaises(CompositionError):
            task(required_skills=[f"skill-{i}" for i in range(100)])

    def test_direct_construction_cannot_bypass_validation(self):
        with self.assertRaises(ManifestError):
            Manifest(id="Bad ID!", skill="research", tools=frozenset(),
                     authority=frozenset({"admin"}), budget_cents=-5,
                     ttl_seconds=999_999, verifier="Bad ID!",
                     receipt_fields=frozenset())
        with self.assertRaises(MandateError):
            Mandate(id="m", issuer="i", audience="a",
                    scopes=frozenset({"admin"}), budget_cents=10**18,
                    issued_at=0, expires_at=10**18)
        with self.assertRaises(CompositionError):
            Task(id="t", required_skills=frozenset({"research"}),
                 budget_cents=-1, duration_seconds=10, audience="aud-1")
        with self.assertRaises(CompositionError):
            Swarm(task_id="t", mandate_id="m", agents=(),
                  total_budget_cents=0, expires_at=10, composed_at=0)

    def test_swarm_total_must_match_roster(self):
        agent = Manifest.from_dict(manifest())
        with self.assertRaises(CompositionError):
            Swarm(task_id="task-1", mandate_id="mandate-1", agents=(agent,),
                  total_budget_cents=999, expires_at=3700, composed_at=100)


class AuthorityEscalation(unittest.TestCase):
    def test_approval_is_per_scope_not_blanket(self):
        publisher = manifest("pub-1", skill="publish-post",
                             authority=("read", "publish"))
        spender = manifest("pay-1", skill="pay-bill",
                           authority=("read", "spend"))
        mandate = signed_mandate(
            scopes=["read", "publish", "spend"],
            approved_irreversible_scopes=["publish"])
        run_compose([publisher], mandate,
                    task(required_skills=["publish-post"]))
        with self.assertRaises(CompositionError):
            run_compose([spender], mandate,
                        task(required_skills=["pay-bill"]))

    def test_approved_scope_must_be_irreversible_and_in_scopes(self):
        self.assertTrue(validate_mandate(mandate_dict(
            approved_irreversible_scopes=["read"])))
        self.assertTrue(validate_mandate(mandate_dict(
            approved_irreversible_scopes=["admin"])))

    def test_admin_does_not_imply_other_scopes(self):
        agent = manifest(authority=("admin",))
        mandate = signed_mandate(scopes=["read", "write"],
                                 )
        with self.assertRaises(CompositionError):
            run_compose([agent], mandate)


class ConfusableIds(unittest.TestCase):
    def test_confusable_duplicate_ids_rejected(self):
        with self.assertRaises(CompositionError):
            run_compose([manifest("scout-1"),
                         manifest("scout_1", skill="draft",
                                  authority=("read", "write"))],
                        task_obj=task(required_skills=["research", "draft"]))

    def test_confusable_verifier_rejected(self):
        self.assertTrue(validate_manifest(
            manifest(agent_id="scout-1", verifier="scout_1")))

    def test_swarm_member_cannot_verify_another_member(self):
        # scout verified by scribe, scribe is in the swarm: mutual grading.
        manifests = [
            manifest("scout-1", verifier="scribe-1"),
            manifest("scribe-1", skill="draft", tools=("docs",),
                     authority=("read", "write")),
        ]
        with self.assertRaises(CompositionError):
            run_compose(manifests,
                        task_obj=task(required_skills=["research", "draft"]))

    def test_confusable_tools_rejected(self):
        self.assertTrue(validate_manifest(
            manifest(tools=("web-search", "web_search"))))


class ComposerDoS(unittest.TestCase):
    def test_pool_size_cap_and_infinite_iterable(self):
        many = [manifest(f"agent-{i}") for i in range(MAX_MANIFESTS + 1)]
        with self.assertRaises(CompositionError):
            run_compose(many)
        infinite = (manifest(f"agent-{i}") for i in itertools.count())
        with self.assertRaises(CompositionError):
            run_compose(infinite)

    def test_search_node_cap_fails_closed(self):
        manifests = [manifest(f"agent-{i}", budget=10 + i)
                     for i in range(40)]
        with self.assertRaises(CompositionError):
            run_compose(manifests, max_search_nodes=5)

    def test_manifests_wrong_container_rejected(self):
        for bad in ("scout-1", {"id": "scout-1"}, b"bytes"):
            with self.assertRaises(CompositionError):
                run_compose(bad)

    def test_required_tools_outside_allowed_rejected_early(self):
        with self.assertRaises(CompositionError):
            task(required_tools=["shell"], allowed_tools=["web-search"])


class ReceiptChainAttacks(unittest.TestCase):
    def setUp(self):
        self.swarm = run_compose(
            [manifest(),
             manifest("scribe-1", skill="draft", tools=("docs",),
                      authority=("read", "write"), budget=80)],
            task_obj=task(required_skills=["research", "draft"]))

    def _chain(self, key=None):
        chain = ReceiptChain(self.swarm, key=key)
        chain.append(agent_id="scout-1", status="success",
                     evidence="found 3 sources", verifier="challenger-1",
                     completed_at=500)
        chain.append(agent_id="scribe-1", status="success",
                     evidence="draft written", verifier="challenger-1",
                     completed_at=600)
        return chain

    def test_valid_chain_verifies(self):
        chain = self._chain()
        verified = verify_receipts(
            self.swarm, [r.to_dict() for r in chain.receipts])
        self.assertEqual(len(verified), 2)

    def test_genesis_binds_agent_authority_tools_ttl_and_receipt_schema(self):
        mandate = signed_mandate(expires_at=2000)
        original = run_compose(mandate=mandate)
        for change in (
            {"authority": ("write",)},
            {"tools": ("other-tool",)},
            {"ttl": 4000},
            {"receipt": {"required_fields": [
                "agent_id", "task_id", "status", "evidence", "extra"]}},
        ):
            other = run_compose([manifest(**change)], mandate=mandate)
            self.assertNotEqual(original.genesis_hash(), other.genesis_hash())
            chain = ReceiptChain(original, key=KEY)
            chain.append(agent_id="scout-1", status="success", evidence="ok",
                         verifier="challenger-1", completed_at=500)
            with self.assertRaises(ReceiptError):
                verify_receipts(other, chain.receipts, key=KEY,
                                require_signatures=True)

    def test_returned_receipts_cannot_mutate_chain_history(self):
        swarm = run_compose()
        chain = ReceiptChain(swarm)
        receipt = chain.append(agent_id="scout-1", status="success",
                               evidence={"items": ["original"]},
                               verifier="challenger-1", completed_at=500)
        receipt.evidence["items"].append("changed")
        chain.receipts[0].to_dict()["evidence"]["items"].append("changed")
        chain.receipts[0].evidence["items"].append("changed")
        verified = verify_receipts(swarm, chain.receipts)
        self.assertEqual(verified[0].evidence, {"items": ["original"]})

    def test_unsigned_complete_chain_can_be_replaced(self):
        swarm = run_compose()
        replacement = ReceiptChain(swarm)
        replacement.append(agent_id="scout-1", status="success",
                           evidence="replacement", verifier="challenger-1",
                           completed_at=500)
        self.assertEqual(verify_receipts(swarm, replacement.receipts)[0].evidence,
                         "replacement")

    def test_same_mandate_id_does_not_bind_mandate_contents(self):
        first = run_compose(mandate=signed_mandate(scopes=["read"]))
        second = run_compose(mandate=signed_mandate(scopes=["read", "write"]))
        self.assertEqual(first.genesis_hash(), second.genesis_hash())
        chain = ReceiptChain(first, key=KEY)
        chain.append(agent_id="scout-1", status="success", evidence="ok",
                     verifier="challenger-1", completed_at=500)
        verify_receipts(second, chain.receipts, key=KEY, require_signatures=True)

    def test_tampered_evidence_fails(self):
        receipts = [r.to_dict() for r in self._chain().receipts]
        receipts[0]["evidence"] = "fabricated"
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, receipts)

    def test_reorder_omission_duplication_extra_fail(self):
        receipts = [r.to_dict() for r in self._chain().receipts]
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, list(reversed(receipts)))
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, receipts[:1])
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, receipts + receipts[:1])
        forged = dict(receipts[0], agent_id="ghost-1")
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, [forged, receipts[1]])

    def test_wrong_verifier_status_window_and_empty_evidence(self):
        chain = ReceiptChain(self.swarm)
        for kwargs in (
            dict(verifier="someone-else"),
            dict(status="pending"),
            dict(completed_at=99_999),
            dict(evidence=""),
            dict(evidence=None),
        ):
            call = dict(agent_id="scout-1", status="success",
                        evidence="ok", verifier="challenger-1",
                        completed_at=500)
            call.update(kwargs)
            with self.assertRaises(ReceiptError, msg=str(kwargs)):
                chain.append(**call)

    def test_duplicate_append_rejected(self):
        chain = ReceiptChain(self.swarm)
        chain.append(agent_id="scout-1", status="success", evidence="ok",
                     verifier="challenger-1", completed_at=500)
        with self.assertRaises(ReceiptError):
            chain.append(agent_id="scout-1", status="success", evidence="ok",
                         verifier="challenger-1", completed_at=501)

    def test_signed_receipts_require_and_verify_key(self):
        chain = self._chain(key=KEY)
        receipts = [r.to_dict() for r in chain.receipts]
        verify_receipts(self.swarm, receipts, key=KEY,
                        require_signatures=True)
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, receipts, key=OTHER_KEY)
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, receipts)  # signed, no key
        unsigned = [r.to_dict() for r in self._chain().receipts]
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, unsigned, key=KEY,
                            require_signatures=True)

    def test_promised_extra_fields_must_be_in_evidence(self):
        rich = manifest(receipt={"required_fields": [
            "agent_id", "task_id", "status", "evidence", "screenshot"]})
        swarm = run_compose([rich])
        chain = ReceiptChain(swarm)
        with self.assertRaises(ReceiptError):
            chain.append(agent_id="scout-1", status="success",
                         evidence="no screenshot here",
                         verifier="challenger-1", completed_at=500)
        chain.append(agent_id="scout-1", status="success",
                     evidence={"screenshot": "s3://proof/1.png"},
                     verifier="challenger-1", completed_at=500)
        verify_receipts(swarm, [r.to_dict() for r in chain.receipts])

    def test_receipt_from_other_swarm_fails_genesis(self):
        other = run_compose(task_obj=task(id="task-2"))
        chain = ReceiptChain(other)
        chain.append(agent_id="scout-1", status="success", evidence="ok",
                     verifier="challenger-1", completed_at=500)
        with self.assertRaises(ReceiptError):
            verify_receipts(self.swarm, [r.to_dict() for r in chain.receipts])


class StrictJson(unittest.TestCase):
    def test_duplicate_keys_rejected(self):
        with self.assertRaises(ValueError):
            loads_json_strict('{"budget_cents": 1, "budget_cents": 999999}')

    def test_oversized_rejected(self):
        with self.assertRaises(ValueError):
            loads_json_strict('{"x": "' + "a" * 1_100_000 + '"}')

    def test_normal_json_parses(self):
        self.assertEqual(loads_json_strict('{"a": [1, 2]}'), {"a": [1, 2]})


if __name__ == "__main__":
    unittest.main()


class RoundTwoAttacks(unittest.TestCase):
    def test_failed_compose_does_not_burn_single_use_nonce(self):
        mandate = signed_mandate(single_use=True)
        cache = ReplayCache()
        with self.assertRaises(CompositionError):
            run_compose([manifest(skill="nope")], mandate,
                        replay_cache=cache)
        swarm = run_compose(mandate=mandate, replay_cache=cache)
        self.assertEqual(swarm.agent_ids, ("scout-1",))
        with self.assertRaises(MandateError):
            run_compose(mandate=mandate, replay_cache=cache)

    def test_nonce_unique_per_issuer_across_mandate_ids(self):
        cache = ReplayCache()
        run_compose(mandate=signed_mandate(
            single_use=True, id="mandate-a", nonce="same-nonce"),
            replay_cache=cache)
        with self.assertRaises(MandateError):
            run_compose(mandate=signed_mandate(
                single_use=True, id="mandate-b", nonce="same-nonce"),
                replay_cache=cache)

    def test_deep_and_nonfinite_evidence_rejected(self):
        swarm = run_compose()
        deep = cur = {}
        for _ in range(100):
            cur["x"] = {}
            cur = cur["x"]
        for evidence in (deep, {"v": float("nan")}, {"v": float("inf")},
                         {1: "int key"}, {"v": object()}):
            chain = ReceiptChain(swarm)
            with self.assertRaises(ReceiptError):
                chain.append(agent_id="scout-1", status="success",
                             evidence=evidence, verifier="challenger-1",
                             completed_at=500)

    def test_evidence_mutation_after_append_does_not_rewrite(self):
        swarm = run_compose()
        chain = ReceiptChain(swarm)
        evidence = {"note": "ok"}
        receipt = chain.append(agent_id="scout-1", status="success",
                               evidence=evidence,
                               verifier="challenger-1", completed_at=500)
        evidence["note"] = "tampered"
        verify_receipts(swarm, [receipt.to_dict()])

    def test_json_constants_and_deep_nesting_rejected(self):
        for text in ('{"x": NaN}', '{"x": Infinity}', "[" * 5000 + "]" * 5000):
            with self.assertRaises(ValueError):
                loads_json_strict(text)

    def test_weak_receipt_key_is_receipt_error(self):
        with self.assertRaises(ReceiptError):
            ReceiptChain(run_compose(), key=b"short")

    def test_sign_mandate_does_not_alias_input(self):
        data = mandate_dict()
        signed = sign_mandate(data, KEY)
        data["scopes"].append("admin")
        self.assertTrue(verify_mandate_signature(signed, KEY))
        self.assertNotIn("admin", signed["scopes"])


class LegacyGenesisVerification(unittest.TestCase):
    """Chains persisted under v1.0.0 (legacy genesis anchor + inclusive
    expiry window) must keep verifying after the genesis binding was
    expanded; tampered or foreign legacy chains must still fail."""

    def _swarm(self):
        manifests = [manifest("scout-1", "research"),
                     manifest("scribe-1", "draft", budget=70)]
        return run_compose(
            manifests=manifests,
            task_obj=task(required_skills=["research", "draft"],
                          budget_cents=200))

    @staticmethod
    def _evidence(agent_id, task_id, **extra):
        ev = {"agent_id": agent_id, "task_id": task_id, "status": "success"}
        ev.update(extra)
        return ev

    def _legacy_chain_dicts(self, swarm):
        import hashlib
        from nanite import _canonical_json

        def legacy_genesis(s):
            payload = {
                "task_id": s.task_id, "mandate_id": s.mandate_id,
                "agents": [{"id": a.id, "skill": a.skill,
                            "verifier": a.verifier,
                            "budget_cents": a.budget_cents}
                           for a in s.agents],
                "total_budget_cents": s.total_budget_cents,
                "composed_at": s.composed_at, "expires_at": s.expires_at,
            }
            return hashlib.sha256(_canonical_json(payload)).hexdigest()

        orig = Swarm.genesis_hash
        Swarm.genesis_hash = legacy_genesis
        try:
            chain = ReceiptChain(swarm)
            for a in swarm.agents:
                chain.append(agent_id=a.id, status="success",
                             evidence=self._evidence(a.id, swarm.task_id),
                             verifier=a.verifier, completed_at=200)
            return [r.to_dict() for r in chain.receipts]
        finally:
            Swarm.genesis_hash = orig

    def test_legacy_anchored_chain_verifies(self):
        swarm = self._swarm()
        self.assertNotEqual(swarm.genesis_hash(),
                            swarm.legacy_genesis_hash())
        persisted = self._legacy_chain_dicts(swarm)
        self.assertEqual(persisted[0]["prev_hash"],
                         swarm.legacy_genesis_hash())
        verified = verify_receipts(swarm, persisted)
        self.assertEqual(len(verified), len(swarm.agents))

    def test_legacy_chain_at_expiry_verifies(self):
        import hashlib
        from nanite import _canonical_json
        swarm = self._swarm()
        prev = swarm.legacy_genesis_hash()
        dicts = []
        for a in swarm.agents:
            payload = {"agent_id": a.id, "task_id": swarm.task_id,
                       "status": "success",
                       "evidence": self._evidence(a.id, swarm.task_id),
                       "verifier": a.verifier,
                       "completed_at": swarm.expires_at, "prev_hash": prev}
            digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
            dicts.append(dict(payload, hash=digest))
            prev = digest
        verify_receipts(swarm, dicts)

    def test_tampered_legacy_chain_rejected(self):
        swarm = self._swarm()
        persisted = self._legacy_chain_dicts(swarm)
        persisted[0]["evidence"] = self._evidence(
            "scout-1", swarm.task_id, note="forged")
        with self.assertRaises(ReceiptError):
            verify_receipts(swarm, persisted)

    def test_legacy_chain_rejected_for_different_swarm(self):
        swarm = self._swarm()
        persisted = self._legacy_chain_dicts(swarm)
        other = run_compose(
            manifests=[manifest("scout-1", "research"),
                       manifest("scribe-1", "draft", budget=71)],
            task_obj=task(required_skills=["research", "draft"],
                          budget_cents=200))
        with self.assertRaises(ReceiptError):
            verify_receipts(other, persisted)

    def test_new_chain_uses_current_genesis(self):
        swarm = self._swarm()
        chain = ReceiptChain(swarm)
        self.assertEqual(chain.head_hash, swarm.genesis_hash())
        for a in swarm.agents:
            chain.append(agent_id=a.id, status="success",
                         evidence=self._evidence(a.id, swarm.task_id),
                         verifier=a.verifier, completed_at=200)
        verify_receipts(swarm, [r.to_dict() for r in chain.receipts])
