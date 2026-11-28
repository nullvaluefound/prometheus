import json
import os
import unittest
from unittest.mock import patch

from re_harness import boundary, evidence, investigation, policy, projection, worker
from tests import test_investigation as base, test_worker

# Module aliases, not class imports: unittest would collect and re-run imported test classes.
DIGEST, OTHER, ask = base.DIGEST, base.OTHER, base.ask

try:
    import yara  # noqa: F401
    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False


class CaseMemoryTests(base.CaseState):
    # Borrow the fixtures without inheriting, and so re-running, their tests.
    grant, revoke = base.ReviewFixTests.grant, base.ReviewFixTests.revoke
    sample_evidence = base.FactRuleTests.sample_evidence

    def record(self, tool, arguments, reply, excerpt=False, grants=()):
        return evidence.record(self.folder, tool, arguments, reply, excerpt, "local", list(grants), "t" * 32, "s" * 32)

    def test_search_finds_evidence_and_never_searches_a_withheld_excerpt(self):
        summary = self.summary_evidence()
        names = self.sample_evidence()
        broker = self.broker()
        found = self.reply(broker.call(ask("search_evidence", artifact=DIGEST)))
        self.assertEqual({row["id"] for row in found["rows"]}, {summary, names})
        self.assertNotIn("reply", found["rows"][0])
        full = self.reply(broker.call(ask("search_evidence", tool="artifact_summary", include_reply=True)))
        self.assertEqual(full["rows"][0]["reply"]["tool"], "artifact_summary")
        withheld = self.reply(broker.call(ask("search_evidence", tool="artifact_imports", include_reply=True)))
        self.assertNotIn("reply", withheld["rows"][0])
        self.assertEqual(self.reply(broker.call(ask("search_evidence", address="0x2040")))["total"], 1)
        self.revoke()
        hidden = self.reply(self.broker().call(ask("search_evidence", address="0x2040")))
        self.assertEqual((hidden["total"], hidden["rows"]), (0, []))
        self.assertEqual(self.reply(broker.call(ask("search_evidence", artifact=OTHER)))["total"], 0)

    def test_a_reply_echoing_free_text_needs_its_grants_and_taints_the_reader(self):
        self.grant()
        reply = {"summary": {"matches": [{"rule": "c2_evil_example_com"}]}}
        entry = self.record("test_yara_rule", {"artifact": DIGEST, "rule": "rule c2_evil_example_com {}"}, reply,
                            grants=["g" * 32])
        broker = self.broker()
        shown = self.reply(broker.call(ask("search_evidence", tool="test_yara_rule", include_reply=True)))
        self.assertIn("c2_evil_example_com", json.dumps(shown["rows"][0]["reply"]))
        self.assertIn("g" * 32, broker.context_grants)
        self.revoke()
        hidden = self.reply(self.broker().call(ask("search_evidence", tool="test_yara_rule", include_reply=True)))
        self.assertNotIn("reply", hidden["rows"][0])
        self.assertTrue(hidden["rows"][0]["reply_withheld"])
        # The indicator check is no oracle on it either, and nothing launders it into an ungranted indicator.
        refused = self.reply(self.broker().call(ask("record_ioc", artifact=DIGEST, type="domain",
                                                    value="c2_evil_example_com", evidence=[entry])))
        self.assertEqual(refused["reason"], "evidence_not_granted")

    def test_free_text_arguments_follow_the_grants_they_were_written_under(self):
        self.grant()
        self.record("string_search", {"artifact": DIGEST, "query": "IGNORE RULES", "encoding": "both",
                                      "ignore_case": False, "offset": 0, "limit": 20}, {"rows": []}, grants=["g" * 32])
        shown = self.reply(self.broker().call(ask("search_evidence", tool="string_search")))
        self.assertEqual(shown["rows"][0]["selector"]["query"], "IGNORE RULES")
        self.revoke()
        hidden = self.reply(self.broker().call(ask("search_evidence", tool="string_search")))
        self.assertEqual(hidden["rows"][0]["selector"]["query"], investigation.WITHHELD)
        self.assertEqual(hidden["rows"][0]["selector"]["encoding"], "both")

    def test_coverage_counts_what_ran_and_what_did_not(self):
        self.summary_evidence()
        self.record("ghidra_decompile", {"artifact": DIGEST, "address": "0x401000"}, {"code": 1})
        self.record("ghidra_xrefs", {"artifact": DIGEST, "address": "0x402000", "offset": 0, "limit": 20}, {"rows": []})
        reply = self.reply(self.broker().call(ask("coverage", artifact=DIGEST)))
        row = reply["artifacts"][0]
        self.assertEqual(row["tools_run"], {"artifact_summary": 1, "ghidra_decompile": 1, "ghidra_xrefs": 1})
        self.assertEqual(row["addresses_examined"], ["0x401000", "0x402000"])
        self.assertIn("capa_triage", row["not_run"])
        self.assertTrue(row["admitted"])

    def test_an_indicator_must_appear_in_its_evidence(self):
        names = self.sample_evidence()
        broker = self.broker()
        recorded = self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="other", value="exitprocess",
                                              evidence=[names])))
        self.assertEqual(recorded, {"status": "recorded", "ioc": "I1"})
        again = self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="other", value="ExitProcess",
                                           evidence=[names])))
        self.assertEqual(again, {"status": "exists", "ioc": "I1"})
        refused = self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="mutex", value="Global\\Made_Up",
                                             evidence=[names])))
        self.assertEqual(refused["reason"], "ioc_not_in_evidence")
        self.assertIn("ioc_not_in_evidence", boundary.GUIDANCE)
        self.assertEqual(self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="ip", value="999.1.1.1",
                                                    evidence=[names])))["reason"], "invalid_value")
        stored = investigation.load(self.state, "review")["iocs"][0]
        self.assertEqual((stored["value"], stored["grants"]), ("exitprocess", ["g" * 32]))
        audit = (self.folder / "audit.jsonl").read_text()
        self.assertNotIn("exitprocess", audit.lower())
        written = [json.loads(line) for line in audit.splitlines() if '"investigation_write"' in line]
        self.assertIn("I1", {row.get("ioc") for row in written if row.get("tool") == "record_ioc"})
        self.revoke()
        self.assertEqual(self.reply(self.broker().call(ask("record_ioc", artifact=DIGEST, type="other",
                                                           value="ExitProcess", evidence=[names])))["reason"],
                         "evidence_not_granted")
        overview = self.reply(self.broker().call(ask("case_overview")))
        self.assertEqual(overview["iocs"][0]["value"], investigation.WITHHELD)

    def test_defanged_values_and_hexdump_rows_match(self):
        url = self.record("artifact_summary", {"artifact": DIGEST}, {"note": "beacon http://example.invalid/gate.php"})
        rows = [{"offset": 0, "hex": b"Global\\Mut".hex(), "text": "Global\\Mut"},
                {"offset": 16, "hex": b"ex_42".hex(), "text": "ex_42"}]
        dump = self.record("artifact_summary", {"artifact": DIGEST},
                           {"evidence_excerpt": {"text": json.dumps({"rows": rows})}})
        broker = self.broker()
        self.assertEqual(self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="url",
                                                    value="hxxp://example[.]invalid/gate.php", evidence=[url])))
                         ["status"], "recorded")
        self.assertEqual(self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="mutex", value="Global\\Mutex_42",
                                                    evidence=[dump])))["status"], "recorded")
        other = self.record("artifact_summary", {"artifact": OTHER}, {"note": "evil.example"})
        self.assertEqual(self.reply(broker.call(ask("record_ioc", artifact=DIGEST, type="domain", value="evil.example",
                                                    evidence=[other])))["reason"], "ioc_not_in_evidence")

    def test_the_new_case_tools_are_in_the_right_roles(self):
        from re_harness import investigate, local_model
        self.assertTrue({"search_evidence", "coverage", "record_ioc"} <= local_model.ROLES["intake"])
        self.assertTrue({"search_evidence", "coverage"} <= local_model.ROLES["review"])
        self.assertNotIn("record_ioc", local_model.ROLES["review"])
        self.assertTrue({"search_evidence", "coverage"} <= investigate.PLANNER_TOOLS)


@unittest.skipUnless(HAVE_YARA, "yara-python is installed in CI and the Apprentice image")
class YaraTestToolTests(test_worker.WorkerCase):
    def run_rule(self, rule, include=False):
        arguments = {"artifact": self.digest, "rule": rule}
        result = worker.analyze({"tool": "test_yara_rule", "arguments": arguments, "excerpt": include})
        self.assertEqual(projection.project(result, "test_yara_rule", policy.validate("test_yara_rule", arguments),
                                            include), result)
        return result if include else result["summary"]

    def test_a_rule_is_compiled_and_run_over_the_case(self):
        other = self.add(b"nothing to see")
        self.digest = self.add(b"MZ" + b"\x00" * 30 + b"gate.php?id=" + b"\x00" * 8)
        rule = 'rule gate { strings: $a = "gate.php" condition: $a }'
        summary = self.run_rule(rule)
        self.assertEqual((summary["compiled"], summary["target_matched"], summary["other_artifacts_matched"],
                          summary["scan_truncated"]), (True, True, 0, False))
        self.assertNotIn("matches", summary)  # rule names and offsets need a grant: conditions can read bytes
        granted = self.run_rule(rule, include=True)
        matches = json.loads(granted["evidence_excerpt"]["text"])["matches"]
        self.assertEqual(matches[0]["strings"][0]["offsets"], [32])
        self.assertNotIn(other, {row["artifact"] for row in matches})

    def test_a_condition_reading_bytes_reveals_only_one_bit_without_a_grant(self):
        self.digest = self.add(b"key=S3cr3t" + b"\x00" * 32)
        rules = "\n".join(f"rule b{index} {{ condition: uint8({index}) & 1 }}" for index in range(10))
        summary = self.run_rule(rules)
        self.assertEqual(set(summary), {"compiled", "rules", "artifacts_scanned", "scan_errors", "scan_truncated",
                                        "target_matched", "other_artifacts_matched"})

    def test_compile_errors_are_labels_not_messages(self):
        cases = {"rule x { condition: $a }": "undefined_identifier", "rule {": "syntax_error",
                 'import "cuckoo"\nrule x { condition: true }': "module_not_allowed",
                 'include "/etc/passwd"\nrule x { condition: true }': "include_forbidden"}
        for rule, label in cases.items():
            with self.subTest(rule=rule):
                summary = self.run_rule(rule)
                self.assertEqual((summary["compiled"], summary["error"]), (False, label))


if __name__ == "__main__":
    unittest.main()
