import argparse
import datetime as dt
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from re_harness import case, cli, decoding, forge, local_model, policy, projection, runtime, server

DIGEST = "a" * 64
SCHEMA_ARGS = {"artifact": DIGEST, "address": "0x1000"}
SUMMARY = {"tool": "artifact_summary", "artifact": DIGEST, "artifact_bytes": 16,
           "summary": {"size": 16, "format_hint": "unknown", "strings_count": 1, "strings_truncated": False}}


class InputTests(unittest.TestCase):
    def test_closed_schema_and_normalization(self):
        self.assertEqual(policy.validate("ghidra_decompile", {**SCHEMA_ARGS, "address": "0x001000"}), SCHEMA_ARGS)
        for name, args in [("emulate_function", SCHEMA_ARGS), ("ghidra_decompile", {**SCHEMA_ARGS, "path": "a"}),
                           ("artifact_summary", {"artifact": "../input.bin"}),
                           ("artifact_strings", {"artifact": DIGEST, "limit": True})]:
            with self.subTest(name=name, args=args), self.assertRaises(policy.Denied):
                policy.validate(name, args)

    def test_json_duplicate_and_nonfinite_values(self):
        for data in ('{"key":1,"key":2}', '{"limit":NaN}'):
            with self.assertRaises(ValueError):
                server.strict_json(data)

    def test_bounded_host_output(self):
        cmd = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'a' * 8192)"]
        with self.assertRaises(runtime.RuntimeFailure):
            runtime.capped_run(cmd, subprocess.DEVNULL, None, subprocess.DEVNULL, 3, 1024)

    def test_projection_rejects_provider_text_in_metadata(self):
        self.assertEqual(projection.project(SUMMARY, "artifact_summary", {"artifact": DIGEST}, False), SUMMARY)
        for payload in ({**SUMMARY, "explanation": "unexpected"},
                        {**SUMMARY, "summary": {**SUMMARY["summary"], "format_hint": "arbitrary text"}}):
            with self.assertRaises(ValueError):
                projection.project(payload, "artifact_summary", {"artifact": DIGEST}, False)

    def test_projection_header_fields_are_numeric_and_bounded(self):
        section = {"rva": "0x1000", "raw_offset": 512, "raw_size": 512, "virtual_size": 400, "flags": "0x60000020",
                   "entropy": 6.125}
        pe = {"parsed": True, "sections_count": 1, "import_libraries_count": 2, "certificate_bytes": 0,
              "machine": "0x8664", "entry_rva": "0x1a2b", "image_base": "0x140000000", "overlay_offset": None,
              "sections": [section]}
        elf = {"elf_class": 2, "data_encoding": 1, "machine": 62, "e_type": 3, "e_entry": 2**64 - 1, "phnum": 9,
               "shnum": 31}
        valid = [("PE candidate", "pe", pe), ("PE candidate", "pe", {**pe, "overlay_offset": 4096}),
                 ("PE candidate", "pe", {"parsed": False, "sections_count": 0, "import_libraries_count": 0,
                                         "certificate_bytes": 0}),
                 ("PE candidate", "pe", {**pe, "sections_count": 200, "sections": [section] * 96}),
                 ("PE candidate", "pe", {**pe, "sections": [{**section, "entropy": 0.0}]}),
                 ("ELF", "elf", elf), ("ELF", "elf", {"elf_class": 1, "data_encoding": 2, "machine": 3}),
                 ("Mach-O", "macho", {"cputype": 0x0100000C, "filetype": 2})]
        for kind, key, fields in valid:
            summary = {**SUMMARY["summary"], "format_hint": kind, key: fields}
            with self.subTest(valid=fields):
                self.assertEqual(projection.technical_summary(summary), summary)
        invalid = [("pe", {**pe, "name": ".text"}), ("pe", {**pe, "sections": [{**section, "name": ".text"}]}),
                   ("pe", {**pe, "parsed": False}), ("pe", {k: v for k, v in pe.items() if k != "sections"}),
                   ("pe", {**pe, "machine": "0x18664"}), ("pe", {**pe, "entry_rva": "0x1A2B"}),
                   ("pe", {**pe, "image_base": "140000000"}), ("pe", {**pe, "image_base": "0x" + "f" * 17}),
                   ("pe", {**pe, "entry_rva": "0x1000\n"}), ("pe", {**pe, "entry_rva": 4096}),
                   ("pe", {**pe, "overlay_offset": -1}), ("pe", {**pe, "overlay_offset": "0x400"}),
                   ("pe", {**pe, "overlay_offset": True}), ("pe", {**pe, "sections": [section] * 2}),
                   ("pe", {**pe, "sections_count": 200, "sections": [section] * 97}),
                   ("pe", {**pe, "sections": section}), ("pe", {**pe, "sections": [".text"]}),
                   ("pe", {**pe, "sections": [{**section, "raw_size": 2**32}]}),
                   ("pe", {**pe, "sections": [{**section, "rva": "UPX0"}]}),
                   ("pe", {**pe, "sections": [{**section, "entropy": 8.5}]}),
                   ("pe", {**pe, "sections": [{**section, "entropy": -0.5}]}),
                   ("pe", {**pe, "sections": [{**section, "entropy": 6}]}),
                   ("pe", {**pe, "sections": [{**section, "entropy": 6.1234}]}),
                   ("pe", {**pe, "sections": [{**section, "entropy": float("nan")}]}),
                   ("elf", {**elf, "e_entry": 2**64}), ("elf", {**elf, "phnum": 65536}),
                   ("elf", {**elf, "interpreter": "/lib/ld.so"}),
                   ("elf", {k: v for k, v in elf.items() if k != "shnum"}),
                   ("macho", {"cputype": 2**32, "filetype": 2}), ("macho", {"cputype": 7}),
                   ("macho", {"cputype": 7, "filetype": 2, "endian": "little"})]
        kinds = {"pe": "PE candidate", "elf": "ELF", "macho": "Mach-O"}
        for key, fields in invalid:
            summary = {**SUMMARY["summary"], "format_hint": kinds[key], key: fields}
            with self.subTest(invalid=fields), self.assertRaises(ValueError):
                projection.technical_summary(summary)
        with self.assertRaises(ValueError):
            projection.technical_summary({**SUMMARY["summary"], "imports": ["KERNEL32.dll"]})

    def test_bounded_decode_and_single_stream(self):
        data = gzip.compress(b"safe fixture")
        self.assertEqual(decoding.decode("gzip", data), b"safe fixture")
        for source in (data[:-1], data + data):
            with self.assertRaises(ValueError):
                decoding.decode("gzip", source)
        with patch.object(decoding, "OUTPUT_CAP", 5), self.assertRaises(ValueError):
            decoding.decode("gzip", data)

    def test_report_defangs_mixed_case_scheme(self):
        self.assertEqual(case.defang("HtTpS://example.invalid"), "hxxps://example[.]invalid")


class BrokerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.folder = runtime.case_path(self.state, "fixture")
        self.folder.mkdir(parents=True)
        self.scope = {"case": "fixture", "image": "sha256:" + DIGEST, "engine": "linux", "initialized": True,
                      "volume": "static-re-" + "1" * 32, "paused": False, "grants": []}
        self.save()

    def save(self):
        case.atomic_json(self.folder / "scope.json", self.scope)

    def grant(self, audience):
        self.scope["grants"] = [{"tool": "ghidra_decompile", "arguments": SCHEMA_ARGS, "audience": audience,
                                "expires_utc": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=2)).isoformat()}]
        self.save()

    def test_denial_precedes_worker(self):
        broker = server.Broker(self.state, "fixture")
        with patch.object(runtime, "worker") as worker:
            self.assertTrue(broker.call({"name": "debugger_attach", "arguments": SCHEMA_ARGS})["isError"])
            self.assertTrue(broker.call({"name": "ghidra_decompile", "arguments": SCHEMA_ARGS})["isError"])
            self.scope["paused"] = True
            self.save()
            self.assertTrue(broker.call({"name": "artifact_summary", "arguments": {"artifact": DIGEST}})["isError"])
            worker.assert_not_called()

    def test_artifact_cli_broker_allowlist_precedes_dispatch(self):
        broker = server.Broker(self.state, "fixture")
        args = {"artifact": DIGEST, "command": "wc"}
        request = {"name": "artifact_cli", "arguments": args}
        with patch.object(runtime, "worker") as worker:
            old_image = broker.call(request)
            self.assertTrue(old_image["isError"])
            self.assertIn("worker_tool_unavailable", old_image["content"][0]["text"])
            self.scope["verification"] = {"artifact_cli": True}
            self.save()
            restricted = server.Broker(self.state, "fixture", allowed_tools={"artifact_summary"})
            self.assertIn("tool_outside_role", restricted.call(request)["content"][0]["text"])
            for bad in ({**args, "command": "wc; echo test"}, {**args, "command": "bash"},
                        {**args, "flags": ["--help"]}, {**args, "path": "/tmp/fixture"}):
                with self.subTest(arguments=bad):
                    self.assertTrue(broker.call({**request, "arguments": bad})["isError"])
            worker.assert_not_called()

    def test_artifact_cli_broker_projects_results(self):
        self.scope["verification"] = {"artifact_cli": True}
        self.save()
        broker = server.Broker(self.state, "fixture")
        args = {"artifact": DIGEST, "command": "wc"}
        request = {"name": "artifact_cli", "arguments": args}
        result = {"tool": "artifact_cli", "artifact": DIGEST, "artifact_bytes": 4, "summary": {"newline_count": 2}}
        with patch.object(runtime, "worker", return_value=(0, json.dumps(result).encode("ascii"))) as worker:
            self.assertFalse(broker.call(request)["isError"])
            self.assertEqual(json.loads(worker.call_args.kwargs["request"]),
                             {"tool": "artifact_cli", "arguments": args, "excerpt": False})
            self.assertNotIn("writable", worker.call_args.kwargs)
        for bad in ({"newline_count": 5}, {"newline_count": True}, {"newline_count": 2, "stdout": "fixture"}):
            with self.subTest(summary=bad), self.assertRaises(ValueError):
                projection.project({**result, "summary": bad}, "artifact_cli", args, False)

    def test_model_staging_uses_only_the_cases_approved_source(self):
        url = "https://staging.example/fixture.bin"
        data = b"benign staging fixture"
        digest = hashlib.sha256(data).hexdigest()
        broker = server.Broker(self.state, "fixture", local_model.ROLES["intake"], audience="local")
        request = {"name": "stage_artifact", "arguments": {"artifact": digest}}
        added = {}

        def fetch(command, *_):
            self.assertEqual(command[-2:], ["--", url])
            audit = (self.folder / "audit.jsonl").read_text()
            self.assertIn('"decision": "dispatched"', audit)
            self.assertNotIn(url, audit)
            return 0, data

        def admit(record, command, *, source, writable, diagnostics):
            self.assertEqual(record["case"], "fixture")
            self.assertEqual(command, ["ingest", "--source=Approved fixture", "--completeness=complete"])
            self.assertEqual(source.read(), data)
            self.assertTrue(writable)
            self.assertFalse(diagnostics)
            added[digest] = {}
            return 0, json.dumps({"sha256": digest}).encode("ascii")

        with patch.object(runtime, "capped_run", side_effect=fetch) as transfer, \
                patch.object(forge, "case_ledger", return_value={"artifacts": added}), \
                patch.object(runtime, "worker", side_effect=admit) as worker:
            self.assertIn("staging_approval_required", broker.call(request)["content"][0]["text"])
            approved = argparse.Namespace(command="approve-stage", case="fixture", url=url, sha256=digest,
                                          source="Approved fixture")
            with patch.object(cli, "STATE", self.state), patch.object(cli, "emit"):
                cli.change_stage_approval(approved)
            unsolicited_url = {"name": "stage_artifact", "arguments": {"artifact": digest, "url": url}}
            self.assertTrue(broker.call(unsolicited_url)["isError"])
            transfer.assert_not_called()
            reply = broker.call(request)
            self.assertEqual(json.loads(reply["content"][0]["text"]), {"status": "admitted", "artifact": digest})
            self.assertIn(digest, broker.admitted())
            self.assertIn("already_admitted", broker.call(request)["content"][0]["text"])
            transfer.assert_called_once()
            worker.assert_called_once()
            self.assertNotIn(url, (self.folder / "audit.jsonl").read_text())

    def test_model_staging_rechecks_revocation_after_download(self):
        data = b"benign revoked fixture"
        digest = hashlib.sha256(data).hexdigest()
        approval = self.folder / "stage-approvals.json"
        case.atomic_json(approval, {digest: {"url": "https://staging.example/fixture.bin", "source": "Fixture"}})
        broker = server.Broker(self.state, "fixture", {"stage_artifact"}, audience="local")
        request = {"name": "stage_artifact", "arguments": {"artifact": digest}}

        def fetch(*_):
            with patch.object(cli, "STATE", self.state), patch.object(cli, "emit"):
                cli.change_stage_approval(argparse.Namespace(command="revoke-stage", case="fixture", sha256=digest))
            return 0, data

        with patch.object(runtime, "capped_run", side_effect=fetch), \
                patch.object(forge, "case_ledger", return_value={"artifacts": {}}), patch.object(runtime, "worker") as worker:
            self.assertIn("staging_approval_required", broker.call(request)["content"][0]["text"])
            worker.assert_not_called()

    def test_audience_and_revocation_during_analysis(self):
        self.grant("local")
        mcp = server.Broker(self.state, "fixture")
        local = server.Broker(self.state, "fixture", audience="local")
        ask = {"name": "ghidra_decompile", "arguments": SCHEMA_ARGS}
        sample = {"tool": "ghidra_decompile", "artifact": DIGEST, "artifact_bytes": 16,
                  "summary": {"provider_response": "structured", "top_level_fields": 1},
                  "evidence_excerpt": {"trust": "untrusted_sample_derived_data", "text": "fixture",
                                       "sha256_of_serialized_result": DIGEST, "serialized_bytes": 7, "truncated": False}}

        def revoked(*_args, **_kwargs):
            self.scope["grants"] = []
            self.save()
            return 0, json.dumps(sample).encode()

        with patch.object(runtime, "worker", return_value=(0, json.dumps(sample).encode())) as worker:
            self.assertTrue(mcp.call(ask)["isError"])
            worker.assert_not_called()
            self.assertFalse(local.call(ask)["isError"])
        # The fixture grant has no ID, so the release is recorded with a marker no active grant matches.
        self.assertEqual(local.released_grants, {server.UNIDENTIFIED})
        self.assertEqual(mcp.released_grants, set())
        with patch.object(runtime, "worker", side_effect=revoked):
            self.assertTrue(local.call(ask)["isError"])

    def test_audit_failure_blocks_dispatch(self):
        broker = server.Broker(self.state, "fixture")
        with patch.object(runtime, "worker") as worker, patch.object(runtime, "audit", side_effect=OSError):
            self.assertTrue(broker.call({"name": "artifact_summary", "arguments": {"artifact": DIGEST}})["isError"])
            worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
