import glob
import io
import json
import os
import struct
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from re_harness import forge_api, investigation, packages, policy, projection, runtime, worker
from tests import forge_support, test_investigation as base, test_worker

DIGEST, ask = base.DIGEST, base.ask


def dex(classes=3):
    header = bytearray(0x70)
    header[:8] = b"dex\n035\x00"
    struct.pack_into("<8I", header, 0x38, 100, 0, 20, 0, 5, 0, 7, 0)
    struct.pack_into("<I", header, 0x58, 40)
    struct.pack_into("<I", header, 0x60, classes)
    return bytes(header)


def apk():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        archive.writestr("classes.dex", dex())
        archive.writestr("classes2.dex", dex(2))
        archive.writestr("lib/arm64-v8a/libx.so", b"\x7fELF")
        archive.writestr("lib/weird/liby.so", b"\x7fELF")
        archive.writestr("assets/blob.bin", b"x")
    return buffer.getvalue()


class PackageTests(unittest.TestCase):
    def test_apk_and_dex_structure(self):
        summary = packages.package(apk())
        self.assertEqual((summary["kind"], summary["dex_files"], summary["dex"]["class_defs"]), ("apk", 2, 5))
        self.assertEqual(summary["native_libraries"], {"arm64-v8a": 1, "other": 1})
        self.assertEqual(set(summary["flags"]), {"native_libraries", "multidex", "unsigned", "android_manifest"})
        self.assertEqual(projection.package_summary(summary)["kind"], "apk")
        self.assertEqual(packages.package(dex())["dex"]["method_ids"], 40)
        self.assertEqual(packages.package(b"plain text")["kind"], "none")
        self.assertIn("parse_failed", packages.package(b"PK\x03\x04broken")["flags"])

    @unittest.skipUnless(glob.glob(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Accessibility.dll"),
                         "a .NET Framework assembly is on Windows hosts")
    def test_a_real_dotnet_assembly(self):
        data = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Accessibility.dll").read_bytes()
        summary = packages.package(data)
        self.assertEqual(summary["kind"], "dotnet")
        self.assertGreater(summary["dotnet"]["tables"]["method_def"], 0)
        projection.package_summary(summary)

    def test_hostile_structures_are_a_flag_not_an_error(self):
        clean = apk()
        broken = bytearray(clean)
        start = broken.find(b"classes.dex") + len("classes.dex")
        broken[start:start + 4] = b"\xff" * 4
        self.assertEqual(packages.package(bytes(broken))["kind"], "apk")
        # A metadata root with an oversized version, or cut short, reads as unparsed .NET, never a crash.
        root = bytearray(b"BSJB" + b"\x00" * 8 + struct.pack("<I", 0xFFFFFFF0) + b"\x00" * 16)
        self.assertEqual(packages.metadata(bytes(root), 0, 0), {"parsed": False})
        root = b"BSJB" + b"\x00" * 8 + struct.pack("<I", 4) + b"v4.0" + b"\x00\x00" + struct.pack("<H", 3)
        with self.assertRaises(struct.error):
            packages.metadata(root, 0, 0)
        with mock.patch.object(packages, "archive", side_effect=zipfile.BadZipFile("x")):
            failed = packages.package(clean)
        self.assertEqual(failed, {"kind": "zip", "flags": ["parse_failed"]})
        projection.package_summary(failed)

    def test_comparison(self):
        first = bytes(range(256)) * 64 + b"config=alpha" * 4
        same = packages.compare(first, first)
        self.assertEqual((same["identical"], same["byte_similarity"]), (True, 1.0))
        variant = packages.compare(first, first[:-48] + b"config=bravo" * 4)
        self.assertGreater(variant["byte_similarity"], 0.5)
        unrelated = packages.compare(first, os.urandom(len(first)))
        self.assertLess(unrelated["byte_similarity"], 0.05)
        self.assertIsNone(unrelated["imphash_equal"])


class PackageToolTests(test_worker.WorkerCase):
    def test_both_tools_round_trip(self):
        other = self.add(worker.synthetic_pe())
        self.digest = self.add(worker.synthetic_pe(function=b"WriteFile"))
        arguments = {"artifact": self.digest, "other": other}
        result = worker.analyze({"tool": "artifact_compare", "arguments": arguments, "excerpt": False})
        self.assertEqual(projection.project(result, "artifact_compare", policy.validate("artifact_compare", arguments),
                                            False), result)
        self.digest = self.add(apk())
        arguments = {"artifact": self.digest}
        result = worker.analyze({"tool": "package_triage", "arguments": arguments, "excerpt": False})
        self.assertEqual(projection.project(result, "package_triage", policy.validate("package_triage", arguments),
                                            False), result)
        with self.assertRaises(ValueError):  # the other artifact must be admitted to this case
            worker.analyze({"tool": "artifact_compare", "arguments": {"artifact": self.digest, "other": "f" * 64},
                            "excerpt": False})


class AskTests(base.CaseState):
    def test_a_model_asks_and_the_operator_answers(self):
        broker = self.broker()
        self.assertEqual(self.reply(broker.call(ask("ask_operator", text="Did this arrive with a loader?",
                                                    artifact=DIGEST))), {"status": "asked", "ask": "A1"})
        overview = self.reply(broker.call(ask("case_overview")))
        self.assertEqual((overview["asks"][0]["text"], overview["asks"][0]["answer"]),
                         ("Did this arrive with a loader?", None))
        waiting = forge_api.waiting(self.state, [{"id": "review", "status": "Ready"}])
        self.assertIn(("ask_open", "A1"), {(item["kind"], item["id"]) for item in waiting["items"]})
        row = investigation.answer_ask(self.state, "review", "A1", "Yes, loader.exe in the same email.", "analyst")
        self.assertEqual((row["state"], row["answered_by"]), ("answered", "analyst"))
        with self.assertRaises(investigation.InvestigationError):
            investigation.answer_ask(self.state, "review", "A1", None, "analyst")
        overview = self.reply(self.broker().call(ask("case_overview")))
        self.assertEqual(overview["asks"][0]["answer"], "Yes, loader.exe in the same email.")
        for _ in range(investigation.MAX_OPEN_ASKS):
            self.broker().call(ask("ask_operator", text="More?"))
        self.assertEqual(self.reply(self.broker().call(ask("ask_operator", text="Too many")))["reason"],
                         "too_many_open_asks")


@unittest.skipUnless(os.name == "posix", "Forge uses Linux Unix sockets")
class AskApiTests(forge_support.ForgeServer, unittest.TestCase):
    def setUp(self):
        self.start_forge()

    def test_the_answer_route(self):
        def change(data):
            data["asks"].append({"id": "A1", "state": "open", "text": "Origin?", "artifact": None, "lead": None,
                                 "answer": None, "answered_by": None, "answered_utc": None, "author": "model",
                                 "audience": "local", "grants": []})
        investigation.update(self.state, "review", change)
        self.assertEqual(self.api("POST", "cases/review/asks/A1", {"answer": ""})[0], 400)
        status, row = self.api("POST", "cases/review/asks/A1", {"answer": "From the mail gateway."})
        self.assertEqual((status, row["state"], row["answered_by"]), (200, "answered", "analyst"))
        self.assertEqual(self.api("POST", "cases/review/asks/A1", {"dismiss": True})[1]["error"], "ask_closed")
        self.assertEqual(self.api("POST", "cases/review/asks/Z9", {"dismiss": True})[0], 404)
        investigation.update(self.state, "review", lambda data: data["asks"].append(
            {**data["asks"][0], "id": "A2", "state": "open", "answer": None, "answered_by": None,
             "answered_utc": None}))
        scope = runtime.case_path(self.state, "review") / "scope.json"
        scope.write_text(json.dumps({**json.loads(scope.read_text()), "closed": True,
                                     "closed_utc": "2026-11-28T10:00:00+00:00"}))
        self.assertEqual(self.api("POST", "cases/review/asks/A2", {"answer": "Too late."})[1]["error"], "case_closed")


if __name__ == "__main__":
    unittest.main()
