import json
import os
import unittest
from unittest.mock import patch

from re_harness import catalog, forge_api, policy
from tests import forge_support

LISTED = {"providers": {
    "ghidra_mcp": {"status": "listed", "tools": [
        {"name": "list_functions", "description": "List functions", "read_only": True, "inputs": ["offset", "limit"]},
        {"name": "rename_function", "description": "Rename a function", "read_only": False, "inputs": ["old", "new"]}]},
    "rea": {"status": "failed", "reason": "TimeoutError", "tools": []},
}}


class CatalogTests(unittest.TestCase):
    def test_every_sample_tool_has_exactly_one_provider(self):
        for tool in policy.TOOLS:
            with self.subTest(tool=tool):
                self.assertEqual(sum(tool in provider["tools"] for provider in catalog.PROVIDERS.values()), 1)
        self.assertEqual(catalog.provider_of("ghidra_decompile"), "ghidra_mcp")

    def test_a_cli_help_becomes_a_command_list(self):
        rows = catalog.cli_commands("rea 6.8.0\n\nUsage: rea <command>\n\nCommands:\n  analyze      Get an overview\n"
                                    "  debug-with-gdb   Run one GDB command\n\nGlobal Options:\n  --help   Show help\n")
        self.assertEqual([row["name"] for row in rows], ["analyze", "debug-with-gdb"])

    def test_the_worker_list_is_validated(self):
        clean = catalog.validate(LISTED)
        self.assertEqual(clean["ghidra_mcp"]["tools"][0]["inputs"], ["offset", "limit"])
        self.assertEqual(clean["rea"], {"status": "failed", "tools": [], "reason": "TimeoutError"})
        for bad in ({"providers": {"made_up": {"status": "listed", "tools": []}}},
                    {"providers": {"rea": {"status": "listed", "tools": [{"name": "rm -rf /"}]}}},
                    {"providers": {"rea": {"status": "maybe", "tools": []}}}, {"providers": []}, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                catalog.validate(bad)

    def test_the_view_marks_what_is_exposed_and_what_is_stale(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            catalog.save(state, "sha256:" + "1" * 64, catalog.validate(LISTED), "2026-11-28T00:00:00+00:00")
            view = catalog.view(state, policy.TOOLS, "sha256:" + "1" * 64)
            ghidra = next(row for row in view["providers"] if row["id"] == "ghidra_mcp")
            self.assertEqual({row["name"]: row["exposed_as"] for row in ghidra["offers"]["tools"]},
                             {"list_functions": "ghidra_functions", "rename_function": None})
            self.assertEqual(len(ghidra["exposed"]), 3)
            self.assertEqual(sorted(view["gateway"]["tools"]), sorted(policy.TOOLS))
            stale = catalog.view(state, policy.TOOLS, "sha256:" + "2" * 64)
            self.assertTrue(stale["stale"])
            self.assertIsNone(next(row for row in stale["providers"] if row["id"] == "ghidra_mcp")["offers"])


@unittest.skipUnless(os.name == "posix", "Forge uses Linux Unix sockets")
class CatalogApiTests(forge_support.ForgeServer, unittest.TestCase):
    def setUp(self):
        self.start_forge()

    def test_listing_runs_in_a_blank_worker_and_shows_up(self):
        status, view = self.api("GET", "tools/catalog")
        self.assertEqual((status, view["refreshed_utc"]), (200, None))
        with patch.object(forge_api.runtime, "worker", return_value=(0, json.dumps(LISTED).encode())) as worker:
            status, accepted = self.api("POST", "tools/catalog")
            self.assertEqual(status, 202)
            self.assertEqual(self.wait(accepted["task"])["state"], "succeeded")
        self.assertEqual(worker.call_args.args[1], ["catalog"])
        self.assertNotIn("volume", worker.call_args.args[0])
        view = self.api("GET", "tools/catalog")[1]
        self.assertIsNotNone(view["refreshed_utc"])
        self.assertEqual(next(row for row in view["providers"] if row["id"] == "rea")["offers"]["status"], "failed")
        tools = self.api("GET", "policy")[1]["tools"]
        self.assertEqual({tool["name"]: tool["provider"] for tool in tools}["capa_triage"], "capa")


if __name__ == "__main__":
    unittest.main()
