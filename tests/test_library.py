import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from re_harness import library, runtime
from tests.forge_support import ForgeServer


class LibraryTests(unittest.TestCase):
    def test_roles_and_skills_are_listed_with_what_they_are_for(self):
        agents = {row["path"]: row for row in library.listing("agents")["files"]}
        self.assertIn("evidence/AGENTS.md", agents)
        self.assertIn("propose_finding", agents["evidence/AGENTS.md"]["tools"])
        self.assertIn("static-triage", agents["evidence/AGENTS.md"]["skills"])
        self.assertIn("propose_action", agents["assistant/AGENTS.md"]["tools"])
        skills = {row["path"]: row for row in library.listing("skills")["files"]}
        self.assertEqual(skills["function-analysis/SKILL.md"]["roles"], ["native", "evidence"])
        self.assertTrue(skills["static-triage/SKILL.md"]["description"])

    def test_a_file_is_read_from_the_disk_now(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "agents" / "evidence").mkdir(parents=True)
            target = base / "agents" / "evidence" / "AGENTS.md"
            target.write_text("# Evidence analyst\n\nFirst.\n", encoding="utf-8")
            with patch.object(runtime, "ROOT", base):
                first = library.read("agents", "evidence/AGENTS.md")
                target.write_text("# Evidence analyst\n\nSecond.\n", encoding="utf-8")
                second = library.read("agents", "evidence/AGENTS.md")
        self.assertEqual(first["title"], "Evidence analyst")
        self.assertIn("First.", first["text"])
        self.assertIn("Second.", second["text"])
        self.assertNotEqual(first["sha256"], second["sha256"])

    def test_only_listed_markdown_files_are_served(self):
        for path in ("../README.md", "evidence/../../README.md", "/etc/passwd", "evidence/AGENTS.txt",
                     "evidence\\AGENTS.md", "", None, ".hidden/AGENTS.md", "missing/AGENTS.md"):
            with self.subTest(path=path), self.assertRaises(KeyError):
                library.read("agents", path)
        with self.assertRaises(KeyError):
            library.read("docs", "SAFETY.md")
        with self.assertRaises(KeyError):
            library.listing("secrets")

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX permissions")
    def test_a_symlink_is_never_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "agents" / "evidence").mkdir(parents=True)
            (base / "outside.md").write_text("# Secret\n", encoding="utf-8")
            (base / "agents" / "evidence" / "AGENTS.md").symlink_to(base / "outside.md")
            (base / "agents" / "linked").symlink_to(base)
            with patch.object(runtime, "ROOT", base):
                self.assertEqual(library.listing("agents")["files"], [])
                with self.assertRaises(KeyError):
                    library.read("agents", "evidence/AGENTS.md")

    def test_a_crlf_checkout_still_parses(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / ".agents" / "skills" / "demo").mkdir(parents=True)
            (base / ".agents" / "skills" / "demo" / "SKILL.md").write_bytes(
                b"---\r\nname: demo\r\ndescription: A demo skill.\r\n---\r\n\r\n# Demo\r\n")
            with patch.object(runtime, "ROOT", base):
                row = library.listing("skills")["files"][0]
                file = library.read("skills", "demo/SKILL.md")
        self.assertEqual((row["description"], row["title"]), ("A demo skill.", "Demo"))
        self.assertNotIn("\r", file["text"])

    def test_an_oversized_file_is_left_out(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / ".agents" / "skills" / "big").mkdir(parents=True)
            (base / ".agents" / "skills" / "big" / "SKILL.md").write_bytes(b"#" * (library.MAX_FILE + 1))
            with patch.object(runtime, "ROOT", base):
                self.assertEqual(library.listing("skills")["files"], [])


@unittest.skipUnless(os.name == "posix", "Forge uses Linux Unix sockets")
class LibraryApiTests(ForgeServer, unittest.TestCase):
    def setUp(self):
        self.start_forge()

    def test_the_library_routes(self):
        status, listing = self.api("GET", "library/skills")
        self.assertEqual((status, listing["root"]), (200, ".agents/skills/"))
        status, file = self.api("GET", "library/agents/file?path=review/AGENTS.md")
        self.assertEqual(status, 200)
        self.assertEqual(len(file["sha256"]), 64)
        self.assertIn("review", file["text"].lower())
        self.assertEqual(self.api("GET", "library/agents/file?path=../README.md")[1]["error"], "unknown_file")
        self.assertEqual(self.api("GET", "library/docs")[0], 404)
        self.assertEqual(self.api("GET", "library/skills/file", headers={})[0], 401)
        policy = self.api("GET", "policy")[1]
        self.assertIn("propose_action", [tool["name"] for tool in policy["assistant"]["tools"]])
        self.assertEqual(policy["skill_tool"]["name"], "load_skill")


if __name__ == "__main__":
    unittest.main()
