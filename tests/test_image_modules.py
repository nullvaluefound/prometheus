"""The worker runs in the Apprentice image, which leaves the host modules out: nothing it imports may need them."""

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCRIPT = """
import importlib, sys
BLOCKED = set(sys.argv[1].split(","))


class Block:
    def find_spec(self, name, path=None, target=None):
        if name in BLOCKED:
            raise ImportError(name + " is not in the Apprentice image")


sys.meta_path.insert(0, Block())
for name in sys.argv[2].split(","):
    try:
        importlib.import_module(name)
    except ImportError as error:
        if "is not in the Apprentice image" in str(error):
            raise
        # an optional third-party package this host lacks (yara, pefile): only the image's own modules matter here
"""


def left_out():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    return sorted("re_harness." + Path(line.strip()).stem for line in lines
                  if re.fullmatch(r"re_harness/[a-z_]+\.py", line.strip()))


class ImageModuleTests(unittest.TestCase):
    def test_the_image_leaves_the_host_modules_out(self):
        self.assertTrue({"re_harness.runtime", "re_harness.server", "re_harness.cli"} <= set(left_out()))

    def test_the_worker_and_what_it_imports_later_need_no_host_module(self):
        source = (ROOT / "re_harness" / "worker.py").read_text(encoding="utf-8")
        later = {name.strip() for found in re.findall(r"^[ \t]+from \. import ([a-z_, ]+)$", source, re.M)
                 for name in found.split(",")}
        self.assertIn("catalog", later)
        modules = ["re_harness.worker"] + ["re_harness." + name for name in sorted(later)]
        result = subprocess.run([sys.executable, "-c", SCRIPT, ",".join(left_out()), ",".join(modules)], cwd=ROOT,
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
