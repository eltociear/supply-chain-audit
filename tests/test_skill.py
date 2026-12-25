"""The bundled skill, the marketplace and the docs must stay in step with the CLI."""
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import sca  # noqa: E402
import sync_skill  # noqa: E402
from skills_data import SKILLS  # noqa: E402

SKILL = os.path.join(ROOT, "skills", "supply-chain-audit")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class SkillTest(unittest.TestCase):
    def test_bundle_is_current(self):
        self.assertEqual(sync_skill.main(check=True), 0, "run: python3 scripts/sync_skill.py")

    def test_bundled_copy_runs(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(SKILL, "scripts", "sca.py"), "list", "--json"],
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_table_names_every_ecosystem(self):
        table = "".join(x for x in read("skills", "supply-chain-audit", "SKILL.md").splitlines(True) if x.startswith("|"))
        used = set(re.findall(r"`([a-z-]+) [^`]+`", table))
        self.assertEqual(used, set(sca.ADAPTERS))

    def test_documented_commands_are_preapproved(self):
        text = read("skills", "supply-chain-audit", "SKILL.md")
        allowed = re.search(r'Bash\((python3 .*) \*\)', text).group(1)
        commands = [x for x in text.splitlines() if x.startswith("python3 ")]
        self.assertTrue(commands)
        for c in commands:
            self.assertTrue(c.startswith(allowed + " "), c)

    def test_versions_agree(self):
        plugin = json.loads(read("skills", "supply-chain-audit", ".claude-plugin", "plugin.json"))
        self.assertEqual(plugin["version"], sca.__version__)
        self.assertIn("@v%s " % sca.__version__, read("README.md"))

    def test_marketplace_lists_every_scanner(self):
        names = {p["name"] for p in json.loads(read(".claude-plugin", "marketplace.json"))["plugins"]}
        self.assertEqual(names, set(SKILLS) | {"supply-chain-audit", "skill-audit", "secrets-audit"})
        self.assertEqual(set(SKILLS), {a["repo"] for a in sca.ADAPTERS.values()})


if __name__ == "__main__":
    unittest.main()
