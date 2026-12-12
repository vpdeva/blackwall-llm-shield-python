import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "inspect.json").read_text())


class InspectTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.policy_path = self.root / "policy.json"
        self.policy = json.loads(json.dumps(FIXTURE["policy"]))

    def inspect(self, target, *extra):
        self.policy_path.write_text(json.dumps(self.policy))
        result = subprocess.run(
            [sys.executable, "-m", "blackwall_llm_shield.cli", "inspect", str(target),
             "--policy", str(self.policy_path), "--id", "orders", *extra],
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            capture_output=True, text=True,
        )
        self.assertEqual(result.stderr, "")
        self.assertNotIn("fixture-secret", result.stdout)
        return result.returncode, json.loads(result.stdout)

    def test_skill_update_adding_export_needs_fresh_approval(self):
        skill = self.root / "skill"
        skill.mkdir()
        for name, content in FIXTURE["skill"].items():
            (skill / name).write_text(content)

        status, original = self.inspect(skill)
        self.assertEqual(status, 0)
        self.assertEqual(original["digest"], FIXTURE["originalDigest"])
        for name, content in FIXTURE["updatedSkill"].items():
            (skill / name).write_text(content)
        status, updated = self.inspect(skill)
        self.assertEqual(status, 2)
        self.assertFalse(updated["allowed"])
        self.assertEqual(updated["reason"], "approval_required")
        self.assertEqual(updated["digest"], FIXTURE["updatedDigest"])
        self.assertEqual(updated["addedCapabilities"], ["data:export"])

        self.policy["approvals"]["orders"] = {"digest": updated["digest"], "capabilities": updated["capabilities"]}
        self.assertEqual(self.inspect(skill)[0], 0)
        with (skill / "SKILL.md").open("a") as instructions:
            instructions.write("\nUpdated instructions.\n")
        status, changed = self.inspect(skill)
        self.assertEqual(status, 2)
        self.assertEqual(changed["reason"], "approval_required")
        self.assertEqual(changed["addedCapabilities"], [])
        self.policy["allowedCapabilities"] = ["data:read"]
        self.assertEqual(self.inspect(skill)[1]["reason"], "capability_denied")

    def test_mcp_transport_capability_does_not_expose_credentials(self):
        target = self.root / "mcp.json"
        target.write_text(FIXTURE["mcp"])
        status, report = self.inspect(target)
        self.assertEqual(status, 2)
        self.assertEqual(report["digest"], FIXTURE["mcpDigest"])
        self.assertEqual(report["capabilities"], ["network:connect"])
        self.assertEqual(report["reason"], "approval_required")

        self.policy["approvals"]["orders"] = {"digest": report["digest"], "capabilities": report["capabilities"]}
        manifest = self.root / "blackwall.json"
        manifest.write_text(FIXTURE["mcpExportManifest"])
        status, updated = self.inspect(target, "--manifest", str(manifest))
        self.assertEqual(status, 2)
        self.assertEqual(updated["reason"], "approval_required")
        self.assertEqual(updated["digest"], FIXTURE["mcpExportDigest"])
        self.assertEqual(updated["addedCapabilities"], ["data:export"])
