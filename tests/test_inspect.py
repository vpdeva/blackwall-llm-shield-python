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
        self.assertEqual(self.inspect(skill)[0], 2)
        self.assertEqual(self.inspect(skill)[1]["approvalAction"], "settings")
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


class SettingsApprovalTests(unittest.IsolatedAsyncioTestCase):
    async def test_settings_approval_limits_combined_permissions_at_dispatch(self):
        sys.path.insert(0, str(ROOT / "src"))
        self.addCleanup(sys.path.remove, str(ROOT / "src"))
        from blackwall_llm_shield import StrictToolDispatcher, approve_extension_in_settings, inspect_extension

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            skill = root / "skill"
            skill.mkdir()
            policy = json.loads(json.dumps(FIXTURE["policy"]))
            policy.update(workspaceId="store-a", workspaceCapabilities=["network:send"])
            options = dict(id="orders", policy_path=root / "policy.json",
                           settings_key="fixture-settings-key-not-for-production", enforce_scoped_permissions=True)

            def save():
                options["policy_path"].write_text(json.dumps(policy))

            save()
            for name, content in FIXTURE["skill"].items():
                (skill / name).write_text(content)
            combined = inspect_extension(skill, **options)
            self.assertFalse(combined["allowed"])
            self.assertEqual(combined["approvalAction"], "settings")
            self.assertEqual([finding["capabilities"] for finding in combined["findings"]],
                             [["data:read", "network:send"]])
            for name, content in FIXTURE["updatedSkill"].items():
                (skill / name).write_text(content)
            report = inspect_extension(skill, **options)
            self.assertFalse(report["allowed"])
            self.assertEqual(report["severity"], "serious")
            self.assertEqual(report["approvalAction"], "settings")
            self.assertEqual(report["reviewFingerprint"], FIXTURE["scopedApproval"]["reviewFingerprint"])
            self.assertEqual(report["findings"][0], {
                "code": "data_with_external_send",
                "capabilities": ["data:export", "network:send"],
                "message": "The extension and workspace permissions together allow data to be sent externally.",
            })

            async def approve(authorize, fingerprint=report["reviewFingerprint"]):
                return await approve_extension_in_settings(
                    skill, reviewed_fingerprint=fingerprint, granted_capabilities=["data:read"],
                    authorize_settings=authorize, **options,
                )

            with self.assertRaisesRegex(PermissionError, "settings_authorization_required"):
                await approve(lambda: False)
            with self.assertRaisesRegex(ValueError, "stale_review"):
                await approve(lambda: True, "outdated")

            async def authorize():
                return True

            approval = await approve(authorize)
            self.assertEqual(approval["settingsApproval"], FIXTURE["scopedApproval"]["signature"])
            policy["approvals"]["orders"] = {**approval, "grantedCapabilities": ["data:export", "data:read"]}
            save()
            self.assertFalse(inspect_extension(skill, **options)["allowed"])

            policy["approvals"]["orders"] = approval
            save()
            unscoped = {**options, "enforce_scoped_permissions": False}
            self.assertEqual(inspect_extension(skill, **unscoped)["reason"], "scope_enforcement_required")
            self.assertEqual(inspect_extension(skill, **options)["grantedCapabilities"], ["data:read"])

            executed = []

            def tool(capability):
                return {
                    "required_capabilities": [capability], "validate": lambda args: True,
                    "authorize": lambda args, caller: True,
                    "execute": lambda args, caller: executed.append(capability),
                }

            dispatcher = StrictToolDispatcher(
                {"lookup": tool("data:read"), "export": tool("data:export"), "send": tool("network:send")},
                get_extension_permission=lambda caller: inspect_extension(skill, **options),
            )
            caller = {"user_id": "customer", "tenant_id": "store-a", "agent_id": "support"}
            self.assertTrue((await dispatcher.dispatch({"tool": "lookup", "args": {}}, caller))["allowed"])
            for name in ("export", "send"):
                result = await dispatcher.dispatch({"tool": name, "args": {}}, caller)
                self.assertEqual(result["reason"], "extension_permission_denied")
                self.assertEqual(result["findings"][0]["code"], "tool_outside_approved_scope")
                self.assertIsNone(result["approvalAction"])
            policy["workspaceId"] = "store-b"
            save()
            result = await dispatcher.dispatch({"tool": "lookup", "args": {}}, caller)
            self.assertEqual(result["reason"], "extension_permission_denied")
            self.assertEqual(executed, ["data:read"])
            policy["allowedCapabilities"] = ["data:read"]
            save()
            denied = inspect_extension(skill, **options)
            self.assertIsNone(denied["approvalAction"])
            with self.assertRaisesRegex(PermissionError, "capability_denied"):
                await approve(authorize, denied["reviewFingerprint"])
