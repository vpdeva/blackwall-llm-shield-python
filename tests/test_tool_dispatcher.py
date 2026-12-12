from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blackwall_llm_shield import StrictToolDispatcher


IDENTITY = {"user_id": "user-1", "tenant_id": "store-a", "agent_id": "support"}


class StrictToolDispatcherTests(unittest.IsolatedAsyncioTestCase):
    async def test_validates_calls_and_identity_before_any_tool_runs(self):
        executed = []

        async def authorize(args, caller):
            return args["id"] == "order-a" and caller["tenant_id"] == "store-a"

        lookup = {
            "validate": lambda args: args.keys() == {"id"} and isinstance(args["id"], str),
            "authorize": authorize,
            "execute": lambda args, caller: executed.append(args["id"]),
        }
        dispatcher = StrictToolDispatcher({
            "lookupOrder": lookup,
            "exportOrders": {**lookup, "requires_approval": True},
        })

        for call, caller, reason in [
            ({"tool": "unknown", "args": {}}, IDENTITY, "unknown_tool"),
            ({"tool": "lookupOrder", "args": {"id": "order-a"}, "identity": IDENTITY}, None, "missing_identity"),
            ({"tool": "lookupOrder", "args": {"id": 42}}, IDENTITY, "invalid_arguments"),
            ({"tool": "lookupOrder", "args": {"id": "order-b"}}, IDENTITY, "forbidden"),
            ({"tool": "exportOrders", "args": {"id": "order-a"}}, IDENTITY, "approval_required"),
        ]:
            with self.subTest(reason=reason):
                self.assertEqual(await dispatcher.dispatch(call, caller), {"allowed": False, "reason": reason})
        self.assertEqual(executed, [])
        result = await dispatcher.dispatch_mcp({
            "method": "tools/call", "params": {"name": "lookupOrder", "arguments": {"id": "order-a"}},
        }, IDENTITY)
        self.assertEqual(result, {"allowed": True, "result": None})
        self.assertEqual(executed, ["order-a"])

    async def test_contains_policy_failures_and_uses_only_server_side_approval(self):
        executed = []
        approved = {"order-a"}

        def authorize(args, caller):
            if args["id"] == "unavailable":
                raise RuntimeError("private backend details")
            return True

        def consume_approval(args, caller):
            if args["id"] not in approved or caller["user_id"] != "user-1":
                return False
            approved.remove(args["id"])
            return True

        dispatcher = StrictToolDispatcher({
            "exportOrders": {
                "validate": lambda args: True,
                "authorize": authorize,
                "requires_approval": True,
                "consume_approval": consume_approval,
                "execute": lambda args, caller: executed.append(args["id"]),
            },
        })
        self.assertEqual(await dispatcher.dispatch({"tool": "exportOrders", "args": {"id": "unavailable"}}, IDENTITY),
                         {"allowed": False, "reason": "policy_error"})
        call = {"tool": "exportOrders", "args": {"id": "order-a"}}
        self.assertTrue((await dispatcher.dispatch(call, IDENTITY))["allowed"])
        self.assertEqual(await dispatcher.dispatch({**call, "approved": True}, IDENTITY),
                         {"allowed": False, "reason": "approval_required"})
        self.assertEqual(executed, ["order-a"])

    async def test_keeps_policy_and_execution_on_the_same_argument_snapshot(self):
        args = {"record": {"id": "order-a"}}

        async def validate(candidate):
            args["record"]["id"] = "order-b"
            candidate["record"]["id"] = "order-c"
            return True

        dispatcher = StrictToolDispatcher({
            "lookupOrder": {
                "validate": validate,
                "authorize": lambda candidate, caller: candidate["record"]["id"] == "order-a",
                "execute": lambda candidate, caller: candidate["record"]["id"],
            },
        })
        self.assertEqual(await dispatcher.dispatch({"tool": "lookupOrder", "args": args}, IDENTITY),
                         {"allowed": True, "result": "order-a"})
        self.assertEqual(await dispatcher.dispatch_mcp({
            "method": "tools/call",
            "params": {"name": "lookupOrder", "arguments": args, "identity": IDENTITY},
        }), {"allowed": False, "reason": "missing_identity"})

    async def test_rechecks_extension_permissions_after_async_tool_policy_and_approval(self):
        for revoke_at in ("authorize", "consume_approval"):
            with self.subTest(revoke_at=revoke_at):
                grants = ["data:read"]
                executions = []

                async def authorize(args, caller):
                    if revoke_at == "authorize":
                        grants.clear()
                    return True

                async def consume_approval(args, caller):
                    if revoke_at == "consume_approval":
                        grants.clear()
                    return True

                dispatcher = StrictToolDispatcher({
                    "lookup": {
                        "required_capabilities": ["data:read"], "validate": lambda args: True,
                        "authorize": authorize, "requires_approval": True, "consume_approval": consume_approval,
                        "execute": lambda args, caller: executions.append(args),
                    },
                }, get_extension_permission=lambda caller: {"allowed": True, "grantedCapabilities": grants})
                result = await dispatcher.dispatch({"tool": "lookup", "args": {}}, IDENTITY)
                self.assertEqual(result.get("reason"), "extension_permission_denied")
                self.assertEqual(executions, [])
