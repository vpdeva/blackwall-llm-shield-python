"""Opt-in enforcement at the point where a host application executes agent tools."""

from copy import deepcopy
from inspect import isawaitable
from typing import Any, Dict, Optional


async def _resolve(value: Any) -> Any:
    return await value if isawaitable(value) else value


def _deny(reason: str) -> Dict[str, Any]:
    return {"allowed": False, "reason": reason}


class StrictToolDispatcher:
    """Execute registered tools using policy and identity supplied by the host."""

    def __init__(self, tools: Optional[Dict[str, Dict[str, Any]]] = None, *, get_extension_permission: Any = None):
        if get_extension_permission is not None and not callable(get_extension_permission):
            raise TypeError("get_extension_permission must be callable")
        self._get_extension_permission = get_extension_permission
        self._tools: Dict[str, Dict[str, Any]] = {}
        for name, tool in (tools or {}).items():
            if not isinstance(name, str) or not name.strip() or not all(
                callable(tool.get(key)) for key in ("validate", "authorize", "execute")
            ):
                raise TypeError("Every registered tool requires validation, authorization, and execution callbacks")
            if type(tool.get("requires_approval", False)) is not bool:
                raise TypeError("requires_approval must be a boolean")
            self._tools[name] = dict(tool)
            if get_extension_permission is not None:
                required = tool.get("required_capabilities")
                if not isinstance(required, list) or not required or not all(
                    isinstance(capability, str) and capability.strip() for capability in required
                ):
                    raise TypeError("Every scoped tool must declare its required capabilities")
                self._tools[name]["required_capabilities"] = list(required)

    async def dispatch(self, call: Any, identity: Any = None) -> Dict[str, Any]:
        if type(call) is not dict or not isinstance(call.get("tool"), str):
            return _deny("invalid_call")
        tool = self._tools.get(call["tool"])
        if tool is None:
            return _deny("unknown_tool")
        if type(identity) is not dict or not all(
            isinstance(identity.get(key), str) and identity[key].strip()
            for key in ("user_id", "tenant_id", "agent_id")
        ):
            return _deny("missing_identity")
        if type(call.get("args")) is not dict:
            return _deny("invalid_arguments")

        try:
            args = deepcopy(call["args"])
            caller = deepcopy(identity)

            # Each policy callback gets a copy so it cannot change the call being authorized.
            if await _resolve(tool["validate"](deepcopy(args))) is not True:
                return _deny("invalid_arguments")
            if await _resolve(tool["authorize"](deepcopy(args), deepcopy(caller))) is not True:
                return _deny("forbidden")
            if self._get_extension_permission is not None:
                denied = await self._check_extension_permission(tool, caller)
                if denied:
                    return denied
            if tool.get("requires_approval"):
                consume_approval = tool.get("consume_approval")
                if not callable(consume_approval) or await _resolve(
                    consume_approval(deepcopy(args), deepcopy(caller))
                ) is not True:
                    return _deny("approval_required")
                if self._get_extension_permission is not None:
                    denied = await self._check_extension_permission(tool, caller)
                    if denied:
                        return denied
        except Exception:
            return _deny("policy_error")

        return {"allowed": True, "result": await _resolve(tool["execute"](args, caller))}

    async def _check_extension_permission(self, tool, caller):
        report = await _resolve(self._get_extension_permission(deepcopy(caller)))
        if not isinstance(report, dict):
            return _deny("extension_permission_denied")
        if report.get("allowed") is not True:
            return {
                **_deny("extension_permission_denied"),
                "findings": report.get("findings", []), "approvalAction": report.get("approvalAction"),
            }
        grants = report.get("grantedCapabilities")
        if not isinstance(grants, list):
            grants = []
        missing = [name for name in tool["required_capabilities"] if name not in grants]
        if missing:
            return {
                **_deny("extension_permission_denied"), "approvalAction": None,
                "findings": [{
                    "code": "tool_outside_approved_scope", "capabilities": missing,
                    "message": "This tool requires permissions outside the approved scope.",
                }],
            }
        return None

    async def dispatch_mcp(self, message: Any, identity: Any = None) -> Dict[str, Any]:
        if type(message) is not dict or message.get("method") != "tools/call" or type(message.get("params")) is not dict:
            return _deny("invalid_call")
        params = message["params"]
        return await self.dispatch({"tool": params.get("name"), "args": params.get("arguments", {})}, identity)
