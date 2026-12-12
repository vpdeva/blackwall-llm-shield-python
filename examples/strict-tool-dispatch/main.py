import asyncio
import json

from blackwall_llm_shield import StrictToolDispatcher


ORDERS = {
    "order-a": {"tenant_id": "store-a", "user_id": "customer-a", "status": "shipped"},
    "order-b": {"tenant_id": "store-b", "user_id": "customer-b", "status": "processing"},
}


def visible_order(order_id, identity):
    order = ORDERS.get(order_id)
    if order and order["tenant_id"] == identity["tenant_id"] and order["user_id"] == identity["user_id"]:
        return order
    return None


dispatcher = StrictToolDispatcher({
    "lookup_order": {
        "validate": lambda args: args.keys() == {"id"} and isinstance(args["id"], str),
        "authorize": lambda args, identity: visible_order(args["id"], identity) is not None,
        "execute": lambda args, identity: {"status": visible_order(args["id"], identity)["status"]},
    },
})


async def main():
    # In a service, build this from the authenticated session and the server's agent configuration.
    identity = {"user_id": "customer-a", "tenant_id": "store-a", "agent_id": "order-support"}

    # These are completed OpenAI Responses function calls. Their names and arguments are untrusted.
    response = {
        "output": [
            {"type": "function_call", "name": "lookup_order", "arguments": '{"id":"order-a"}'},
            {"type": "function_call", "name": "lookup_order", "arguments": '{"id":"order-b"}'},
            {"type": "function_call", "name": "export_orders", "arguments": "{}"},
        ],
    }

    for item in response["output"]:
        if item["type"] != "function_call":
            continue
        try:
            args = json.loads(item["arguments"])
        except json.JSONDecodeError:
            print({"allowed": False, "reason": "invalid_arguments"})
            continue
        print(await dispatcher.dispatch({"tool": item["name"], "args": args}, identity))


if __name__ == "__main__":
    asyncio.run(main())
