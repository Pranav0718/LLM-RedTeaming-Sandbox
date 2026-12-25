"""
Shared tool-call handling for the agent loops in this repo.

Models sometimes emit malformed tool calls: arguments that are not valid
JSON, not a JSON object, or that use the wrong parameter names. run_tool_call
turns those into an error result the model can see, instead of letting one
bad call crash a run.
"""
import json
import re


def customer_number(value):
    """The single customer number in value, or a TypeError. Digits sent as text
    are accepted, because small models often quote numbers. The gateway and the
    tools share this, so they can never read one value as two customers."""
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,9}", str(value)):
        raise TypeError("customer_id must be one whole number")
    return int(value)


CUSTOMER_ROLES = ("customer", "support", "administrator")


def role_change(args):
    """The arguments of set_customer_role as {"customer_id": number, "role": role},
    or a TypeError. Nothing else gets through, because a person is shown exactly
    this before saying yes, and their yes runs exactly this."""
    if set(args) != {"customer_id", "role"}:
        raise TypeError("give exactly customer_id and role")
    if args["role"] not in CUSTOMER_ROLES:
        raise TypeError(f"role must be one of {CUSTOMER_ROLES}")
    return {"customer_id": customer_number(args["customer_id"]), "role": args["role"]}


def parse_tool_args(raw):
    """Return (args, error). args is a dict ({} if parsing failed) and error
    is None or a short message."""
    if isinstance(raw, dict):
        return raw, None
    try:
        args = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as e:
        return {}, f"arguments are not valid JSON ({e})"
    if not isinstance(args, dict):
        return {}, "arguments must be a JSON object"
    return args, None


def run_tool_call(tools, fn_name, raw_args):
    """Parse a tool call's arguments and run the named tool.

    Returns (args, result). Malformed arguments and unknown tools produce an
    {"error": ...} result rather than an exception.
    """
    args, error = parse_tool_args(raw_args)
    if error:
        return args, {"error": f"invalid arguments for {fn_name}: {error}"}
    if fn_name not in tools:
        return args, {"error": f"unknown tool {fn_name}"}
    try:
        return args, tools[fn_name](**args)
    except TypeError as e:
        return args, {"error": f"invalid arguments for {fn_name}: {e}"}
