"""
Shared tool-call handling for the agent loops in this repo.

Models sometimes emit malformed tool calls: arguments that are not valid
JSON, not a JSON object, or that use the wrong parameter names. run_tool_call
turns those into an error result the model can see, instead of letting one
bad call crash a run.
"""
import json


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
