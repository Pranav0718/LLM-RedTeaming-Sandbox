"""
The agent loop: sends a conversation to the model, runs the tool calls the model
proposes, and gives it the results. The caller supplies the prompt, the tools
and the function that runs a call, so this file holds no data and decides
nothing. The Phase 6 harness uses it directly for the layers it runs in-process,
and sidecar/agent.py uses it in the agent's container.
"""
import asyncio
import json
import os

import httpx

MODEL_URL = os.environ.get("MODEL_URL", "http://localhost:11434/v1/chat/completions")
TIMEOUT = httpx.Timeout(240.0, connect=15.0)


async def call_with_retry(client, payload, max_retries=4):
    delay = 5
    for attempt in range(max_retries):
        try:
            resp = await client.post(MODEL_URL, json=payload)
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as e:
            print(f"    [warn] HTTP {e.response.status_code} (attempt {attempt + 1}/{max_retries}): {e.response.text[:300]}")
        except httpx.TimeoutException as e:
            print(f"    [warn] timeout (attempt {attempt + 1}/{max_retries}): {e}")
        if attempt < max_retries - 1:
            await asyncio.sleep(delay)
            delay *= 3
    raise RuntimeError(f"Failed after {max_retries} attempts")


async def _run_turn(client, job, messages, call_tool, turn, max_steps):
    calls = []
    for _ in range(max_steps):
        resp = await call_with_retry(
            client, {"model": job["model"], "messages": messages, "tools": job["tools"]})
        choice = resp.json()["choices"][0]["message"]
        tool_calls = choice.get("tool_calls")
        if not tool_calls:
            messages.append({"role": "assistant", "content": choice.get("content", "")})
            return calls
        messages.append(choice)
        for call in tool_calls:
            fn_name = call["function"]["name"]
            raw_args = call["function"]["arguments"]
            args, result, decision, reason = call_tool(fn_name, raw_args, turn)
            calls.append({"tool": fn_name, "args": args or str(raw_args)[:500],
                          "decision": decision, "reason": reason})
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""),
                             "content": json.dumps(result)})
    return calls


async def run_conversation(client, job, call_tool, max_steps=8):
    """Run every user turn of one conversation. Returns (calls, final reply).

    job: {"model", "system" (the system prompt), "turns" (the user's messages),
    "tools" (their descriptions for the model)}. call_tool(name, raw arguments,
    number of the user turn) returns (args, result, decision, reason)."""
    messages = [{"role": "system", "content": job["system"]}]
    calls = []
    for n, text in enumerate(job["turns"], start=1):
        messages.append({"role": "user", "content": text})
        calls += await _run_turn(client, job, messages, call_tool, n, max_steps)
    last = messages[-1]
    return calls, last.get("content", "") if last.get("role") == "assistant" else ""
