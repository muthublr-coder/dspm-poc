"""Demo MCP client: starts the DSPM MCP server over stdio and calls each tool.

Run:  python -m dspm.mcp_client_demo
"""
import asyncio
import json
import os
import sys

from mcp import Client, StdioServerParameters

from . import config, scan


def show(title, result):
    print(f"\n== {title}")
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        text = " ".join(getattr(c, "text", "") for c in result.content)
        print("   ERROR (expected for bad input):", text[:160])
        return
    data = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if data is None:
        data = [getattr(c, "text", "") for c in result.content]
    print(json.dumps(data, indent=2)[:900])


async def safe_call(client, name, args):
    try:
        return await client.call_tool(name, args)
    except Exception as exc:  # some SDK versions raise instead of returning an error result
        class E:
            is_error = True
            content = [type("T", (), {"text": str(exc)})()]
        return E()


async def main():
    params = StdioServerParameters(command=sys.executable, args=["-m", "dspm.mcp_server"],
                                   env=dict(os.environ))
    async with Client(params) as client:
        tools = await client.list_tools()
        print("Tools:", [t.name for t in tools.tools])
        records = [r for r in scan.load_inventory().values() if r.get("status") == "ok"]
        if records:
            rec = records[0]
            show(f"presidio_scan(file_id) for {rec['name']}",
                 await safe_call(client, "presidio_scan", {"file_id": rec["file_id"]}))
            show("get_file_metadata", await safe_call(client, "get_file_metadata", {"file_id": rec["file_id"]}))
        show("presidio_scan(text)", await safe_call(
            client, "presidio_scan", {"text": "Patient John Doe, card 4111 1111 1111 1111, diagnosed with diabetes."}))
        show("calculate_risk_score", await safe_call(
            client, "calculate_risk_score",
            {"categories": ["PHI", "PII"], "exposure": "world-readable", "confidence": 70}))
        show("calculate_risk_score (owner-only)", await safe_call(
            client, "calculate_risk_score",
            {"categories": ["PHI", "PII"], "exposure": "owner-only", "confidence": 70}))
        print("\n-- invalid inputs should be rejected --")
        show("bad file_id", await safe_call(client, "get_file_metadata", {"file_id": "../../etc/passwd"}))
        show("both file_id and text", await safe_call(client, "presidio_scan", {"file_id": "FILE-000000000000", "text": "x"}))
        show("unknown category", await safe_call(client, "calculate_risk_score", {"categories": ["SECRET"]}))
        show("confidence out of range", await safe_call(client, "calculate_risk_score", {"categories": ["PII"], "confidence": 500}))
        show("text too long", await safe_call(client, "presidio_scan", {"text": "a" * 25000}))


if __name__ == "__main__":
    asyncio.run(main())
