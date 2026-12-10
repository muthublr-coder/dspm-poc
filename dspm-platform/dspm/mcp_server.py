"""MCP server exposing approved DSPM functions as tools (guide section 9).

Tools: presidio_scan, get_file_metadata, calculate_risk_score.

Security design:
- Tools return findings as type + position + score only; sensitive values are never returned.
- Every input is validated (ids by pattern, text by length, enums by allow-list).
- stdio transport is local to the host (the process owner is the authenticated caller).
- The optional HTTP transport requires a bearer token (DSPM_MCP_TOKEN) and binds to localhost.

Run (stdio):  python -m dspm.mcp_server
Run (HTTP):   DSPM_MCP_TOKEN=... python -m dspm.mcp_server --http --port 8765
"""
import hmac
import logging
import os
import re
import sys

from . import config, db, detect, policy, scan

try:  # mcp 2.x
    from mcp.server.mcpserver import MCPServer as _Server
    from mcp.server.mcpserver.exceptions import ToolError
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server
    from mcp.server.fastmcp.exceptions import ToolError

log = logging.getLogger("dspm")
mcp = _Server("dspm", instructions="Approved DSPM detection and risk-scoring tools. "
              "Results contain entity types and positions only, never sensitive values.")

FILE_ID_RE = re.compile(r"^FILE-[0-9a-f]{12}$")
MAX_TEXT_CHARS = 20000
MAX_FINDINGS = 200


def _check_file_id(file_id):
    if not isinstance(file_id, str) or not FILE_ID_RE.match(file_id):
        raise ToolError("file_id must look like FILE-0123456789ab")
    return file_id


def _inventory_record(file_id):
    for rec in scan.load_inventory().values():
        if rec.get("file_id") == file_id:
            return rec
    return None


@mcp.tool()
def presidio_scan(file_id: str | None = None, text: str | None = None) -> dict:
    """Run Presidio on a file's approved extracted text (by file_id) or on short supplied text.

    Provide exactly one of file_id or text. Returns entity types, categories, positions and
    confidence scores. Sensitive values are never returned.
    """
    if (file_id is None) == (text is None):
        raise ToolError("provide exactly one of file_id or text")
    if file_id is not None:
        _check_file_id(file_id)
        rec = _inventory_record(file_id)
        if not rec or not rec.get("sha256"):
            raise ToolError("unknown file_id")
        body = scan.load_staged_text(rec["sha256"])
        if body is None:
            raise ToolError("no extracted text is available for this file")
    else:
        if len(text) > MAX_TEXT_CHARS:
            raise ToolError(f"text is longer than {MAX_TEXT_CHARS} characters")
        body = text
    findings = detect.analyze_text(body)
    categories, counts = detect.summarize(findings)
    return {"file_id": file_id, "categories": categories, "entity_counts": counts,
            "findings": findings[:MAX_FINDINGS], "findings_truncated": len(findings) > MAX_FINDINGS,
            "presidio_version": detect.presidio_version()}


@mcp.tool()
def get_file_metadata(file_id: str) -> dict:
    """Return inventory metadata (name, size, hash, extraction method, status, latest
    classification) for a file id. Never returns file content."""
    _check_file_id(file_id)
    meta = db.get_file_metadata(file_id) if db.enabled() else _inventory_record(file_id)
    if not meta:
        raise ToolError("unknown file_id")
    return meta


@mcp.tool()
def calculate_risk_score(categories: list[str], exposure: str = "unknown", confidence: int = 70,
                         location: int = 50, entity_counts: dict[str, int] | None = None) -> dict:
    """Apply the DSPM risk policy.

    categories: any of PHI, PCI, Financial, PII, Confidential (empty list = nothing sensitive).
    exposure: world-readable, group-readable, owner-only or unknown.
    confidence: detection confidence 0-100. location: location criticality 0-100.
    entity_counts: optional entity type counts (government IDs raise the PII score).
    """
    bad = [c for c in categories if c not in policy.VALID_CATEGORIES]
    if bad:
        raise ToolError("unknown categories: " + ", ".join(bad))
    if exposure not in policy.EXPOSURE_SCORE:
        raise ToolError("exposure must be one of: " + ", ".join(policy.EXPOSURE_SCORE))
    for name, value in (("confidence", confidence), ("location", location)):
        if not isinstance(value, int) or not 0 <= value <= 100:
            raise ToolError(f"{name} must be an integer from 0 to 100")
    result = policy.calculate_risk(categories, entity_counts or {}, exposure, location, confidence)
    result["policy_version"] = policy.POLICY_VERSION
    return result


def _http_app(token):
    """Streamable HTTP app wrapped with a bearer-token check."""
    app = mcp.streamable_http_app()

    async def guarded(scope, receive, send):
        if scope["type"] == "http":
            supplied = dict(scope["headers"]).get(b"authorization", b"").decode()
            expected = "Bearer " + token
            if not hmac.compare_digest(supplied.encode(), expected.encode()):
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"unauthorized"})
                return
        await app(scope, receive, send)

    return guarded


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    config.setup_logging("mcp")
    if "--http" in argv:
        import uvicorn
        token = os.environ.get("DSPM_MCP_TOKEN", "")
        if len(token) < 16:
            sys.exit("Set DSPM_MCP_TOKEN to a random secret of at least 16 characters")
        port = int(argv[argv.index("--port") + 1]) if "--port" in argv else 8765
        uvicorn.run(_http_app(token), host="127.0.0.1", port=port, log_level="warning")
    else:
        mcp.run()  # stdio


if __name__ == "__main__":
    main()
