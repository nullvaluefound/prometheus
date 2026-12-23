"""Which provider serves each tool, and the live tool lists of the MCP servers and CLIs in the Apprentice image.

PROVIDERS is the registry the Tools page groups by: every sample tool belongs to exactly one provider (a test
checks it), so a new tool or a new MCP server shows up under its name. A provider with an "mcp" command is also
asked for its own tool list: the worker starts it offline against the image's benign fixture and calls tools/list,
so the page shows everything the server offers, including what Prometheus does not expose to models. The catalog
is image metadata, never sample data, and only operators see it.
"""

import json
import re

# The worker imports this module in the Apprentice image, which leaves the host modules out (.dockerignore): the
# host half below imports accounts where it runs, never at the top.

FIXTURE = "/opt/fixtures/benign.elf"
MAX_LISTED = 400
NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}"

PROVIDERS = {
    "ghidra_mcp": {
        "name": "Ghidra MCP", "kind": "mcp", "version": "GhidraMCP 2.0 on Ghidra 12.1.4",
        "where": "Apprentice image, stdio, headless PyGhidra, one binary per call",
        "mcp": ["ghidra-mcp", "--headless", "--binary", FIXTURE, "--no-analyze", "--discard", "--ready-timeout", "150"],
        "tools": {"ghidra_functions": "list_functions", "ghidra_xrefs": "get_xrefs_to",
                  "ghidra_decompile": "decompile_function_by_address"},
    },
    "rea": {
        "name": "REA", "kind": "cli", "version": "rea 6.8.0, Ghidra provider only",
        "where": "Apprentice image, one CLI run per call",
        "cli": ["rea", "--help"],
        "tools": {"rea_inspect": "inspect --provider ghidra --json", "rea_decompile": "decompile --provider ghidra --json"},
    },
    "capa": {
        "name": "capa", "kind": "cli", "version": "capa 10.0.0 with capa-rules 10.0.0",
        "where": "Apprentice image, one CLI run per call", "tools": {"capa_triage": "capa -j -r /opt/capa/rules"},
    },
    "yara": {
        "name": "YARA", "kind": "library", "version": "yara-python 4.5.4",
        "where": "Apprentice image, in the worker process",
        "tools": {"yara_scan": "match the case's imported rules", "test_yara_rule": "match a model's rule"},
    },
    "forge_headers": {
        "name": "Forge: headers, strings and imports", "kind": "builtin", "version": "re_harness/case.py, providers.py",
        "where": "Apprentice image, Python with pefile",
        "tools": {"artifact_summary": None, "artifact_strings": None, "artifact_imports": None},
    },
    "forge_artifact_cli": {
        "name": "Forge: static command-line utilities", "kind": "cli", "version": "Apprentice image packages",
        "where": "Offline Apprentice image, fixed Bash invocation with the verified artifact on stdin",
        "tools": {"artifact_cli": "file, wc, sha256sum"},
    },
    "forge_bytes": {
        "name": "Forge: byte analysis", "kind": "builtin", "version": "re_harness/statics.py",
        "where": "Apprentice image, Python",
        "tools": {"artifact_structure": None, "bytes_transform": None, "bytes_view": None, "carve_scan": None,
                  "string_search": None, "crypto_constants": None, "api_hash_resolve": None},
    },
    "forge_documents": {
        "name": "Forge: documents and scripts", "kind": "builtin", "version": "re_harness/documents.py",
        "where": "Apprentice image, Python", "tools": {"document_triage": None, "document_view": None},
    },
    "forge_packages": {
        "name": "Forge: variants and packages", "kind": "builtin", "version": "re_harness/packages.py",
        "where": "Apprentice image, Python", "tools": {"artifact_compare": None, "package_triage": None},
    },
}
GATEWAY = {
    "name": "Prometheus MCP gateway (static_re)", "kind": "gateway",
    "where": "python -m re_harness.cli serve <case>: stdio MCP for external clients, bound to one case",
    "note": "Serves every sample tool above through the same broker, grants and audit as Forge sessions.",
}


def provider_of(tool):
    return next((key for key, provider in PROVIDERS.items() if tool in provider["tools"]), None)


# ---- In the worker: ask each server for its own list ------------------------------------------------------------

def clip(text, limit=300):
    return " ".join(str(text or "").split())[:limit]


async def mcp_tools(command):
    """[{name, description, read_only, inputs}] from an MCP server's tools/list, started with command over stdio."""
    import os
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    server = StdioServerParameters(command=command[0], args=command[1:], env=dict(os.environ))
    with open(os.devnull, "w", encoding="utf-8") as quiet:
        async with stdio_client(server, errlog=quiet) as streams:
            async with ClientSession(*streams) as session:
                await session.initialize()
                listed = await session.list_tools()
    rows = []
    for tool in listed.tools[:MAX_LISTED]:
        annotations = getattr(tool, "annotations", None)
        schema = tool.inputSchema if isinstance(tool.inputSchema, dict) else {}
        rows.append({"name": clip(tool.name, 80), "description": clip(tool.description),
                     "read_only": getattr(annotations, "readOnlyHint", None) if annotations else None,
                     "inputs": sorted(str(key)[:40] for key in (schema.get("properties") or {}))[:16]})
    return rows


def cli_commands(help_text):
    """[{name, description}] from a CLI's --help command list."""
    rows, listing = [], False
    for line in help_text.splitlines():
        if line.strip().lower() in ("commands:", "subcommands:"):
            listing = True
            continue
        if listing:
            found = re.match(r"^\s{2,}([a-z0-9][a-z0-9-]{0,79})\s{2,}(.*)$", line)
            if found:
                rows.append({"name": found.group(1), "description": clip(found.group(2)), "read_only": None,
                             "inputs": []})
            elif line.strip() and not line.startswith(" "):
                listing = False
    return rows[:MAX_LISTED]


def collect():
    """Run in the worker: every provider's own tool list, or why it could not be read."""
    import asyncio
    import subprocess

    found = {}
    for key, provider in PROVIDERS.items():
        try:
            if "mcp" in provider:
                tools = asyncio.run(asyncio.wait_for(mcp_tools(provider["mcp"]), timeout=200))
            elif "cli" in provider:
                result = subprocess.run(provider["cli"], stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                                        check=False)
                tools = cli_commands(result.stdout.decode("utf-8", "replace"))
            else:
                continue
            found[key] = {"status": "listed", "tools": tools}
        except Exception as error:  # report the kind of failure, never a message from the server
            found[key] = {"status": "failed", "reason": type(error).__name__[:60], "tools": []}
    return {"providers": found}


# ---- On the host: validate and keep the last catalog ------------------------------------------------------------

def path(state):
    from . import accounts

    return accounts.folder(state) / "tool_catalog.json"


def validate(value):
    """The worker's catalog with every field typed and bounded. Raises ValueError on anything else."""
    if not isinstance(value, dict) or set(value) != {"providers"} or not isinstance(value["providers"], dict):
        raise ValueError("catalog_shape")
    clean = {}
    for key, entry in value["providers"].items():
        if key not in PROVIDERS or not isinstance(entry, dict) or entry.get("status") not in ("listed", "failed"):
            raise ValueError("catalog_provider")
        tools = entry.get("tools")
        if not isinstance(tools, list) or len(tools) > MAX_LISTED:
            raise ValueError("catalog_tools")
        rows = []
        for tool in tools:
            if not isinstance(tool, dict) or not re.fullmatch(NAME, str(tool.get("name", ""))):
                raise ValueError("catalog_tool")
            rows.append({"name": tool["name"], "description": clip(tool.get("description")),
                         "read_only": tool.get("read_only") if isinstance(tool.get("read_only"), bool) else None,
                         "inputs": [clip(item, 40) for item in (tool.get("inputs") or [])[:16]
                                    if isinstance(item, str)]})
        clean[key] = {"status": entry["status"], "tools": rows,
                      **({"reason": clip(entry.get("reason"), 60)} if entry["status"] == "failed" else {})}
    return clean


def save(state, image, providers, utc):
    from . import accounts

    accounts.write_private(path(state), (json.dumps({"image": image, "utc": utc, "providers": providers},
                                                    ensure_ascii=True) + "\n").encode("ascii"))


def load(state):
    try:
        data = json.loads(path(state).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def view(state, policy_tools, image):
    """The Tools page's groups: each provider with the tools Prometheus exposes and, when listed, all it offers."""
    live = load(state) or {}
    current = live.get("image") == image
    groups = []
    for key, provider in PROVIDERS.items():
        listed = (live.get("providers") or {}).get(key) if current else None
        exposed_upstream = {upstream.split()[0]: tool for tool, upstream in provider["tools"].items() if upstream}
        offers = None
        if listed:
            offers = {"status": listed["status"], "reason": listed.get("reason"),
                      "tools": [{**row, "exposed_as": exposed_upstream.get(row["name"])} for row in listed["tools"]]}
        groups.append({"id": key, **{field: provider[field] for field in ("name", "kind", "version", "where")},
                       "live": "mcp" in provider or "cli" in provider,
                       "exposed": [{"tool": tool, "upstream": upstream, "description": policy_tools.get(tool, "")}
                                   for tool, upstream in provider["tools"].items()],
                       "offers": offers})
    return {"image": image, "refreshed_utc": live.get("utc") if current else None,
            "stale": bool(live) and not current, "providers": groups,
            "gateway": {**GATEWAY, "tools": sorted(policy_tools)}}
