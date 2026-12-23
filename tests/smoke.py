"""Run the real Docker case path against a disposable benign fixture."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from unittest.mock import patch
from urllib.parse import urlencode

from re_harness import accounts, case, catalog, cli, forge, local_model, policy, runtime, server


def check_mcp(state, case_id, digest):
    requests = [
        {"method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"method": "tools/list"},
        {"method": "tools/call", "params": {"name": "artifact_summary", "arguments": {"artifact": digest}}},
        # The byte-level tools run inside the built image too.
        {"method": "tools/call", "params": {"name": "artifact_structure", "arguments": {"artifact": digest}}},
        {"method": "tools/call", "params": {"name": "carve_scan", "arguments": {"artifact": digest}}},
        {"method": "tools/call", "params": {"name": "artifact_cli",
                                          "arguments": {"artifact": digest, "command": "sha256sum"}}},
    ]
    lines = "\n".join(json.dumps({"jsonrpc": "2.0", "id": number, **request})
                      for number, request in enumerate(requests, 1)) + "\n"
    env = {**os.environ, "STATIC_RE_STATE_DIR": str(state)}
    child = subprocess.run([sys.executable, "-m", "re_harness.cli", "serve", case_id], cwd=runtime.ROOT,
                           input=lines, text=True, capture_output=True, env=env, timeout=195, check=True)
    initial, tools, *results = (json.loads(line)["result"] for line in child.stdout.splitlines())
    assert initial["protocolVersion"] == "2025-11-25" and len(tools["tools"]) == len(policy.TOOLS)
    for result in results:
        assert not result["isError"], result
    assert json.loads(results[-1]["content"][0]["text"])["summary"] == {"sha256": digest}


def forge_request(path, method, route, headers, form=None):
    """Speak HTTP over the Forge's Unix socket the way the authenticating ingress would."""
    body = urlencode(form).encode("ascii") if form else b""
    lines = [f"{method} {route} HTTP/1.1", "Host: forge", "Connection: close"]
    lines += [f"{name}: {value}" for name, value in headers.items()]
    if form:
        lines.append(f"Content-Length: {len(body)}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(195)
        sock.connect(str(path))
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
        response = http.client.HTTPResponse(sock)
        response.begin()
        return response.status, response.read().decode("utf-8"), dict(response.headers)


def forge_json(path, method, route, headers, value=None):
    body = json.dumps(value).encode("ascii") if value is not None else b""
    lines = [f"{method} {route} HTTP/1.1", "Host: forge", "Connection: close", f"Content-Length: {len(body)}"]
    lines += [f"{name}: {item}" for name, item in headers.items()]
    if value is not None:
        lines.append("Content-Type: application/json")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(195)
        sock.connect(str(path))
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
        response = http.client.HTTPResponse(sock)
        response.begin()
        return response.status, json.loads(response.read() or b"null")


def wait_task(path, prefix, headers, task):
    for _ in range(400):
        status, task = forge_json(path, "GET", f"{prefix}api/tasks/{task['id']}", headers)
        assert status == 200, status
        if task["state"] not in ("queued", "running"):
            return task
        time.sleep(0.5)
    raise AssertionError("Forge task did not finish")


def check_forge(state, case_id, digest, broker):
    """Serve the Forge on a private socket: sign-in, the app shell, API overview, a tool task, an audited pause."""
    if os.name != "posix" or not hasattr(socket, "AF_UNIX"):
        print("Skipped the Forge phase: the Forge serves only over a Unix socket on Linux.")
        return
    origin, prefix, operator = "https://forge.invalid", "/prometheus/", "smoke-operator"
    path = state / "forge.sock"
    password = secrets.token_urlsafe(18)
    accounts.complete_setup(state, operator, accounts.issue_setup(state, operator), password)
    form_type = {"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"}
    with forge.Forge(path, origin, prefix, state, {case_id}) as app:
        thread = threading.Thread(target=app.serve_forever, daemon=True)
        thread.start()
        try:
            status, _, headers = forge_request(path, "GET", prefix, {"X-Forge-Operator": operator})
            assert status == 303 and headers["Location"] == prefix + "login", status
            status, _, headers = forge_request(path, "POST", prefix + "login", form_type,
                                               {"username": operator, "password": password})
            assert status == 303 and "HttpOnly" in headers["Set-Cookie"], status
            session = {"Cookie": headers["Set-Cookie"].split(";")[0]}
            writes = {**session, "Origin": origin}
            status, body, headers = forge_request(path, "GET", prefix, session)
            assert status == 200 and "script-src 'self'" in headers["Content-Security-Policy"], status
            status, overview = forge_json(path, "GET", prefix + "api/overview", session)
            assert status == 200 and [row["id"] for row in overview["cases"]] == [case_id], overview
            assert all(row["verified"] for row in overview["apprentices"]), overview["apprentices"]
            status, reply = forge_json(path, "POST", f"{prefix}api/cases/{case_id}/tools/artifact_summary", writes,
                                       {"artifact": digest})
            assert status == 202, (status, reply)
            task = wait_task(path, prefix, session, reply["task"])
            assert task["state"] == "succeeded" and task["result"]["summary"]["format_hint"] == "ELF", task
            status, reply = forge_json(path, "POST", f"{prefix}api/cases/{case_id}/pause", writes, {})
            assert status == 200 and reply["status"] == "Paused", (status, reply)
            events = [json.loads(line) for line in (state / "cases" / case_id / "audit.jsonl")
                      .read_text(encoding="ascii").splitlines()]
            assert any(event.get("decision") == "pause" and event.get("operator") == operator and
                       event.get("via") == "forge" for event in events)
            assert runtime.load_case(state, case_id)[1]["paused"]
            status, reply = forge_json(path, "POST", f"{prefix}api/cases/{case_id}/tools/artifact_summary", writes,
                                       {"artifact": digest})
            assert wait_task(path, prefix, session, reply["task"])["state"] == "failed"
            assert broker.call({"name": "artifact_summary", "arguments": {"artifact": digest}})["isError"]
        finally:
            app.shutdown()
            thread.join(timeout=10)
    path.unlink(missing_ok=True)
    print("Verified the Forge landing page behind sign-in, the API overview, a queued tool task, "
          "an audited browser pause and refusal after pause.")

def operator(state, *argv):
    parser, handlers = cli.make_parser()
    args = parser.parse_args(argv)
    with patch.object(cli, "STATE", state):
        handlers[args.command](args)


def check_imports(state, case_id, digest, broker):
    assert broker.call({"name": "artifact_imports", "arguments": {"artifact": digest}})["isError"]
    operator(state, "grant", case_id, "artifact_imports", digest, "--audience", "mcp", "--minutes", "5")
    imports = broker.call({"name": "artifact_imports", "arguments": {"artifact": digest}})
    assert not imports["isError"], imports
    rows = json.loads(imports["content"][0]["text"])["summary"]["rows"]
    assert any(row["kind"] == "elf_needed" and row["name"].startswith("libc.so") for row in rows), rows
    print("Verified import names are withheld until an operator grant releases them.")


def check_close(state, case_id, digest, broker):
    operator(state, "close", case_id)
    _, closed = runtime.load_case(state, case_id, allow_closed=True)
    assert closed["closed"] and not closed["grants"]
    assert json.loads(cli.call_worker(closed, ["case", "verify"]))["ok"]
    for argv in (("resume", case_id), ("grant", case_id, "artifact_strings", digest)):
        try:
            operator(state, *argv)
        except runtime.RuntimeFailure as error:
            assert "closed" in str(error)
        else:
            raise AssertionError(argv)
    assert broker.call({"name": "artifact_summary", "arguments": {"artifact": digest}})["isError"]
    print("Verified an irreversible close that keeps verify and refuses changes.")


def check_catalog(baseline):
    code, raw = runtime.worker(baseline, ["catalog"], timeout=300, cap=2 * 1024 * 1024)
    assert code == 0, code
    providers = catalog.validate(json.loads(raw))
    for key, entry in catalog.PROVIDERS.items():
        if "mcp" in entry or "cli" in entry:
            assert providers[key]["status"] == "listed", (key, providers[key])
            offered = {tool["name"] for tool in providers[key]["tools"]}
            assert {value.split()[0] for value in entry["tools"].values() if value} <= offered, (key, offered)
    print("Verified the image lists every MCP server's and CLI's own tools offline.")


def execute(model=None, port=11434):
    baseline = runtime.load_baseline(runtime.STATE)
    case_id = "smoke-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory() as temp:
        state = Path(temp) / "StaticREHarness"
        state.mkdir()
        case.atomic_json(state / "baseline.json", baseline)
        try:
            probe = json.loads(cli.call_worker(baseline, ["blank"]))
            assert probe["blank"] and probe["offline"]
            check_catalog(baseline)
            with patch.object(cli, "STATE", state):
                cli.init_case(argparse.Namespace(case=case_id, title="Benign verification fixture"))
            _, record = runtime.load_case(state, case_id)
            fixture = cli.call_worker(baseline, ["fixture"])
            digest = hashlib.sha256(fixture).hexdigest()
            artifact = state / "input.bin"
            artifact.write_bytes(fixture)
            with artifact.open("rb") as source:
                admitted = json.loads(cli.call_worker(record, ["ingest", "--source", "Built-in fixture"],
                                                     source=source, writable=True))
            assert admitted["sha256"] == digest
            broker = server.Broker(state, case_id)
            result = broker.call({"name": "artifact_summary", "arguments": {"artifact": digest}})
            assert not result["isError"], result
            assert json.loads(result["content"][0]["text"])["summary"]["format_hint"] == "ELF"
            check_mcp(state, case_id, digest)
            denied = broker.call({"name": "run_ghidra_script", "arguments": {"artifact": digest}})
            assert denied["isError"]
            functions = broker.call({"name": "ghidra_functions", "arguments": {"artifact": digest}})
            assert not functions["isError"], functions
            assert json.loads(functions["content"][0]["text"])["summary"]["rows"]
            capa = broker.call({"name": "capa_triage", "arguments": {"artifact": digest}})
            assert not capa["isError"], capa
            assert json.loads(capa["content"][0]["text"])["summary"]["format"] == "elf"
            assert broker.call({"name": "yara_scan", "arguments": {"artifact": digest}})["isError"]
            rules = state / "rules.yar"
            rules.write_text('rule smoke_example { strings: $a = "example" condition: $a }\n', encoding="ascii", newline="\n")
            with patch.object(cli, "STATE", state):
                cli.import_yara_rules(argparse.Namespace(case=case_id, input=rules))
            yara = broker.call({"name": "yara_scan", "arguments": {"artifact": digest}})
            assert not yara["isError"], yara
            assert [row["rule"] for row in json.loads(yara["content"][0]["text"])["summary"]["rows"]] == ["smoke_example"]
            doc = json.loads(cli.call_worker(record, ["case", "verify"]))
            assert doc["ok"] and doc["checked"] == 1
            _, current = runtime.load_case(state, case_id)
            cli.call_worker(current, ["case", "report", *cli.report_options(current)], writable=True)
            report = cli.call_worker(current, ["export", "report.md"])
            assert b"Benign verification fixture" in report and current["image"].encode() in report
            assert current["yara_rules"]["sha256"].encode() in report
            print("Verified blank workspace, case intake, stdio MCP, broker interception, Ghidra, capa, YARA and evidence export.")
            if model:
                local_model.chat(state, case_id, port, model, "intake",
                                 f"Call artifact_summary for {digest}, then report the format and length.")
                events = [json.loads(line) for line in (state / "cases" / case_id / "audit.jsonl")
                          .read_text(encoding="ascii").splitlines()]
                assert any(event.get("audience") == "local" and event.get("tool") == "artifact_summary" and
                           event["decision"] == "completed" for event in events)
                print("Verified one completed, audited tool call from the local model.")
            check_imports(state, case_id, digest, broker)
            check_forge(state, case_id, digest, broker)
            check_close(state, case_id, digest, broker)
        finally:
            scope = runtime.case_path(state, case_id) / "scope.json"
            if scope.exists():
                record = runtime.read_json(scope)
                runtime.volume_exists(record)
                runtime.docker(record["engine"], ["volume", "rm", record["volume"]], stdout=subprocess.DEVNULL,
                               check=True, timeout=20)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model")
    parser.add_argument("--port", type=int, default=11434)
    args = parser.parse_args()
    execute(args.model, args.port)
