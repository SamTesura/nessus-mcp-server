"""Tests for nessus_mcp_server.py: a real MCP client, the real server and a fake Nessus.

Nothing outside this machine is contacted. Needs the openssl command.

    pip install -r requirements.txt pytest
    python -m pytest tests/test_server.py
"""

import asyncio
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nessus_mcp_server import CHANGE_TOOLS, NessusClient, NessusMCPServer, TargetAllowlist  # noqa: E402

READ_TOOLS = {
    "get_server_info", "list_scans", "get_scan_details", "get_scan_status", "list_templates",
    "list_policies", "get_vulnerabilities", "get_vulnerability_details", "get_host_vulnerabilities",
    "export_scan",
}
# What the fake says each scan targets: (its settings, its last run).
OK, BAD = "10.0.0.7, lab.test", "10.0.0.7, 192.0.2.1"
SCANS = {
    1: ({"text_targets": OK}, OK),
    2: ({"text_targets": BAD}, OK),
    3: ({"text_targets": ""}, OK),
    4: ({"text_targets": OK, "file_targets": "list.txt"}, OK),
    5: ({"text_targets": OK, "target_groups": [3]}, OK),
    6: ({"text_targets": OK, "file_targets": ""}, BAD),
    7: ({"text_targets": OK}, None),
    8: ({"file_targets": "10.0.0.5"}, OK),
    9: ({"text_targets": OK, "agent_group_id": ["1"]}, OK),
}


class FakeNessus(BaseHTTPRequestHandler):
    calls = []
    status = "completed"

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or "null")
        FakeNessus.calls.append((self.command, self.path, body))
        scan = re.match(r"/(?:editor/scan|scans)/(\d+)", self.path)
        settings, last_run = SCANS.get(int(scan[1]), ({}, None)) if scan else ({}, None)
        if self.path.endswith("/download"):
            return self.reply(b"report")
        self.reply(json.dumps(
            {"nessus_version": "10.0"} if self.path == "/server/properties" else
            {"templates": [{"name": "basic", "uuid": "b"}, {"name": "discovery", "uuid": "d"}]}
            if self.path == "/editor/scan/templates" else
            {"scan": {"id": 9}} if (self.command, self.path) == ("POST", "/scans") else
            {"scans": [{"id": 1, "name": "Lab"}]} if self.path == "/scans" else
            {"file": 3} if self.path.endswith("/export") else
            {"status": "ready"} if self.path.endswith("/status") else
            {"settings": {"basic": {"inputs": [{"id": "name", "default": "x"}] + [
                {"id": name, "default": value} for name, value in settings.items()]}}}
            if self.path.startswith("/editor/") else
            {"info": {"status": self.status, "targets": last_run}, "hosts": [], "vulnerabilities": []}
        ).encode())

    def reply(self, data):
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = answer

    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def nessus(tmp_path_factory):
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                    "/CN=fake-nessus", "-keyout", key, "-out", cert], check=True, capture_output=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeNessus)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {
        "url": f"https://127.0.0.1:{server.server_port}",
        "tls_fingerprint": hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest(),
    }
    server.shutdown()


@pytest.fixture
def talk(nessus, tmp_path):
    """Start the server with a config, and return its tools and the answers to some calls."""
    def run(calls=(), encoding="utf-8", use=None, **config):
        settings = {**nessus, "access_key": "a1", "secret_key": "s1", **config}
        path = tmp_path / "config.json"
        path.write_text(json.dumps(settings), encoding=encoding)
        env = {"NESSUS_CONFIG_PATH": str(path), "NESSUS_REPORTS_DIR": str(tmp_path / "reports")}

        async def ask(client):
            return [await client.call_tool(name, arguments) for name, arguments in calls]

        async def session():
            params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "nessus_mcp_server.py")], env=env)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                await client.initialize()
                tools = {t.name: t for t in (await client.list_tools()).tools}
                FakeNessus.calls.clear()
                return tools, await (use or ask)(client)

        return asyncio.run(asyncio.wait_for(session(), 60))
    return run


def changes():
    """The requests that changed something in the fake Nessus."""
    return [(method, path) for method, path, _ in FakeNessus.calls if method != "GET"]


ALLOWED = {"read_only": False, "allowed_targets": ["10.0.0.0/24", "Lab.Test"]}


def test_tools_are_listed_and_work(talk):
    tools, (scans, details) = talk([("list_scans", {}), ("get_scan_details", {"scan_id": 1})])
    assert set(tools) == READ_TOOLS
    assert not scans.is_error and "Lab" in scans.content[0].text
    assert not details.is_error and "completed" in details.content[0].text


def test_read_only_is_the_default(talk):
    calls = [(name, {"scan_id": 1, "name": "x", "targets": "10.0.0.5"}) for name in CHANGE_TOOLS]
    _, results = talk(calls, allowed_targets=["10.0.0.0/24"])
    assert all(r.is_error and "read-only" in r.content[0].text for r in results)
    assert changes() == []


def test_unknown_template_is_refused(talk):
    scan = {"name": "x", "targets": "10.0.0.5"}
    _, results = talk([("create_scan", {**scan, "template": t}) for t in ("nope", "", "bas", "Basic")], **ALLOWED)
    assert [r.is_error for r in results] == [True, True, True, False]


def test_hints(talk):
    tools, _ = talk(**ALLOWED)
    assert set(tools) == READ_TOOLS | set(CHANGE_TOOLS)
    assert {n for n, t in tools.items() if t.annotations.read_only_hint} == READ_TOOLS - {"export_scan"}
    assert {n for n, t in tools.items() if t.annotations.destructive_hint} == {"stop_scan", "delete_scan"}


def test_new_scans_only_reach_allowed_targets(talk):
    good = {"name": "x", "targets": "10.0.0.5, lab.test"}
    bad = {"name": "x", "targets": "10.0.0.5, 192.0.2.1"}
    tools = ("create_scan", "scan_workflow", "quick_scan")
    _, results = talk([(t, bad) for t in tools] + [(t, good) for t in tools], **ALLOWED)
    assert [r.is_error for r in results] == [True] * 3 + [False] * 3
    created = [body["settings"]["text_targets"] for method, path, body in FakeNessus.calls
               if (method, path) == ("POST", "/scans")]
    assert created == ["10.0.0.5,lab.test"] * 3


@pytest.mark.parametrize("tool, action, passes", [("launch_scan", "launch", [1, 6, 7]), ("resume_scan", "resume", [1])])
def test_existing_scans_are_checked_before_they_start(talk, tool, action, passes):
    _, results = talk([(tool, {"scan_id": n}) for n in SCANS], **ALLOWED)
    assert [n for n, r in zip(SCANS, results) if not r.is_error] == passes
    assert changes() == [("POST", f"/scans/{n}/{action}") for n in passes]


def test_waiting_for_a_scan_does_not_block_other_tools(talk, monkeypatch):
    monkeypatch.setattr(FakeNessus, "status", "running")

    quick = ("quick_scan", {"targets": "10.0.0.5"})

    async def use(client):
        waiting = [asyncio.create_task(client.call_tool(*quick)) for _ in range(2)]
        while len([c for c in FakeNessus.calls if c[1].endswith("/launch")]) < 2:
            await asyncio.sleep(0.05)
        third = await client.call_tool(*quick)
        stopped = await client.call_tool("stop_scan", {"scan_id": 9})
        assert not any(task.done() for task in waiting)
        for task in waiting:
            task.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        return third, stopped

    third, stopped = talk(use=use, **ALLOWED)[1]
    assert third.is_error and "already being waited for" in third.content[0].text
    assert not stopped.is_error


@pytest.mark.parametrize("crash", [False, True])
def test_server_ends_when_the_client_leaves(crash, nessus, tmp_path, monkeypatch):
    monkeypatch.setattr(FakeNessus, "status", "running")
    path = tmp_path / "config.json"
    path.write_text(json.dumps({**nessus, "access_key": "a1", "secret_key": "s1", **ALLOWED}))
    FakeNessus.calls.clear()
    messages = [
        {"id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/call", "params": {"name": "quick_scan", "arguments": {"targets": "10.0.0.5"}}},
    ]
    with subprocess.Popen(
        [sys.executable, str(ROOT / "nessus_mcp_server.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        env={**os.environ, "NESSUS_CONFIG_PATH": str(path), "NESSUS_REPORTS_DIR": str(tmp_path / "reports")},
    ) as server:
        try:
            for message in messages:
                server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            server.stdin.flush()
            deadline = time.monotonic() + 15
            while not any(c[1].endswith("/launch") for c in FakeNessus.calls):
                assert time.monotonic() < deadline
                time.sleep(0.05)
            if crash:  # nobody reads the answer to this one
                server.stdout.close()
                server.stdin.write(b'{"jsonrpc": "2.0", "id": 3, "method": "tools/list"}\n')
            server.stdin.close()
            server.wait(8)
        finally:
            server.kill()


def test_without_allowed_targets_nothing_can_be_scanned(talk):
    _, results = talk([("create_scan", {"name": "x", "targets": "10.0.0.5"}), ("launch_scan", {"scan_id": 1})],
                      read_only=False)
    assert all(r.is_error for r in results)
    assert changes() == []


def test_arguments_are_checked(talk):
    bad = [("get_scan_details", {"scan_id": "1/../../policies"}), ("get_scan_details", {}),
           ("delete_scan", {"scan_id": True}), ("export_scan", {"scan_id": 1, "format": "../x"}), ("nope", {})]
    _, results = talk(bad, **ALLOWED)
    assert all(r.is_error for r in results)
    assert FakeNessus.calls == []


def test_reports_stay_in_their_folder(talk, tmp_path):
    names = ["../escaped", "/tmp/escaped", "a/b", "a\\b", "..", "", "line\n", "c:x", "NUL", "com1.x"]
    _, results = talk([("export_scan", {"scan_id": 1, "filename": n}) for n in names]
                      + [("export_scan", {"scan_id": 1, "filename": "Lab 1.2_final", "format": "csv"})] * 2
                      + [("export_scan", {"scan_id": 1})])
    assert [r.is_error for r in results] == [True] * len(names) + [False, True, False]
    saved = sorted(p.name for p in (tmp_path / "reports").iterdir())
    assert saved[0] == "Lab 1.2_final.csv" and re.fullmatch(r"scan_1_report_\d{8}_\d{6}\.pdf", saved[1])
    assert len(saved) == 2 and not list(tmp_path.rglob("*escaped*"))


def test_config_saved_by_powershell_is_read(talk):
    assert talk(encoding="utf-8-sig")[0]


@pytest.mark.parametrize("config", [{"read_only": "false"}, {"allowed_targets": "10.0.0.0/24"},
                                    {"allowed_targets": "10"}, {"allowed_targets": [5]},
                                    {"allowed_targets": ["http://x/"]}, {"allowed_targets": ["10.0.0"]},
])
def test_unclear_limits_stop_the_server(talk, config):
    with pytest.raises(BaseException):  # noqa: B017, PT011 - the client reports a closed connection
        talk(**config)


def test_config_mistakes_are_named_without_showing_the_keys(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="secret_key") as error:
        NessusClient("https://127.0.0.1", "abc123", "topsecret\n")
    assert "topsecret" not in str(error.value)
    (tmp_path / "config.json").write_text('{"nessus_url": "https://127.0.0.1", "access_key": "a", "secret_key": "s"}')
    monkeypatch.setenv("NESSUS_CONFIG_PATH", str(tmp_path / "config.json"))
    with pytest.raises(ValueError, match='rename it to "url"'):
        NessusMCPServer()


@pytest.mark.parametrize("targets, allowed", [
    ("10.0.0.5", True), ("10.0.0.0/25", True), ("10.0.0.1-20", True), ("10.0.0.1-10.0.0.20", True),
    ("LAB.test", True), ("10.0.0.1\n10.0.0.2", True), ("fd00::5", True),
    ("10.0.0.0/23", False), ("0.0.0.0/0", False), ("10.0.0.250-10.0.1.5", False), ("10.0.1.1", False),
    ("other.test", False), ("lab.test[192.0.2.1]", False), ("10.0.0.5;192.0.2.1", False), ("fd01::5", False),
    ("10.0.0.20-10.0.0.1", False), ("10.0.0.5-fd00::5", False), ("10.0.0.5/0.0.0.255", False),
    ("10.0.0.0/255.255.255.0", False), ("fd00::1%x[192.0.2.1]", False), ("fd00::1%1", False),
    ("my_host", True), ("10.1.0.7", True), ("10.1.0.21", False), ("", False), (" , ", False),
])
def test_allowlist(targets, allowed):
    allowlist = TargetAllowlist(["10.0.0.0/24", "Lab.Test", "fd00::/64", "10.1.0.1-20", "my_host"])
    if allowed:
        allowlist.check(targets)
    else:
        with pytest.raises((PermissionError, ValueError)):
            allowlist.check(targets)
