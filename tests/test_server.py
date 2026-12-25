"""Tests for nessus_mcp_server.py: a real MCP client, the real server and a fake Nessus.

Nothing outside this machine is contacted. Needs the openssl command.

    pip install -r requirements.txt pytest
    python -m pytest tests/test_server.py
"""

import asyncio
import hashlib
import json
import re
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nessus_mcp_server import CHANGE_TOOLS, TargetAllowlist  # noqa: E402

READ_TOOLS = {
    "get_server_info", "list_scans", "get_scan_details", "get_scan_status", "list_templates",
    "list_policies", "get_vulnerabilities", "get_vulnerability_details", "get_host_vulnerabilities",
    "export_scan",
}
# What the fake says each scan targets: (in its settings, in its last run).
SCANS = {
    1: ("10.0.0.5", None),
    2: ("192.0.2.1", None),
    3: (None, "10.0.0.7, lab.test"),
    4: (None, None),
    5: ("10.0.0.5", "192.0.2.1"),
    6: ("10.0.0.5,192.0.2.1", None),
}


class FakeNessus(BaseHTTPRequestHandler):
    calls = []

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or "null")
        FakeNessus.calls.append((self.command, self.path, body))
        scan = re.match(r"/(?:editor/scan|scans)/(\d+)", self.path)
        settings, last_run = SCANS.get(int(scan[1]), (None, None)) if scan else (None, None)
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
            {"settings": {"basic": {"inputs": [{"id": "name", "default": "x"},
                                               {"id": "text_targets", "default": settings}]}}}
            if self.path.startswith("/editor/") else
            {"info": {"status": "completed", "targets": last_run}, "hosts": [], "vulnerabilities": []}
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
    def run(calls=(), encoding="utf-8", **config):
        path = tmp_path / "config.json"
        path.write_text(json.dumps({**nessus, "access_key": "a", "secret_key": "s", **config}), encoding=encoding)
        env = {"NESSUS_CONFIG_PATH": str(path), "NESSUS_REPORTS_DIR": str(tmp_path / "reports")}

        async def session():
            params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "nessus_mcp_server.py")], env=env)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                await client.initialize()
                tools = {t.name: t for t in (await client.list_tools()).tools}
                FakeNessus.calls.clear()
                return tools, [await client.call_tool(name, arguments) for name, arguments in calls]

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


@pytest.mark.parametrize("tool, action", [("launch_scan", "launch"), ("resume_scan", "resume")])
def test_existing_scans_are_checked_before_they_start(talk, tool, action):
    _, results = talk([(tool, {"scan_id": n}) for n in SCANS], **ALLOWED)
    assert [n for n, r in zip(SCANS, results) if not r.is_error] == [1, 3]
    assert changes() == [("POST", f"/scans/1/{action}"), ("POST", f"/scans/3/{action}")]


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
    names = ["../escaped", "/tmp/escaped", "a/b", "a\\b", "..", "", "line\n", "c:x"]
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
                                    {"allowed_targets": ["http://x/"]}])
def test_unclear_limits_stop_the_server(talk, config):
    with pytest.raises(BaseException):  # noqa: B017, PT011 - the client reports a closed connection
        talk(**config)


@pytest.mark.parametrize("targets, allowed", [
    ("10.0.0.5", True), ("10.0.0.0/25", True), ("10.0.0.1-20", True), ("10.0.0.1-10.0.0.20", True),
    ("LAB.test", True), ("10.0.0.1\n10.0.0.2", True), ("fd00::5", True),
    ("10.0.0.0/23", False), ("0.0.0.0/0", False), ("10.0.0.250-10.0.1.5", False), ("10.0.1.1", False),
    ("other.test", False), ("lab.test[192.0.2.1]", False), ("10.0.0.5;192.0.2.1", False), ("fd01::5", False),
    ("10.0.0.20-10.0.0.1", False), ("10.0.0.5-fd00::5", False), ("", False), (" , ", False),
])
def test_allowlist(targets, allowed):
    allowlist = TargetAllowlist(["10.0.0.0/24", "Lab.Test", "fd00::/64"])
    if allowed:
        allowlist.check(targets)
    else:
        with pytest.raises((PermissionError, ValueError)):
            allowlist.check(targets)
