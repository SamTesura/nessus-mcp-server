# Nessus MCP Server - Complete Installation Guide

## Required Files Checklist

Before building, make sure ALL these files are in `C:\Program Files\nessus_mcp_server\`:

### ✓ Core Files (REQUIRED)
- [ ] `nessus_mcp_server.py` - Main MCP server implementation
- [ ] `requirements.txt` - Python dependencies
- [ ] `Dockerfile` - Docker container configuration
- [ ] `nessus_mcp_config.json` - Your Nessus configuration with API keys

### ✓ Setup Files (OPTIONAL but helpful)
- [ ] `setup_nessus_mcp.py` - Configuration wizard
- [ ] `test_nessus_mcp.py` - Test suite
- [ ] `build-docker.ps1` - Build script

---

## Step-by-Step Installation

### Step 1: Create Directory Structure

```powershell
# Create main directory
New-Item -ItemType Directory -Force -Path "C:\Program Files\nessus_mcp_server"

# Navigate to directory
cd "C:\Program Files\nessus_mcp_server"
```

### Step 2: Download All Required Files

Download these files from Claude and place them in the directory:

1. **nessus_mcp_server.py** - The main server file
2. **Dockerfile** - The simplified Docker configuration
3. **requirements.txt** - Python dependencies
4. **nessus_mcp_config.json** - Pre-configured with your API keys (copy from `nessus_mcp_config.json.example`)

Optional files:
- **test_nessus_mcp.py** - For testing
- **setup_nessus_mcp.py** - Configuration wizard
- **build-docker.ps1** - Build automation

### Step 3: Verify Files Are Present

```powershell
# Check files exist
Get-ChildItem "C:\Program Files\nessus_mcp_server"
```

The config holds your API keys, and other accounts on the computer can read this folder by default. In PowerShell as Administrator, limit it to your account, the system and administrators:

```powershell
icacls "C:\Program Files\nessus_mcp_server" /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

If you open the Administrator window with a different account, write your everyday user name in place of `${env:USERNAME}`.

Expected output of the file list should show at minimum:
```
Dockerfile
nessus_mcp_server.py
requirements.txt
nessus_mcp_config.json
```

### Step 4: Build Docker Image

```powershell
# Navigate to directory
cd "C:\Program Files\nessus_mcp_server"

# Build the image
docker build --pull -t nessus-mcp-server .
```

`--pull` fetches the current `python:3.11-slim`, so the image gets the base's latest CA certificates. Rebuild this way after any CA-trust fix, such as the October 2026 eMudhra compromise; an image built earlier keeps the old trust store.

Expected output:
```
[+] Building X.Xs (10/10) FINISHED
Successfully built <image-id>
Successfully tagged nessus-mcp-server:latest
```

### Step 5: Test Docker Image

```powershell
# Test connectivity and print the Nessus certificate fingerprint
docker run --rm --add-host=host.docker.internal:host-gateway nessus-mcp-server sh -c "openssl s_client -connect host.docker.internal:8834 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256"
```

Expected: one line such as `sha256 Fingerprint=AB:CD:...:EF`. That shows the container reaches Nessus. Copy the part after `=` into `tls_fingerprint` in your config: the server then trusts exactly this certificate. To double-check it, open https://localhost:8834 in your browser and compare the SHA-256 fingerprint in its certificate viewer.

### Step 6: Configure Claude Desktop

Edit: `%APPDATA%\Claude\claude_desktop_config.json`

Add this configuration:

```json
{
  "mcpServers": {
    "nessus": {
      "command": "docker",
      "args": [
        "run",
        "--rm",
        "-i",
        "--add-host=host.docker.internal:host-gateway",
        "-v",
        "C:/Program Files/nessus_mcp_server:/app/config:ro",
        "-v",
        "C:/Users/YOUR_NAME/nessus_reports:/app/reports",
        "nessus-mcp-server"
      ]
    }
  }
}
```

**Important**: If you already have other MCP servers, add the "nessus" section inside the existing "mcpServers" object.

> The Dockerfile bakes in `NESSUS_CONFIG_PATH=/app/config/nessus_mcp_config.json`. If you mount your config at a different path or filename, override it via `-e NESSUS_CONFIG_PATH=/your/path/your_file.json` in the args.

Replace `YOUR_NAME` with your Windows user name. `:ro` keeps the container from changing the folder with your API keys. Exported reports go to the second folder; without that line they are lost when Claude closes.

### Step 7: Restart Claude Desktop

1. Quit Claude Desktop completely (File → Quit)
2. Wait 5 seconds
3. Reopen Claude Desktop
4. Wait 30-60 seconds for MCP servers to initialize

### Step 8: Verify Integration

In Claude chat, try these commands:

```
Can you check my Nessus server status?
```

```
List my Nessus scans
```

```
What scan policies are available?
```

---

## Choose what Claude may do

Both settings are in `nessus_mcp_config.json`. Without them, Claude can only read. Restart Claude Desktop after a change.

| Setting | Default | What it does |
|---|---|---|
| `read_only` | `true` | Claude can read scans and export reports. `false` also lets it create, start, pause, stop and **delete** scans |
| `allowed_targets` | `[]` (none) | The only targets Claude may scan: see below |

```json
"read_only": false,
"allowed_targets": ["192.168.1.0/24", "lab.example.com"]
```

List only what you are authorized to scan. Entries can be IPs, networks (`/24`), ranges (`10.0.0.1-20`) and hostnames. The server checks new scans, and it also asks Nessus what an existing scan targets before it starts or resumes one. It refuses scans whose targets come from a file or a group.

> **Nessus Essentials, Professional and Expert:** Tenable doesn't allow creating or starting scans directly through the API, so Nessus may refuse even when these settings allow it. Start scans in the Nessus web page and let Claude read the results.

---

## Stop or Remove the Server

The container ends when Claude Desktop closes. A scan that is running in Nessus goes on until it finishes or you stop it there. `docker ps --filter ancestor=nessus-mcp-server` should then list nothing; if it does list one, stop it with `docker stop <container-id>`.

To remove the server completely:

1. Delete the `nessus` entry from `claude_desktop_config.json` and restart Claude Desktop.
2. **Revoke the API keys.** Removing the server doesn't cancel them. In Nessus, open your account settings, go to **API Keys** and generate new ones, which cancels the old pair. Don't save the new ones anywhere.
3. Delete `nessus_mcp_config.json`, which holds the keys.
4. Remove the image: `docker rmi nessus-mcp-server`.
5. Reports stay in your `nessus_reports` folder. Delete them if you no longer need them.

---

## Quick Reference: File Contents

### Minimal File Structure
```
C:\Program Files\nessus_mcp_server\
├── Dockerfile                       (Docker build instructions)
├── nessus_mcp_server.py             (MCP server code)
├── requirements.txt                 (Python dependencies)
└── nessus_mcp_config.json           (Your API keys and settings)
```

### Complete File Structure
```
C:\Program Files\nessus_mcp_server\
├── Dockerfile
├── nessus_mcp_server.py
├── requirements.txt
├── nessus_mcp_config.json
├── setup_nessus_mcp.py              (Setup wizard)
├── test_nessus_mcp.py               (Test suite)
└── build-docker.ps1                 (Build script)
```

---

## Troubleshooting Build Errors

### Error: "test_nessus_mcp.py: not found"
**Solution**: Use the simplified Dockerfile provided (it doesn't require test file)

### Error: "nessus_mcp_server.py: not found"
**Solution**: Make sure nessus_mcp_server.py is in the build directory

### Error: "Configuration file not found. Please create nessus_mcp_config.json"
**Solution**: Place `nessus_mcp_config.json` in the directory mounted to `/app/config` inside the container (default install: `C:\Program Files\nessus_mcp_server\`). The Python server reads `NESSUS_CONFIG_PATH` (set by the Dockerfile to `/app/config/nessus_mcp_config.json`) and falls back to `~/.config/nessus-mcp/config.json` or `./nessus_mcp_config.json`.

### Error: "COPY failed"
**Solution**: Verify you're running `docker build` from the directory containing all files

### Error: "Permission denied"
**Solution**: Run PowerShell as Administrator

---

## One-Command Setup (If all files are downloaded)

```powershell
# Run as Administrator
cd "C:\Program Files\nessus_mcp_server"

# Create config (if not downloaded)
@'
{
  "url": "https://host.docker.internal:8834",
  "access_key": "YOUR_KEY_HERE",
  "secret_key": "YOUR_KEY_HERE",
  "tls_fingerprint": "PASTE_THE_NESSUS_CERTIFICATE_SHA256_FINGERPRINT",
  "read_only": true,
  "allowed_targets": [],
  "scan_defaults": {
    "policy_id": null,
    "folder_id": null,
    "scanner_id": null
  },
  "export_defaults": {
    "format": "pdf",
    "chapters": "vuln_hosts_summary"
  },
  "workflow_defaults": {
    "auto_launch": true,
    "auto_export": true,
    "cleanup_on_complete": false,
    "poll_interval": 15
  }
}
'@ | Out-File "nessus_mcp_config.json" -Encoding utf8 -NoClobber

# Build
docker build --pull -t nessus-mcp-server .

# Test connectivity and print the fingerprint to paste into tls_fingerprint
docker run --rm --add-host=host.docker.internal:host-gateway nessus-mcp-server sh -c "openssl s_client -connect host.docker.internal:8834 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256"
```

---

## Testing Without Docker (Alternative)

If Docker continues to cause issues, you can run the server directly:

```powershell
# Install dependencies
pip install -r requirements.txt

# Update nessus_mcp_config.json to use localhost
# Change "url" to "https://localhost:8834"

# Add to Claude Desktop config:
{
  "mcpServers": {
    "nessus": {
      "command": "python",
      "args": ["C:/Program Files/nessus_mcp_server/nessus_mcp_server.py"],
      "env": {
        "NESSUS_CONFIG_PATH": "C:/Program Files/nessus_mcp_server/nessus_mcp_config.json"
      }
    }
  }
}
```

---

## Changes That Can Affect Troubleshooting

### December 2026: the tools work, and start read-only

Rebuild the image and restart Claude Desktop to get this version.

- **Tools now appear in Claude.** Before, the server connected but Claude got "Method not found", because the tools were never registered.
- **Read-only by default**, and scans only reach `allowed_targets`. See [Choose what Claude may do](#choose-what-claude-may-do).
- **`mcp` 2.x is required** (`mcp>=2.3,<3`). Running without Docker, update with `pip install -r requirements.txt`.
- **The config folder is mounted read-only** (`:ro`), and reports have a folder of their own. Update both `-v` lines in `claude_desktop_config.json`: without the second one, reports are lost when Claude closes.
- **One config name everywhere:** `nessus_mcp_config.json`, with the address under `url`. The helper script and some guides said `config.json` and `nessus_url`, which the server never read.

---

## Verification Checklist

Before contacting support, verify:

- [ ] All 4 required files exist in the directory
- [ ] `nessus_mcp_config.json` has correct API keys
- [ ] `nessus_mcp_config.json` uses `"url": "https://host.docker.internal:8834"` (not `nessus_url`)
- [ ] Docker Desktop is running
- [ ] Nessus is running at https://localhost:8834
- [ ] Docker build completes without errors
- [ ] The Docker connection test prints a `sha256 Fingerprint=` line, and `tls_fingerprint` in your config matches it
- [ ] Claude Desktop config has correct JSON syntax
- [ ] Claude Desktop was fully restarted (quit and reopen)

---

## Success Indicators

You'll know it's working when:
- ✅ `docker build` completes successfully
- ✅ The Docker connection test prints the Nessus certificate fingerprint
- ✅ Claude recognizes Nessus commands
- ✅ Claude can list scans and policies
- ✅ No errors in `%APPDATA%\Claude\logs\mcp*.log`

## Next Steps After Setup

Once working, try:
1. Check results: "Show me vulnerabilities from my latest scan"
2. Generate report: "Create a PDF report of critical vulnerabilities"

With scans turned on and the target in `allowed_targets`:
3. Create a scan: "Create a basic network scan for 192.168.1.0/24"
4. Run workflow: "Run a full scan on 10.0.0.1 and summarize findings"
