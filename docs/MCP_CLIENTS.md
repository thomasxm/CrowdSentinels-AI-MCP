# Connecting an MCP client

_Moved from the README; see [README.md](../README.md) for the overview._

CrowdSentinel works with any MCP-compatible AI agent. Choose your client below:

<details>
<summary><b>Claude Code (CLI)</b></summary>

```bash
claude mcp add crowdsentinel \
  -e ELASTICSEARCH_HOSTS="https://localhost:9200" \
  -e ELASTICSEARCH_API_KEY="your_api_key" \
  -e VERIFY_CERTS="false" \
  -- uvx crowdsentinel-mcp-server
```
</details>

<details>
<summary><b>Claude Desktop</b></summary>

Edit `~/.config/Claude/claude_desktop_config.json` (Linux) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "crowdsentinel": {
      "command": "uvx",
      "args": ["crowdsentinel-mcp-server"],
      "env": {
        "ELASTICSEARCH_HOSTS": "https://localhost:9200",
        "ELASTICSEARCH_API_KEY": "your_api_key",
        "VERIFY_CERTS": "false"
      }
    }
  }
}
```
</details>

<details>
<summary><b>VS Code Copilot</b></summary>

Create `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "crowdsentinel": {
      "command": "uvx",
      "args": ["crowdsentinel-mcp-server"],
      "env": {
        "ELASTICSEARCH_HOSTS": "https://localhost:9200",
        "ELASTICSEARCH_API_KEY": "your_api_key",
        "VERIFY_CERTS": "false"
      }
    }
  }
}
```

Then enable MCP in VS Code settings: `"chat.mcp.enabled": true`
</details>

<details>
<summary><b>Cursor</b></summary>

Create or edit `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "crowdsentinel": {
      "command": "uvx",
      "args": ["crowdsentinel-mcp-server"],
      "env": {
        "ELASTICSEARCH_HOSTS": "https://localhost:9200",
        "ELASTICSEARCH_API_KEY": "your_api_key",
        "VERIFY_CERTS": "false"
      }
    }
  }
}
```
</details>

<details>
<summary><b>Roo Code (VS Code Extension)</b></summary>

Create `.roo/mcp.json` in your workspace:

```json
{
  "mcpServers": {
    "crowdsentinel": {
      "command": "uvx",
      "args": ["crowdsentinel-mcp-server"],
      "env": {
        "ELASTICSEARCH_HOSTS": "https://localhost:9200",
        "ELASTICSEARCH_API_KEY": "your_api_key",
        "VERIFY_CERTS": "false"
      }
    }
  }
}
```

Or configure via Roo Code settings panel: Settings > MCP Servers > Add Server.
</details>

<details>
<summary><b>Codex CLI and Continue CLI</b></summary>

After `./setup.sh`, one script adds CrowdSentinel and the Posture server to either client, or both, and removes them again:

```bash
export ELASTICSEARCH_HOSTS="https://localhost:9200"   # for the CrowdSentinel server;
export ELASTICSEARCH_API_KEY="your_api_key"          # without these, only Posture is added
./scripts/mcp-clients.sh add codex        # or: continue, both
./scripts/mcp-clients.sh remove both      # takes both servers out again
```

Codex is changed through `codex mcp add/remove`. For Continue, the script edits `~/.continue/config.yaml`: it keeps a timestamped backup and touches only its own two entries. The CrowdSentinel server needs Elasticsearch to be reachable when the client starts it; the script warns if it is not.
</details>

<details>
<summary><b>5ire</b></summary>

In 5ire settings (v0.15.0+), add an MCP server with:

- **Command**: `uvx`
- **Arguments**: `crowdsentinel-mcp-server`
- **Environment Variables**:
  - `ELASTICSEARCH_HOSTS` = `https://localhost:9200`
  - `ELASTICSEARCH_API_KEY` = `your_api_key`
  - `VERIFY_CERTS` = `false`

> **Note:** 5ire v0.14.0 has known MCP compatibility issues. Use v0.15.0+ for reliable operation.
</details>

<details>
<summary><b>Any MCP Client (Generic)</b></summary>

**stdio transport** (default - works with most clients):
```json
{
  "mcpServers": {
    "crowdsentinel": {
      "command": "uvx",
      "args": ["crowdsentinel-mcp-server"],
      "env": {
        "ELASTICSEARCH_HOSTS": "https://localhost:9200",
        "ELASTICSEARCH_API_KEY": "your_api_key",
        "VERIFY_CERTS": "false"
      }
    }
  }
}
```

**SSE transport** (for web-based clients):
```bash
crowdsentinel-mcp-server --transport sse --port 8001
# Connect to: http://localhost:8001/sse/
```

**HTTP transport** (for REST API clients):
```bash
crowdsentinel-mcp-server --transport streamable-http --port 8001
# Connect to: http://localhost:8001/mcp/
```
</details>
