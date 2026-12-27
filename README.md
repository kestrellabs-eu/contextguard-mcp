# contextguard-mcp

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-Stdio%20Server-8A2BE2.svg)](https://modelcontextprotocol.io)
[![contextguard-mcp MCP server](https://glama.ai/mcp/servers/kestrellabs-eu/contextguard-mcp/badge.svg)](https://glama.ai/mcp/servers/kestrellabs-eu/contextguard-mcp)

A lightweight, **100% local, zero-API-cost** [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server that helps developers **audit AI context token bloat**, **detect leaked secrets & overly broad MCP filesystem roots**, and **generate tailored `.cursorignore` / `.claudeignore` rules** — directly from Claude Desktop, Cursor, Windsurf, or Claude Code.

> **Want real-time status-bar token meters, automatic secret guardrails, and one-click `.cursorignore` fixes right inside your IDE?**  
> Check out our companion IDE extension **[ContextGuard on Open VSX](https://open-vsx.org/extension/kestrel-labs/contextguard)** and learn more at **[contextguard.pages.dev](https://contextguard.pages.dev)**.

---

## Why `contextguard-mcp`?

- **100% local & read-only** — Zero outbound network calls, zero API keys required, never modifies your repository.
- **Safe redaction by design** — Secret findings always mask matched credentials (`sk-ant-***...9aBc`) so raw secrets are never echoed back into LLM context.
- **Fast BPE-calibrated token heuristics** — Instantly spot lockfiles, snapshots, generated clients, and data dumps eating up your context window.

---

## Tools

| Tool | Description |
| --- | --- |
| `scan_workspace_tokens` | Scans a `directory` (respecting `.gitignore`, `.cursorignore`, `.claudeignore` and skipping `.git` & `node_modules`), estimates token counts using a fast BPE-calibrated heuristic, and returns top token-hogging files, folders, and estimated context savings. Supports optional `maxFiles`. |
| `audit_mcp_secrets` | Scans `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.env*`, and JSON config files for leaked API keys (`sk-ant-`, `sk-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`) and overly broad MCP filesystem roots (`/`, `C:\`, `~`, `$HOME`, `%USERPROFILE%`). Returns structured, redacted findings. |
| `suggest_ai_ignore` | Inspects your repository and generates a ready-to-paste `.cursorignore` / `.claudeignore` block covering lockfiles, build outputs, snapshots (`*.snap`, `__snapshots__/`), generated clients, and large data dumps (`>200KB`). |

---

## Installation & Configuration

### Run from Source

```bash
git clone https://github.com/kestrellabs-eu/contextguard-mcp.git
cd contextguard-mcp
npm install
npm run build
```

### Cursor (`~/.cursor/mcp.json` or `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "contextguard": {
      "command": "node",
      "args": ["/absolute/path/to/contextguard-mcp/dist/index.js"]
    }
  }
}
```

Or via `npx` once published / installed globally:

```json
{
  "mcpServers": {
    "contextguard": {
      "command": "npx",
      "args": ["-y", "contextguard-mcp"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "contextguard": {
      "command": "node",
      "args": ["/absolute/path/to/contextguard-mcp/dist/index.js"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add contextguard -- node /absolute/path/to/contextguard-mcp/dist/index.js
```

---

## Example Prompts

Once connected, try asking your AI assistant:

- *"Run `scan_workspace_tokens` on this repo and tell me which folders are wasting the most context."*
- *"Run `audit_mcp_secrets` on my project to check for leaked API keys or overly broad MCP roots."*
- *"Use `suggest_ai_ignore` on this directory and draft a `.cursorignore` for me."*

---

## Glama MCP Server Listing

View **[kestrellabs-eu/contextguard-mcp on Glama](https://glama.ai/mcp/servers/kestrellabs-eu/contextguard-mcp)** to:

- Browse the server's tools and check its quality score
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

[![contextguard-mcp MCP server](https://glama.ai/mcp/servers/kestrellabs-eu/contextguard-mcp/badge.svg)](https://glama.ai/mcp/servers/kestrellabs-eu/contextguard-mcp)

---

## Companion IDE Extension

Pair this MCP server with **ContextGuard** for always-on token budgeting and secret protection inside VS Code, Cursor, Windsurf, and VSCodium:

- **Website:** [https://contextguard.pages.dev](https://contextguard.pages.dev)
- **Open VSX:** [https://open-vsx.org/extension/kestrel-labs/contextguard](https://open-vsx.org/extension/kestrel-labs/contextguard)

---

## License

[MIT](LICENSE) © 2026 Kestrel Labs
