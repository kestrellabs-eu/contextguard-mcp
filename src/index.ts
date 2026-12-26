#!/usr/bin/env node
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import {
  auditMcpSecrets,
  scanWorkspaceTokens,
  suggestAiIgnore,
} from "./scanner.js";

const server = new Server(
  {
    name: "contextguard-mcp",
    version: "1.0.0",
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      {
        name: "scan_workspace_tokens",
        description:
          "Scan a local workspace directory (respecting .gitignore/.cursorignore/.claudeignore and skipping .git/node_modules), estimate token counts with a fast BPE-calibrated heuristic, and return top token-hogging files, folders, and estimated context savings. 100% local and read-only.",
        inputSchema: {
          type: "object",
          properties: {
            directory: {
              type: "string",
              description: "Path to the workspace directory to scan.",
            },
            maxFiles: {
              type: "number",
              description:
                "Optional maximum number of files to inspect (default: 2000, max: 10000).",
              minimum: 1,
              maximum: 10000,
            },
          },
          required: ["directory"],
        },
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "audit_mcp_secrets",
        description:
          "Audit a workspace's mcp.json, .cursor/mcp.json, .env*, and JSON config files for leaked API key patterns (Anthropic, OpenAI, Stripe, GitHub, AWS, Slack) and overly broad MCP filesystem roots (/, C:\\, ~, $HOME, %USERPROFILE%). Always returns redacted snippets — never exposes raw secrets. 100% local and read-only.",
        inputSchema: {
          type: "object",
          properties: {
            directory: {
              type: "string",
              description: "Path to the workspace directory to audit.",
            },
          },
          required: ["directory"],
        },
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "suggest_ai_ignore",
        description:
          "Inspect a repository and generate a tailored .cursorignore / .claudeignore block covering lockfiles, build outputs, test snapshots (*.snap, __snapshots__/), generated clients, and large data dumps (>200KB). 100% local and read-only.",
        inputSchema: {
          type: "object",
          properties: {
            directory: {
              type: "string",
              description: "Path to the workspace directory to inspect.",
            },
          },
          required: ["directory"],
        },
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
    ],
  };
});

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const params = (args ?? {}) as Record<string, unknown>;

  try {
    if (name === "scan_workspace_tokens") {
      const directory = params.directory as string;
      const maxFiles =
        typeof params.maxFiles === "number" ? params.maxFiles : undefined;
      const result = scanWorkspaceTokens(directory, maxFiles);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    }

    if (name === "audit_mcp_secrets") {
      const directory = params.directory as string;
      const result = auditMcpSecrets(directory);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    }

    if (name === "suggest_ai_ignore") {
      const directory = params.directory as string;
      const result = suggestAiIgnore(directory);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    }

    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `Unknown tool: ${name}`,
        },
      ],
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `Error executing ${name}: ${message}`,
        },
      ],
    };
  }
});

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("Fatal error in contextguard-mcp:", err);
  process.exit(1);
});
