import fs from "node:fs";
import path from "node:path";

export interface FileTokenStat {
  path: string;
  bytes: number;
  estimatedTokens: number;
  ignorableCandidate: boolean;
  reason?: string;
}

export interface FolderTokenStat {
  folder: string;
  fileCount: number;
  bytes: number;
  estimatedTokens: number;
}

export interface TokenScanResult {
  directory: string;
  filesScanned: number;
  truncatedAtMaxFiles: boolean;
  skippedBinaryFiles: number;
  totalBytes: number;
  totalEstimatedTokens: number;
  estimatedSavingsTokens: number;
  estimatedSavingsPercent: number;
  topFiles: FileTokenStat[];
  topFolders: FolderTokenStat[];
  topIgnorableCandidates: FileTokenStat[];
}

export interface SecurityFinding {
  severity: "critical" | "high" | "medium";
  category: "leaked_secret" | "overly_broad_root";
  rule: string;
  file: string;
  line: number;
  redactedSnippet: string;
  recommendation: string;
}

export interface SecretAuditResult {
  directory: string;
  filesScanned: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    totalFindings: number;
  };
  findings: SecurityFinding[];
}

export interface SuggestIgnoreResult {
  directory: string;
  existingIgnoreFiles: string[];
  detectedCategories: {
    lockfiles: string[];
    buildOutputs: string[];
    snapshots: string[];
    generatedClients: string[];
    largeDataDumps: Array<{ path: string; sizeKB: number; estimatedTokens: number }>;
  };
  estimatedBytesSaved: number;
  estimatedTokensSaved: number;
  suggestedIgnoreBlock: string;
}

const ALWAYS_SKIP_DIRS = new Set([".git", "node_modules"]);

const BINARY_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif",
  ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov", ".avi", ".mkv", ".flac",
  ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst",
  ".woff", ".woff2", ".ttf", ".otf", ".eot",
  ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".o", ".a", ".lib",
  ".class", ".jar", ".pyc", ".pyo", ".sqlite", ".sqlite3", ".db", ".icns",
]);

const LOCKFILE_NAMES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lockb",
  "bun.lock",
  "Cargo.lock",
  "poetry.lock",
  "Pipfile.lock",
  "Gemfile.lock",
  "composer.lock",
  "go.sum",
  "flake.lock",
]);

const BUILD_DIR_NAMES = new Set([
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "out",
  "target",
  "coverage",
  ".turbo",
  ".cache",
  ".parcel-cache",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".venv",
  "venv",
  "vendor",
  ".gradle",
]);

const GENERATED_DIR_NAMES = new Set([
  "generated",
  "__generated__",
  ".generated",
]);

const DATA_DUMP_EXTENSIONS = new Set([
  ".json",
  ".csv",
  ".tsv",
  ".sql",
  ".xml",
  ".ndjson",
  ".jsonl",
  ".log",
  ".har",
  ".dump",
  ".parquet",
  ".avro",
]);

interface SecretPattern {
  rule: string;
  severity: "critical" | "high";
  regex: RegExp;
  prefixLen: number;
  recommendation: string;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    rule: "anthropic_api_key",
    severity: "critical",
    regex: /\bsk-ant-[A-Za-z0-9_-]{12,}\b/g,
    prefixLen: 7,
    recommendation: "Rotate this Anthropic API key immediately and inject it via environment variables outside tracked config files.",
  },
  {
    rule: "stripe_live_key",
    severity: "critical",
    regex: /\bsk_live_[A-Za-z0-9]{12,}\b/g,
    prefixLen: 8,
    recommendation: "Revoke and rotate this Stripe live secret key immediately.",
  },
  {
    rule: "github_fine_grained_pat",
    severity: "critical",
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    prefixLen: 11,
    recommendation: "Revoke this GitHub fine-grained personal access token and use scoped runtime env vars.",
  },
  {
    rule: "github_classic_pat",
    severity: "critical",
    regex: /\bghp_[A-Za-z0-9]{20,}\b/g,
    prefixLen: 4,
    recommendation: "Revoke this GitHub personal access token immediately and move credentials to a secret manager.",
  },
  {
    rule: "aws_access_key_id",
    severity: "critical",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    prefixLen: 4,
    recommendation: "Deactivate this AWS IAM access key and prefer short-lived STS/SSO credentials.",
  },
  {
    rule: "slack_bot_token",
    severity: "high",
    regex: /\bxoxb-[0-9A-Za-z-]{10,}\b/g,
    prefixLen: 5,
    recommendation: "Rotate this Slack bot token in the Slack App dashboard and remove it from config files.",
  },
  {
    rule: "openai_or_generic_sk_key",
    severity: "critical",
    regex: /\bsk-(?!ant-)[A-Za-z0-9_-]{16,}\b/g,
    prefixLen: 4,
    recommendation: "Rotate this API key immediately and pass it via secure runtime environment injection.",
  },
];

const BROAD_ROOT_EXACT = new Set([
  "/",
  "\\",
  "c:\\",
  "c:/",
  "d:\\",
  "d:/",
  "~",
  "~/",
  "~\\",
  "$home",
  "${home}",
  "%userprofile%",
  "/users",
  "/home",
  "/root",
  "c:\\users",
  "c:/users",
]);

/**
 * Validates and resolves a directory path safely.
 */
export function validateDirectory(inputDir: string): string {
  if (typeof inputDir !== "string" || inputDir.trim().length === 0) {
    throw new Error("Parameter 'directory' must be a non-empty string path.");
  }
  if (inputDir.includes("\0")) {
    throw new Error("Parameter 'directory' contains invalid null bytes.");
  }
  const resolved = path.resolve(inputDir.trim());
  if (!fs.existsSync(resolved)) {
    throw new Error(`Directory does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Path is not a directory: ${resolved}`);
  }
  return resolved;
}

interface IgnoreRule {
  regex: RegExp;
  negated: boolean;
  dirOnly: boolean;
}

function globToRegex(pattern: string): RegExp {
  const anchored = pattern.includes("/");
  let p = pattern.startsWith("/") ? pattern.slice(1) : pattern;
  let regexStr = "";
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === "*") {
      if (p[i + 1] === "*") {
        if (p[i + 2] === "/") {
          regexStr += "(?:.*/)?";
          i += 2;
        } else {
          regexStr += ".*";
          i += 1;
        }
      } else {
        regexStr += "[^/]*";
      }
    } else if (ch === "?") {
      regexStr += "[^/]";
    } else if (".+^${}()|[]\\".includes(ch)) {
      regexStr += "\\" + ch;
    } else {
      regexStr += ch;
    }
  }
  if (anchored) {
    return new RegExp(`^${regexStr}(?:/.*)?$`);
  }
  return new RegExp(`(?:^|/)${regexStr}(?:/.*)?$`);
}

function loadIgnoreRules(rootDir: string, filenames: string[]): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const name of filenames) {
    const fullPath = path.join(rootDir, name);
    if (!fs.existsSync(fullPath)) continue;
    try {
      const content = fs.readFileSync(fullPath, "utf8");
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        let negated = false;
        let pattern = line;
        if (pattern.startsWith("!")) {
          negated = true;
          pattern = pattern.slice(1);
        }
        let dirOnly = false;
        if (pattern.endsWith("/")) {
          dirOnly = true;
          pattern = pattern.slice(0, -1);
        }
        if (!pattern) continue;
        rules.push({ regex: globToRegex(pattern), negated, dirOnly });
      }
    } catch {
      // Ignore unreadable ignore files
    }
  }
  return rules;
}

function isIgnoredByRules(relPosixPath: string, isDir: boolean, rules: IgnoreRule[]): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) {
      // Still matches files inside an ignored directory via (?:/.*)?
      if (rule.regex.test(relPosixPath)) {
        ignored = !rule.negated;
      }
      continue;
    }
    if (rule.regex.test(relPosixPath)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

function toPosix(relPath: string): string {
  return relPath.split(path.sep).join("/");
}

function isLikelyBinary(filePath: string, sampleBuffer: Buffer): boolean {
  const ext = path.extname(filePath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return true;
  const checkLen = Math.min(sampleBuffer.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (sampleBuffer[i] === 0) return true;
  }
  return false;
}

/**
 * Fast BPE-calibrated token estimator.
 * Reads up to 256KB for large files and extrapolates to full file size.
 */
function estimateTokensFromSample(sampleText: string, sampleBytes: number, totalBytes: number): number {
  if (totalBytes === 0 || sampleBytes === 0) return 0;
  const chars = sampleText.length;
  // Count word-like runs and punctuation/symbol clusters (which split into extra BPE tokens in code/JSON)
  let wordTokens = 0;
  let symbolTokens = 0;
  let inWord = false;
  for (let i = 0; i < chars; i++) {
    const c = sampleText.charCodeAt(i);
    const isAlphaNum =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 95;
    if (isAlphaNum) {
      if (!inWord) {
        wordTokens++;
        inWord = true;
      }
    } else {
      inWord = false;
      if (c > 32) {
        symbolTokens++;
      }
    }
  }
  // Hybrid BPE heuristic calibrated against cl100k_base / o200k_base on code + JSON + prose
  const sampleTokens = Math.max(
    Math.ceil(chars / 4.2),
    Math.ceil(chars * 0.16 + wordTokens * 0.65 + symbolTokens * 0.42)
  );
  if (totalBytes <= sampleBytes) {
    return sampleTokens;
  }
  return Math.ceil(sampleTokens * (totalBytes / sampleBytes));
}

function readSampleSync(filePath: string, maxBytes: number): { buffer: Buffer; totalBytes: number } {
  const stat = fs.statSync(filePath);
  const totalBytes = stat.size;
  if (totalBytes === 0) {
    return { buffer: Buffer.alloc(0), totalBytes: 0 };
  }
  const toRead = Math.min(totalBytes, maxBytes);
  const fd = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.allocUnsafe(toRead);
    const bytesRead = fs.readSync(fd, buffer, 0, toRead, 0);
    return { buffer: buffer.subarray(0, bytesRead), totalBytes };
  } finally {
    fs.closeSync(fd);
  }
}

function classifyIgnorableCandidate(relPosix: string, bytes: number): { ignorable: boolean; reason?: string } {
  const base = path.posix.basename(relPosix);
  if (LOCKFILE_NAMES.has(base)) {
    return { ignorable: true, reason: "lockfile" };
  }
  if (base.endsWith(".snap") || relPosix.includes("__snapshots__/")) {
    return { ignorable: true, reason: "test snapshot" };
  }
  if (base.endsWith(".min.js") || base.endsWith(".min.css") || base.endsWith(".map")) {
    return { ignorable: true, reason: "minified/sourcemap asset" };
  }
  if (
    base.includes(".generated.") ||
    base.includes(".gen.") ||
    base.endsWith(".pb.go") ||
    base.endsWith("_pb2.py")
  ) {
    return { ignorable: true, reason: "generated code" };
  }
  const parts = relPosix.split("/");
  for (const part of parts.slice(0, -1)) {
    if (BUILD_DIR_NAMES.has(part)) {
      return { ignorable: true, reason: `build/cache output (${part}/)` };
    }
    if (GENERATED_DIR_NAMES.has(part)) {
      return { ignorable: true, reason: `generated directory (${part}/)` };
    }
  }
  if (bytes >= 100 * 1024) {
    const ext = path.posix.extname(base).toLowerCase();
    if (DATA_DUMP_EXTENSIONS.has(ext)) {
      return { ignorable: true, reason: `large data/log file (${Math.round(bytes / 1024)}KB)` };
    }
  }
  return { ignorable: false };
}

/**
 * Tool 1: scan_workspace_tokens
 */
export function scanWorkspaceTokens(directory: string, maxFiles = 2000): TokenScanResult {
  const rootDir = validateDirectory(directory);
  const limit = Math.max(1, Math.min(10000, Math.floor(maxFiles || 2000)));
  const ignoreRules = loadIgnoreRules(rootDir, [".gitignore", ".cursorignore", ".claudeignore"]);

  const fileStats: FileTokenStat[] = [];
  const folderMap = new Map<string, FolderTokenStat>();
  let skippedBinaryFiles = 0;
  let truncatedAtMaxFiles = false;

  const stack: string[] = [rootDir];

  while (stack.length > 0) {
    const currentDir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);
      const relPosix = toPosix(path.relative(rootDir, fullPath));

      if (entry.isDirectory()) {
        if (ALWAYS_SKIP_DIRS.has(entry.name)) continue;
        if (isIgnoredByRules(relPosix, true, ignoreRules)) continue;
        stack.push(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      if (isIgnoredByRules(relPosix, false, ignoreRules)) continue;

      if (fileStats.length >= limit) {
        truncatedAtMaxFiles = true;
        break;
      }

      try {
        const { buffer, totalBytes } = readSampleSync(fullPath, 256 * 1024);
        if (isLikelyBinary(fullPath, buffer)) {
          skippedBinaryFiles++;
          continue;
        }
        const sampleText = buffer.toString("utf8");
        const estimatedTokens = estimateTokensFromSample(sampleText, buffer.length, totalBytes);
        const { ignorable, reason } = classifyIgnorableCandidate(relPosix, totalBytes);

        fileStats.push({
          path: relPosix,
          bytes: totalBytes,
          estimatedTokens,
          ignorableCandidate: ignorable,
          ...(reason ? { reason } : {}),
        });

        const topFolder = relPosix.includes("/") ? relPosix.split("/")[0] + "/" : "(root)";
        const existing = folderMap.get(topFolder) ?? {
          folder: topFolder,
          fileCount: 0,
          bytes: 0,
          estimatedTokens: 0,
        };
        existing.fileCount++;
        existing.bytes += totalBytes;
        existing.estimatedTokens += estimatedTokens;
        folderMap.set(topFolder, existing);
      } catch {
        // Skip unreadable files
      }
    }

    if (truncatedAtMaxFiles) break;
  }

  let totalBytes = 0;
  let totalEstimatedTokens = 0;
  let estimatedSavingsTokens = 0;

  for (const f of fileStats) {
    totalBytes += f.bytes;
    totalEstimatedTokens += f.estimatedTokens;
    if (f.ignorableCandidate) {
      estimatedSavingsTokens += f.estimatedTokens;
    }
  }

  const topFiles = [...fileStats]
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens)
    .slice(0, 15);

  const topFolders = [...folderMap.values()]
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens)
    .slice(0, 10);

  const topIgnorableCandidates = fileStats
    .filter((f) => f.ignorableCandidate)
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens)
    .slice(0, 10);

  const estimatedSavingsPercent =
    totalEstimatedTokens > 0
      ? Math.round((estimatedSavingsTokens / totalEstimatedTokens) * 1000) / 10
      : 0;

  return {
    directory: rootDir,
    filesScanned: fileStats.length,
    truncatedAtMaxFiles,
    skippedBinaryFiles,
    totalBytes,
    totalEstimatedTokens,
    estimatedSavingsTokens,
    estimatedSavingsPercent,
    topFiles,
    topFolders,
    topIgnorableCandidates,
  };
}

function redactToken(raw: string, prefixLen: number): string {
  if (raw.length <= prefixLen + 4) {
    return `${raw.slice(0, Math.min(prefixLen, raw.length))}***[REDACTED]`;
  }
  const prefix = raw.slice(0, prefixLen);
  const suffix = raw.slice(-4);
  return `${prefix}***...${suffix}`;
}

function redactLineSecrets(line: string): string {
  let redacted = line;
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    redacted = redacted.replace(pattern.regex, (match) => redactToken(match, pattern.prefixLen));
  }
  const trimmed = redacted.trim();
  return trimmed.length > 140 ? trimmed.slice(0, 137) + "..." : trimmed;
}

function isAuditTargetFile(relPosix: string): { target: boolean; isMcpJson: boolean } {
  const base = path.posix.basename(relPosix).toLowerCase();
  if (LOCKFILE_NAMES.has(path.posix.basename(relPosix))) {
    return { target: false, isMcpJson: false };
  }
  if (
    base === "mcp.json" ||
    base === ".mcp.json" ||
    base === "claude_desktop_config.json" ||
    relPosix.toLowerCase().endsWith(".cursor/mcp.json") ||
    relPosix.toLowerCase().endsWith(".vscode/mcp.json")
  ) {
    return { target: true, isMcpJson: true };
  }
  if (base === ".env" || base.startsWith(".env.")) {
    return { target: true, isMcpJson: false };
  }
  if (base.endsWith(".json")) {
    return { target: true, isMcpJson: false };
  }
  return { target: false, isMcpJson: false };
}

function isBroadFilesystemRoot(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (BROAD_ROOT_EXACT.has(lower)) return true;
  // Windows drive root like E:\ or E:/
  if (/^[a-z]:[\\/]?$/i.test(trimmed)) return true;
  return false;
}

function findLineNumber(lines: string[], needle: string): number {
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function inspectMcpJsonForBroadRoots(
  parsed: unknown,
  relPosix: string,
  lines: string[],
  findings: SecurityFinding[]
): void {
  if (!parsed || typeof parsed !== "object") return;
  const obj = parsed as Record<string, unknown>;
  const servers =
    (obj.mcpServers as Record<string, unknown> | undefined) ??
    (obj.servers as Record<string, unknown> | undefined);

  if (!servers || typeof servers !== "object") return;

  for (const [serverName, serverCfg] of Object.entries(servers)) {
    if (!serverCfg || typeof serverCfg !== "object") continue;
    const cfg = serverCfg as Record<string, unknown>;
    const valuesToCheck: string[] = [];

    if (Array.isArray(cfg.args)) {
      for (const a of cfg.args) {
        if (typeof a === "string") valuesToCheck.push(a);
      }
    }
    if (typeof cfg.cwd === "string") {
      valuesToCheck.push(cfg.cwd);
    }
    if (Array.isArray(cfg.roots)) {
      for (const r of cfg.roots) {
        if (typeof r === "string") valuesToCheck.push(r);
      }
    }
    if (Array.isArray(cfg.allowedDirectories)) {
      for (const r of cfg.allowedDirectories) {
        if (typeof r === "string") valuesToCheck.push(r);
      }
    }
    if (cfg.env && typeof cfg.env === "object") {
      for (const v of Object.values(cfg.env as Record<string, unknown>)) {
        if (typeof v === "string") valuesToCheck.push(v);
      }
    }

    for (const val of valuesToCheck) {
      if (isBroadFilesystemRoot(val)) {
        findings.push({
          severity: "high",
          category: "overly_broad_root",
          rule: "overly_broad_mcp_filesystem_root",
          file: relPosix,
          line: findLineNumber(lines, val),
          redactedSnippet: `server "${serverName}" grants root path "${val}"`,
          recommendation:
            "Restrict MCP server filesystem access to a dedicated project subdirectory instead of a drive root or home directory.",
        });
      }
    }
  }
}

/**
 * Tool 2: audit_mcp_secrets
 */
export function auditMcpSecrets(directory: string): SecretAuditResult {
  const rootDir = validateDirectory(directory);
  const findings: SecurityFinding[] = [];
  let filesScanned = 0;
  const maxFileBytes = 2 * 1024 * 1024; // 2MB safety cap

  const stack: string[] = [rootDir];

  while (stack.length > 0) {
    const currentDir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);
      const relPosix = toPosix(path.relative(rootDir, fullPath));

      if (entry.isDirectory()) {
        if (ALWAYS_SKIP_DIRS.has(entry.name) || BUILD_DIR_NAMES.has(entry.name)) continue;
        stack.push(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      const { target, isMcpJson } = isAuditTargetFile(relPosix);
      if (!target) continue;

      try {
        const stat = fs.statSync(fullPath);
        if (stat.size === 0 || stat.size > maxFileBytes) continue;
        const content = fs.readFileSync(fullPath, "utf8");
        if (content.includes("\0")) continue;
        filesScanned++;

        const lines = content.split(/\r?\n/);

        // 1. Secret pattern scan (always redacted!)
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          for (const pattern of SECRET_PATTERNS) {
            pattern.regex.lastIndex = 0;
            if (pattern.regex.test(line)) {
              findings.push({
                severity: pattern.severity,
                category: "leaked_secret",
                rule: pattern.rule,
                file: relPosix,
                line: i + 1,
                redactedSnippet: redactLineSecrets(line),
                recommendation: pattern.recommendation,
              });
            }
          }
        }

        // 2. Overly broad MCP filesystem root scan
        if (isMcpJson || content.includes('"mcpServers"') || content.includes('"servers"')) {
          try {
            const parsed: unknown = JSON.parse(content);
            inspectMcpJsonForBroadRoots(parsed, relPosix, lines, findings);
          } catch {
            // Invalid JSON, skip structural check
          }
        }
      } catch {
        // Skip unreadable files
      }
    }
  }

  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    totalFindings: findings.length,
  };

  return {
    directory: rootDir,
    filesScanned,
    summary,
    findings,
  };
}

/**
 * Tool 3: suggest_ai_ignore
 */
export function suggestAiIgnore(directory: string): SuggestIgnoreResult {
  const rootDir = validateDirectory(directory);
  const existingIgnoreFiles: string[] = [];
  for (const name of [".cursorignore", ".claudeignore", ".gitignore"]) {
    if (fs.existsSync(path.join(rootDir, name))) {
      existingIgnoreFiles.push(name);
    }
  }

  const lockfiles = new Set<string>();
  const buildOutputs = new Set<string>();
  const snapshots = new Set<string>();
  const generatedClients = new Set<string>();
  const largeDataDumps: Array<{ path: string; sizeKB: number; estimatedTokens: number }> = [];

  let estimatedBytesSaved = 0;
  let estimatedTokensSaved = 0;

  const stack: string[] = [rootDir];
  let visited = 0;
  const maxEntries = 10000;

  while (stack.length > 0 && visited < maxEntries) {
    const currentDir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      visited++;
      const fullPath = path.join(currentDir, entry.name);
      const relPosix = toPosix(path.relative(rootDir, fullPath));

      if (entry.isDirectory()) {
        if (ALWAYS_SKIP_DIRS.has(entry.name)) continue;

        if (BUILD_DIR_NAMES.has(entry.name)) {
          buildOutputs.add(`${relPosix}/`);
          // Don't recurse deeply into huge build dirs, just record the pattern
          continue;
        }
        if (entry.name === "__snapshots__") {
          snapshots.add("**/__snapshots__/");
          continue;
        }
        if (GENERATED_DIR_NAMES.has(entry.name)) {
          generatedClients.add(`${relPosix}/`);
          continue;
        }
        stack.push(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;

      try {
        const stat = fs.statSync(fullPath);
        const bytes = stat.size;
        const base = entry.name;
        const ext = path.extname(base).toLowerCase();

        if (LOCKFILE_NAMES.has(base)) {
          lockfiles.add(base);
          estimatedBytesSaved += bytes;
          estimatedTokensSaved += Math.ceil(bytes / 3.8);
          continue;
        }

        if (base.endsWith(".snap")) {
          snapshots.add("**/*.snap");
          estimatedBytesSaved += bytes;
          estimatedTokensSaved += Math.ceil(bytes / 3.8);
          continue;
        }

        if (
          base.includes(".generated.") ||
          base.includes(".gen.") ||
          base.endsWith(".pb.go") ||
          base.endsWith("_pb2.py") ||
          base.endsWith(".min.js") ||
          base.endsWith(".min.css") ||
          base.endsWith(".js.map") ||
          base.endsWith(".d.ts.map")
        ) {
          if (base.includes(".generated.")) generatedClients.add("**/*.generated.*");
          else if (base.includes(".gen.")) generatedClients.add("**/*.gen.*");
          else if (base.endsWith(".pb.go")) generatedClients.add("**/*.pb.go");
          else if (base.endsWith("_pb2.py")) generatedClients.add("**/*_pb2.py");
          else if (base.endsWith(".min.js")) generatedClients.add("**/*.min.js");
          else if (base.endsWith(".min.css")) generatedClients.add("**/*.min.css");
          else generatedClients.add("**/*.map");
          estimatedBytesSaved += bytes;
          estimatedTokensSaved += Math.ceil(bytes / 3.6);
          continue;
        }

        // Large data dumps (>200KB)
        if (bytes > 200 * 1024 && !BINARY_EXTENSIONS.has(ext)) {
          const estTokens = Math.ceil(bytes / 3.7);
          largeDataDumps.push({
            path: relPosix,
            sizeKB: Math.round(bytes / 1024),
            estimatedTokens: estTokens,
          });
          estimatedBytesSaved += bytes;
          estimatedTokensSaved += estTokens;
        }
      } catch {
        // Ignore unreadable files
      }
    }
  }

  largeDataDumps.sort((a, b) => b.sizeKB - a.sizeKB);

  const sections: string[] = [
    "# Generated by contextguard-mcp (https://contextguard.pages.dev)",
    "# Copy into .cursorignore and/or .claudeignore to cut AI token bloat & protect secrets",
    "",
    "# Secrets & local env files (always keep out of AI context)",
    ".env",
    ".env.*",
    "!.env.example",
  ];

  const sortedLockfiles = [...lockfiles].sort();
  if (sortedLockfiles.length > 0) {
    sections.push("", "# Lockfiles", ...sortedLockfiles);
  } else {
    sections.push("", "# Lockfiles (preventive defaults)", "package-lock.json", "yarn.lock", "pnpm-lock.yaml");
  }

  const sortedBuilds = [...buildOutputs].sort();
  if (sortedBuilds.length > 0) {
    sections.push("", "# Build outputs & caches", ...sortedBuilds);
  } else {
    sections.push("", "# Build outputs & caches (preventive defaults)", "dist/", "build/", "coverage/");
  }

  const sortedSnapshots = [...snapshots].sort();
  if (sortedSnapshots.length > 0) {
    sections.push("", "# Test snapshots", ...sortedSnapshots);
  }

  const sortedGenerated = [...generatedClients].sort();
  if (sortedGenerated.length > 0) {
    sections.push("", "# Generated clients & bundles", ...sortedGenerated);
  }

  if (largeDataDumps.length > 0) {
    sections.push(
      "",
      "# Large data files (>200KB)",
      ...largeDataDumps.slice(0, 25).map((d) => `${d.path}  # ${d.sizeKB}KB (~${d.estimatedTokens.toLocaleString("en-US")} tokens)`)
    );
  }

  return {
    directory: rootDir,
    existingIgnoreFiles,
    detectedCategories: {
      lockfiles: sortedLockfiles,
      buildOutputs: sortedBuilds,
      snapshots: sortedSnapshots,
      generatedClients: sortedGenerated,
      largeDataDumps: largeDataDumps.slice(0, 25),
    },
    estimatedBytesSaved,
    estimatedTokensSaved,
    suggestedIgnoreBlock: sections.join("\n") + "\n",
  };
}
