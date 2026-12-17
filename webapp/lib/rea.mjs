// Runs the real REA CLI (the rea-agents npm package) as a child process and
// exposes a curated catalog of commands that are safe to run on a shared
// server: static readers that never execute the target, plus the browser
// commands driven against this server's own headless Chromium.
import { spawn, execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
export const REA_ENTRY = path.join(
  path.dirname(require.resolve("rea-agents/package.json")),
  "scripts",
  "rea.mjs",
);
export const REA_VERSION = require("rea-agents/package.json").version;

// Static, execution-free commands. Each takes a local path as its first
// positional argument unless noted in PATHLESS.
const STATIC_COMMANDS = [
  "inspect-artifact", "extract-artifact", "audit-release-exposure",
  "inspect-binary-hardening", "inspect-byte-entropy", "inspect-file-strings",
  "inspect-elf-dependencies", "inspect-elf-notes", "inspect-elf-debug-link",
  "inspect-elf-unwind-ranges", "inspect-dwarf-units", "inspect-native-exports",
  "inspect-native-initializers", "inspect-pe-imports", "inspect-pe-certificates",
  "inspect-pe-load-config", "inspect-pe-overlay", "inspect-pe-resources",
  "inspect-pe-unwind-ranges", "inspect-go-binary", "inspect-rust-binary",
  "identify-native-toolchain", "inspect-gpu-code-objects", "inspect-model-artifact",
  "inspect-managed-artifact", "inspect-managed-members",
  "inspect-managed-native-boundaries", "inventory-managed-features",
  "recover-protobuf-descriptors", "inspect-baml", "inspect-android-package",
  "inspect-apk-signature", "search-android-classes", "inspect-android-class",
  "trace-android-references", "inspect-android-jni-bindings",
  "identify-flutter-build", "inspect-dart-aot", "analyze-javascript-application",
  "recover-javascript-sources", "inspect-electron-fuses", "inspect-v8-code-cache",
  "inspect-python-pyc", "inspect-python-wheel", "inspect-deb-package",
  "inspect-nuget-nupkg", "inspect-vsix-package", "inspect-oci-image-layout",
  "inspect-maven-gradle-metadata", "inspect-api-contract", "inspect-firmware-regions",
  "inspect-firmware-architecture-candidates", "inspect-firmware-vector-table",
  "inspect-firmware-mmio", "extract-firmware", "inspect-uefi-firmware",
  "inspect-uefi-nvram", "extract-uefi-firmware", "inspect-devicetree",
  "inspect-esp-nvs", "inspect-kernel-module", "inspect-kernel-build-config",
  "inspect-erlang-beam", "inspect-il2cpp-metadata", "inspect-labview-artifact",
  "inspect-uniffi-library", "inspect-windows-shortcut", "inspect-apple-ips",
  "inspect-evtx-archive", "inspect-sqlite-database", "inspect-pcap-capture",
  "inspect-web-network-capture", "inspect-playwright-trace", "inspect-keyed-archive",
  "decode-interface-builder", "trace-dylib-resolution", "inspect-macho-function-starts",
  "inspect-desktop-application", "inspect-evm-interface", "inspect-with-objdump",
  "inspect-evidence-bundle", "inspect-analysis-view", "evidence-import",
  "compare", "compare-artifacts", "cluster-artifacts", "trace-application-feature",
  "trace-javascript-semantics", "compare-javascript-export-shapes",
  "compare-source-to-bundle", "address-to-file-offset", "export-web-scripts",
  "trace-web-module-imports", "trace-web-source-location",
  "compare-static-and-observed-endpoints", "guidance", "capabilities", "providers",
];

// Commands that drive this server's own Chromium over CDP.
export const BROWSER_COMMANDS = [
  "analyze-web-bundle", "inspect-web-page", "capture-web-screenshot",
  "list-browser-targets", "discover-webmcp-tools", "inspect-web-event-listeners",
];

// Deep native analysis through Ghidra; only offered when Ghidra is installed
// and enabled (it needs far more memory than Render's free instance has).
const NATIVE_COMMANDS = [
  "analyze", "inspect", "list-procedures", "decompile", "function", "search",
  "xrefs", "instructions", "procedure-references", "trace", "read-bytes",
  "search-bytes", "search-instructions", "inspect-native-api",
  "inspect-native-load-image", "inspect-native-instruction",
  "resolve-native-call-targets", "trace-native-values",
];

const PATHLESS = new Set(["guidance", "capabilities", "providers", "compare-artifacts", "compare"]);

const FORBIDDEN_FLAGS = /^--(mcp|update|llms|llms-full|format|json|full-output|token-count|columns)(=|$)/;

export function nativeEnabled() {
  return Boolean(process.env.GHIDRA_INSTALL_DIR) && process.env.ENABLE_NATIVE_DECOMPILER === "true";
}

let catalogPromise;

/** Parse `rea --help` into {name, description} and keep only allowed commands. */
export function loadCatalog() {
  catalogPromise ??= new Promise((resolve) => {
    execFile(process.execPath, [REA_ENTRY, "--help"], { maxBuffer: 4 << 20, env: childEnv() }, (error, stdout) => {
      const allowed = new Set([
        ...STATIC_COMMANDS,
        ...BROWSER_COMMANDS,
        ...(nativeEnabled() ? NATIVE_COMMANDS : []),
      ]);
      const commands = [];
      for (const line of String(stdout || "").split("\n")) {
        const match = /^ {2}([a-z0-9-]+) {2,}(.+)$/.exec(line);
        if (match && allowed.has(match[1])) {
          commands.push({
            name: match[1],
            description: match[2].trim(),
            group: BROWSER_COMMANDS.includes(match[1])
              ? "website"
              : NATIVE_COMMANDS.includes(match[1])
                ? "native"
                : "static",
            takesPath: !PATHLESS.has(match[1]) && !BROWSER_COMMANDS.includes(match[1]),
          });
        }
      }
      if (error && commands.length === 0) console.error("Could not read the REA command list:", error.message);
      resolve(commands);
    });
  });
  return catalogPromise;
}

const helpCache = new Map();
export async function commandHelp(name) {
  const catalog = await loadCatalog();
  if (!catalog.some((c) => c.name === name)) throw new Error(`Unknown or unavailable command: ${name}`);
  if (!helpCache.has(name)) {
    helpCache.set(
      name,
      new Promise((resolve) => {
        execFile(process.execPath, [REA_ENTRY, name, "--help"], { maxBuffer: 1 << 20, env: childEnv() }, (_e, stdout) => {
          // Drop the global-options trailer, which is identical for every command.
          const text = String(stdout || "").split("\nCustom Global Options:")[0].trim();
          resolve(text);
        });
      }),
    );
  }
  return helpCache.get(name);
}

/** Environment for REA child processes: no server secrets are passed on. */
export function childEnv(workspace) {
  const env = {
    PATH: process.env.PATH,
    LANG: "C.UTF-8",
    NODE_OPTIONS: "",
  };
  for (const key of ["GHIDRA_INSTALL_DIR", "JAVA_HOME", "REA_GHIDRA_STARTUP_TIMEOUT_MS"]) {
    if (process.env[key] && nativeEnabled()) env[key] = process.env[key];
  }
  if (workspace) {
    env.HOME = path.join(workspace, ".home");
    env.XDG_CACHE_HOME = path.join(workspace, ".cache");
    env.XDG_CONFIG_HOME = path.join(workspace, ".config");
    env.TMPDIR = path.join(workspace, ".tmp");
    for (const dir of [env.HOME, env.XDG_CACHE_HOME, env.XDG_CONFIG_HOME, env.TMPDIR]) {
      fs.mkdirSync(dir, { recursive: true });
    }
  } else {
    env.HOME = process.env.HOME || "/tmp";
  }
  return env;
}

function insideWorkspace(workspace, candidate) {
  const resolved = path.resolve(workspace, candidate);
  const relative = path.relative(workspace, resolved);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

/**
 * Validate a command line requested by the user or the AI investigator.
 * Returns the args array to pass to REA (without --format), or throws.
 */
export async function validateCommand(command, args, { workspace, cdpEndpoint }) {
  const catalog = await loadCatalog();
  const entry = catalog.find((c) => c.name === command);
  if (!entry) throw new Error(`"${command}" is not an available REA command on this server.`);
  if (!Array.isArray(args) || args.length > 60) throw new Error("Arguments must be a list of at most 60 strings.");
  const clean = [];
  for (const raw of args) {
    if (typeof raw !== "string" || raw.length > 20000) throw new Error("Each argument must be a string under 20000 characters.");
    if (FORBIDDEN_FLAGS.test(raw)) throw new Error(`The flag ${raw.split("=")[0]} is managed by the server and cannot be set.`);
    const value = raw.startsWith("--") && raw.includes("=") ? raw.slice(raw.indexOf("=") + 1) : raw;
    if (/^(https?|wss?):\/\/(127\.0\.0\.1|localhost|\[::1\])/i.test(value)) {
      if (!entry.group.startsWith("website") || !cdpEndpoint || !value.startsWith(cdpEndpoint)) {
        throw new Error("Loopback addresses are only allowed for this server's own browser endpoint.");
      }
    } else if (value.startsWith("/") || value.startsWith("~") || value === ".." || value.includes("../") || value.includes("..\\")) {
      if (!workspace || !insideWorkspace(workspace, value)) {
        throw new Error(`Path "${value}" is outside this investigation's workspace.`);
      }
    }
    clean.push(raw);
  }
  return clean;
}

/**
 * Run one REA command. Resolves with
 * { ok, result, error, code, durationMs, evidenceBundle }.
 */
export function runRea(command, args, { workspace, timeoutMs = 10 * 60 * 1000, onProgress, signal } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(process.execPath, [REA_ENTRY, command, ...args, "--format", "json"], {
      cwd: workspace || process.cwd(),
      env: childEnv(workspace),
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdout = [];
    let stdoutBytes = 0;
    let stderrTail = "";
    let lineBuffer = "";
    let killedReason = null;
    const kill = (reason) => {
      if (killedReason) return;
      killedReason = reason;
      try {
        process.kill(-child.pid, "SIGTERM");
        setTimeout(() => {
          try { process.kill(-child.pid, "SIGKILL"); } catch {}
        }, 5000).unref();
      } catch {}
    };
    const timer = setTimeout(() => kill(`timed out after ${Math.round(timeoutMs / 1000)} s`), timeoutMs);
    const onAbort = () => kill("cancelled");
    signal?.addEventListener("abort", onAbort, { once: true });

    child.stdout.on("data", (chunk) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes <= 64 * 1024 * 1024) stdout.push(chunk);
    });
    child.stderr.on("data", (chunk) => {
      const text = chunk.toString("utf8");
      stderrTail = (stderrTail + text).slice(-8000);
      lineBuffer += text;
      const lines = lineBuffer.split("\n");
      lineBuffer = lines.pop();
      for (const line of lines) {
        if (!line.startsWith("{")) continue;
        try {
          const progress = JSON.parse(line).rea_progress;
          if (progress?.message && onProgress) onProgress(progress.message, progress);
        } catch {}
      }
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      resolve({ ok: false, error: `Could not start REA: ${error.message}`, durationMs: Date.now() - started });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      const durationMs = Date.now() - started;
      if (killedReason) {
        resolve({ ok: false, error: `REA ${command} ${killedReason}.`, code, durationMs });
        return;
      }
      const text = Buffer.concat(stdout).toString("utf8").trim();
      let parsed = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {}
      if (code === 0 && parsed) {
        resolve({
          ok: true,
          result: parsed,
          code,
          durationMs,
          evidenceBundle: parsed.evidence_bundle?.path || null,
        });
        return;
      }
      const message =
        parsed?.message ||
        parsed?.error?.message ||
        stderrTail
          .split("\n")
          .filter((l) => l && !l.startsWith('{"rea_progress"'))
          .slice(-6)
          .join("\n") ||
        `REA exited with code ${code}`;
      resolve({ ok: false, error: message, code, result: parsed, durationMs });
    });
  });
}
