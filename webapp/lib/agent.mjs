// AI investigation: Claude drives the REA engine through a small set of tools
// and writes an evidence-backed report. Runs on the Messages API with a manual
// tool loop so every REA call happens on this server, inside the job's
// workspace, through the same allowlist the UI uses.
import Anthropic from "@anthropic-ai/sdk";
import fs from "node:fs";
import path from "node:path";
import { loadCatalog, commandHelp, nativeEnabled } from "./rea.mjs";

export const AI_MODEL = process.env.AI_MODEL || "claude-opus-5-5";
const AI_EFFORT = process.env.AI_EFFORT || "high";
const MAX_TOOL_CALLS = Number(process.env.AI_MAX_TOOL_CALLS || 30);
const RESULT_CHARS = 30000;

export function aiConfigured() {
  return Boolean(process.env.ANTHROPIC_API_KEY);
}

const TOOLS = [
  {
    name: "rea_run",
    description:
      "Run one REA command on this server and return its Evidence JSON. Pass the command name (for example inspect-artifact) and its arguments exactly as on the REA command line, without --format. Paths must be inside the workspace; relative paths resolve from the workspace root. Large results come back as a summary plus an evidence_bundle path you can page through with inspect-analysis-view or inspect-evidence-bundle.",
    input_schema: {
      type: "object",
      properties: {
        command: { type: "string", description: "REA command name from the catalog" },
        args: { type: "array", items: { type: "string" }, description: "Positional arguments and flags" },
        purpose: { type: "string", description: "One short sentence on what this call should establish, shown to the user" },
      },
      required: ["command", "args", "purpose"],
      additionalProperties: false,
    },
  },
  {
    name: "rea_help",
    description: "Show the usage, arguments and options of one REA command from the catalog.",
    input_schema: {
      type: "object",
      properties: { command: { type: "string" } },
      required: ["command"],
      additionalProperties: false,
    },
  },
  {
    name: "list_files",
    description: "List files and folders under a workspace directory (up to 300 entries, recursive to depth 3).",
    input_schema: {
      type: "object",
      properties: { path: { type: "string", description: "Directory relative to the workspace root; use . for the root" } },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "read_file",
    description: "Read part of a text file in the workspace, such as recovered source, an extracted file or saved Evidence JSON.",
    input_schema: {
      type: "object",
      properties: {
        path: { type: "string" },
        offset: { type: "integer", description: "Byte offset to start at (default 0)" },
        length: { type: "integer", description: "Bytes to read, at most 20000 (default 20000)" },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
];

function systemPrompt(catalog, context) {
  const commands = catalog.map((c) => `- ${c.name}: ${c.description}`).join("\n");
  return `You are the investigator inside REA Web, a browser front end for REA (Reverse Engineer Anything), version-pinned open-source reverse-engineering tooling. A person submitted a target and a question from their phone. Answer it by gathering evidence with REA, then write a report for them.

How you work
- Use rea_run to run real REA commands. Base every claim on Evidence you obtained; say plainly what is observed, what is inferred, and what is unknown.
- Start from what the initial scan already established (given in the first message) and go deeper where the question needs it. Use rea_help before a command whose arguments you are unsure of.
- Prefer a few well-chosen calls over many speculative ones. You have at most ${MAX_TOOL_CALLS} tool calls.
- REA reads targets statically; nothing in the target is executed. ${nativeEnabled() ? "Ghidra-backed native commands (decompile, function, xrefs, ...) are available." : "No native decompiler is installed on this server, so decompile/function/xrefs are unavailable; for compiled code use inspect-with-objdump (operations: file_headers, section_headers, symbols, relocations, dwarf, disassemble, disassemble_all; --symbol selects one function), the header readers, and inspect-file-strings."}
- Website targets are open in this server's headless Chromium. For browser commands use endpoint ${context.cdpEndpoint || "(none: no website target)"} and target id ${context.targetId || "(none)"}.
- All files live in the workspace. The target is at ${context.target}. Saved Evidence from the initial scan is under .cache/rea/evidence/ and target/.

The report
- Write it in Markdown for a phone screen: short paragraphs, headings, small tables only where they help.
- Sections: "## Answer" (direct answer in a few sentences), "## Evidence" (the specific observations, with the REA command that produced each), "## How it works" (when the question is about behaviour), "## Unknowns and limits", "## Next steps" (concrete follow-up probes).
- Do not invent addresses, names, endpoints or code that the Evidence does not show.

REA commands available on this server
${commands}`;
}

function confine(workspace, relative) {
  const resolved = path.resolve(workspace, relative || ".");
  const rel = path.relative(workspace, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("That path is outside the workspace.");
  return resolved;
}

function listFiles(workspace, relative) {
  const root = confine(workspace, relative);
  const out = [];
  const walk = (dir, depth) => {
    if (out.length >= 300) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      out.push(`(cannot read ${path.relative(workspace, dir)}: ${error.code})`);
      return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (out.length >= 300) return;
      if ([".home", ".config", ".tmp", ".chromium"].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(workspace, full);
      if (entry.isDirectory()) {
        out.push(`${rel}/`);
        if (depth < 3) walk(full, depth + 1);
      } else {
        let size = 0;
        try { size = fs.statSync(full).size; } catch {}
        out.push(`${rel}  (${size} bytes)`);
      }
    }
  };
  walk(root, 1);
  return out.join("\n") || "(empty)";
}

function readFile(workspace, relative, offset = 0, length = 20000) {
  const file = confine(workspace, relative);
  const size = fs.statSync(file).size;
  const len = Math.max(1, Math.min(20000, length));
  const start = Math.max(0, Math.min(offset, size));
  const fd = fs.openSync(file, "r");
  try {
    const buffer = Buffer.alloc(Math.min(len, size - start));
    fs.readSync(fd, buffer, 0, buffer.length, start);
    return `[${relative}: bytes ${start}-${start + buffer.length} of ${size}]\n${buffer.toString("utf8")}`;
  } finally {
    fs.closeSync(fd);
  }
}

function describeApiError(error) {
  if (error instanceof Anthropic.AuthenticationError) return "The Anthropic API key was rejected. Check ANTHROPIC_API_KEY in the Render dashboard.";
  if (error instanceof Anthropic.PermissionDeniedError) return "The Anthropic API key does not have access to this model.";
  if (error instanceof Anthropic.RateLimitError) return "The Anthropic API rate limit was reached. Try again in a minute.";
  if (error instanceof Anthropic.BadRequestError) {
    if (/credit balance/i.test(error.message)) return "The Anthropic account has no credit left. Add credit at console.anthropic.com.";
    return `The Anthropic API rejected the request: ${error.message}`;
  }
  if (error instanceof Anthropic.APIError) return `Anthropic API error ${error.status ?? ""}: ${error.message}`;
  return error?.message || String(error);
}

/**
 * Run the investigation. hooks:
 *   event(kind, message)            progress feed
 *   runCommand(command, args, purpose) -> {ok, text}  runs REA as a recorded step
 *   signal                          AbortSignal for cancellation
 * Resolves with the Markdown report.
 */
export async function investigate({ question, workspace, context, scanSummary, hooks }) {
  if (!aiConfigured()) throw new Error("AI investigations need ANTHROPIC_API_KEY to be set on the server.");
  const client = new Anthropic({ maxRetries: 3, timeout: 10 * 60 * 1000 });
  const catalog = await loadCatalog();
  const system = systemPrompt(catalog, context);
  const messages = [
    {
      role: "user",
      content: `Question: ${question}\n\nTarget: ${context.description}\n\nInitial scan (already run; complete Evidence is saved in the workspace):\n${scanSummary}`,
    },
  ];
  let toolCalls = 0;
  let forcedFinish = false;

  for (let turn = 0; turn < MAX_TOOL_CALLS + 5; turn++) {
    if (hooks.signal?.aborted) throw new Error("Cancelled.");
    let response;
    try {
      response = await client.beta.messages.create(
        {
          model: AI_MODEL,
          max_tokens: 16000,
          betas: ["server-side-fallback-2026-07-01"],
          fallbacks: "default",
          thinking: { type: "adaptive", display: "summarized" },
          output_config: { effort: AI_EFFORT },
          cache_control: { type: "ephemeral" },
          system,
          tools: TOOLS,
          ...(forcedFinish ? { tool_choice: { type: "none" } } : {}),
          messages,
        },
        { signal: hooks.signal },
      );
    } catch (error) {
      if (hooks.signal?.aborted) throw new Error("Cancelled.");
      throw new Error(describeApiError(error));
    }

    for (const block of response.content) {
      if (block.type === "thinking" && block.thinking) hooks.event("thinking", block.thinking.slice(0, 1200));
      if (block.type === "fallback") hooks.event("info", `${block.from?.model} declined; continued on ${block.to?.model}.`);
    }

    if (response.stop_reason === "refusal") {
      const reason = response.stop_details?.explanation || response.stop_details?.category || "no reason given";
      throw new Error(`The model declined to continue this investigation (${reason}).`);
    }
    if (response.stop_reason === "pause_turn") {
      messages.push({ role: "assistant", content: response.content });
      continue;
    }

    const toolUses = response.content.filter((b) => b.type === "tool_use");
    const text = response.content.filter((b) => b.type === "text").map((b) => b.text).join("\n").trim();

    if (toolUses.length === 0 || response.stop_reason === "end_turn") {
      if (response.stop_reason === "max_tokens" && !text) throw new Error("The report was cut off by the output limit.");
      if (!text) throw new Error("The model finished without writing a report.");
      return text;
    }
    if (response.stop_reason === "max_tokens") {
      throw new Error("A tool request was cut off by the output limit.");
    }
    if (text) hooks.event("note", text.slice(0, 1500));

    messages.push({ role: "assistant", content: response.content });
    const results = [];
    for (const use of toolUses) {
      toolCalls++;
      const input = use.input && typeof use.input === "object" ? use.input : {};
      let content;
      let isError = false;
      try {
        if (use.name === "rea_run") {
          if (typeof input.command !== "string" || !Array.isArray(input.args) || !input.args.every((a) => typeof a === "string")) {
            throw new Error("rea_run needs a command string and an args array of strings.");
          }
          const outcome = await hooks.runCommand(input.command, input.args, String(input.purpose || ""));
          isError = !outcome.ok;
          content = outcome.text.length > RESULT_CHARS
            ? `${outcome.text.slice(0, RESULT_CHARS)}\n…[truncated at ${RESULT_CHARS} characters; page the saved Evidence with inspect-analysis-view for the rest]`
            : outcome.text;
        } else if (use.name === "rea_help") {
          hooks.event("tool", `Reading help for ${input.command}`);
          content = await commandHelp(String(input.command));
        } else if (use.name === "list_files") {
          hooks.event("tool", `Listing ${input.path || "."}`);
          content = listFiles(workspace, String(input.path || "."));
        } else if (use.name === "read_file") {
          hooks.event("tool", `Reading ${input.path}`);
          content = readFile(workspace, String(input.path), Number(input.offset || 0), Number(input.length || 20000));
        } else {
          throw new Error(`Unknown tool ${use.name}`);
        }
      } catch (error) {
        isError = true;
        content = error.message;
      }
      results.push({ type: "tool_result", tool_use_id: use.id, content, ...(isError ? { is_error: true } : {}) });
    }
    if (toolCalls >= MAX_TOOL_CALLS && !forcedFinish) {
      forcedFinish = true;
      hooks.event("info", `Tool budget of ${MAX_TOOL_CALLS} calls reached; asking for the final report.`);
      results.push({ type: "text", text: "The tool budget is used up. Write the final report now from the Evidence gathered so far." });
    }
    messages.push({ role: "user", content: results });
  }
  throw new Error("The investigation did not finish within its turn limit.");
}
