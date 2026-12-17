// Investigation jobs: a persistent record in the database plus an in-process
// queue that runs REA commands one job at a time (the free Render instance has
// 512 MB of memory, so jobs are not run in parallel).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { runRea, validateCommand, loadCatalog } from "./rea.mjs";
import { openPage } from "./browser.mjs";
import { download, parseGitHubUrl, assertPublicUrl } from "./net.mjs";
import { investigate, aiConfigured } from "./agent.mjs";

const exec = promisify(execFile);
const now = () => new Date().toISOString();
const MAX_RESULT_CHARS = 1_500_000;
const MAX_EVIDENCE_BYTES = 8 * 1024 * 1024;
export const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_MB || 100) * 1024 * 1024;

// Header readers worth running automatically when inspect-artifact suggests them.
const AUTO_PROBES = new Set([
  "inspect-elf-dependencies", "inspect-native-exports", "inspect-binary-hardening",
  "audit-release-exposure", "inspect-pe-imports", "inspect-pe-certificates",
  "inspect-pe-resources", "inspect-go-binary", "inspect-rust-binary",
  "identify-native-toolchain", "inspect-managed-artifact", "inspect-managed-members",
  "inspect-android-package", "inspect-apk-signature", "inspect-electron-fuses",
  "inspect-python-wheel", "inspect-python-pyc", "inspect-deb-package",
  "inspect-nuget-nupkg", "inspect-vsix-package", "inspect-model-artifact",
  "inspect-firmware-regions", "inspect-kernel-module", "inspect-erlang-beam",
  "inspect-il2cpp-metadata", "inspect-uniffi-library", "inspect-windows-shortcut",
  "inspect-apple-ips", "inspect-elf-notes", "inspect-dwarf-units",
  "inspect-macho-function-starts", "analyze-javascript-application",
  "inspect-gpu-code-objects", "inspect-labview-artifact", "inspect-devicetree",
]);

export class JobManager {
  constructor({ db, dataDir }) {
    this.db = db;
    this.workRoot = path.join(dataDir, "work");
    fs.mkdirSync(this.workRoot, { recursive: true });
    this.queue = [];
    this.active = null;
    this.controllers = new Map();
    this.eventSeq = new Map();
  }

  workspace(jobId) {
    return path.join(this.workRoot, jobId);
  }

  async recover() {
    const stale = await this.db.all("SELECT id FROM jobs WHERE status IN ('queued','running')");
    for (const { id } of stale) {
      await this.db.run("UPDATE jobs SET status='interrupted', error=?, finished_at=? WHERE id=?", [
        "The server restarted while this investigation was in progress (Render restarts or spins down idle free instances). Start it again to rerun it.",
        now(),
        id,
      ]);
      await this.db.run("UPDATE steps SET status='interrupted', finished_at=? WHERE job_id=? AND status IN ('queued','running')", [now(), id]);
    }
    // Workspaces from a previous process are gone on Render; tidy any leftovers locally.
    for (const dir of fs.readdirSync(this.workRoot)) {
      const full = path.join(this.workRoot, dir);
      try {
        if (Date.now() - fs.statSync(full).mtimeMs > 24 * 3600 * 1000) fs.rmSync(full, { recursive: true, force: true });
      } catch {}
    }
    return stale.length;
  }

  // ---------- records ----------

  async event(jobId, kind, message) {
    const seq = (this.eventSeq.get(jobId) ?? (await this.maxEventSeq(jobId))) + 1;
    this.eventSeq.set(jobId, seq);
    await this.db.run("INSERT INTO events (job_id, seq, at, kind, message) VALUES (?,?,?,?,?)", [jobId, seq, now(), kind, String(message).slice(0, 4000)]);
  }

  async maxEventSeq(jobId) {
    const row = await this.db.get("SELECT MAX(seq) AS m FROM events WHERE job_id=?", [jobId]);
    return Number(row?.m || 0);
  }

  async addStep(jobId, label, command, args) {
    const row = await this.db.get("SELECT MAX(seq) AS m FROM steps WHERE job_id=?", [jobId]);
    const seq = Number(row?.m || 0) + 1;
    await this.db.run(
      "INSERT INTO steps (job_id, seq, label, command, args, status) VALUES (?,?,?,?,?,?)",
      [jobId, seq, label, command, JSON.stringify(args), "queued"],
    );
    return seq;
  }

  async setStep(jobId, seq, fields) {
    const keys = Object.keys(fields);
    await this.db.run(
      `UPDATE steps SET ${keys.map((k) => `${k}=?`).join(", ")} WHERE job_id=? AND seq=?`,
      [...keys.map((k) => fields[k]), jobId, seq],
    );
  }

  async setJob(jobId, fields) {
    const keys = Object.keys(fields);
    await this.db.run(`UPDATE jobs SET ${keys.map((k) => `${k}=?`).join(", ")} WHERE id=?`, [...keys.map((k) => fields[k]), jobId]);
  }

  async saveFile(jobId, name, mime, buffer) {
    const content = zlib.gzipSync(buffer).toString("base64");
    await this.db.run("DELETE FROM files WHERE job_id=? AND name=?", [jobId, name]);
    await this.db.run("INSERT INTO files (job_id, name, mime, content) VALUES (?,?,?,?)", [jobId, name, mime, content]);
  }

  async getFile(jobId, name) {
    const row = await this.db.get("SELECT name, mime, content FROM files WHERE job_id=? AND name=?", [jobId, name]);
    if (!row) return null;
    return { name: row.name, mime: row.mime, buffer: zlib.gunzipSync(Buffer.from(row.content, "base64")) };
  }

  async getJob(jobId) {
    const job = await this.db.get("SELECT * FROM jobs WHERE id=?", [jobId]);
    if (!job) return null;
    const steps = await this.db.all("SELECT * FROM steps WHERE job_id=? ORDER BY seq", [jobId]);
    const events = await this.db.all("SELECT seq, at, kind, message FROM events WHERE job_id=? ORDER BY seq", [jobId]);
    const files = await this.db.all("SELECT name, mime FROM files WHERE job_id=? ORDER BY name", [jobId]);
    const targetPresent = Boolean(job.target) && fs.existsSync(path.join(this.workspace(jobId), job.target));
    return {
      ...job,
      input: JSON.parse(job.input),
      targetPresent,
      queuePosition: this.queue.findIndex((t) => t.jobId === jobId) + 1,
      steps: steps.map((s) => ({ ...s, args: JSON.parse(s.args), result: s.result ? JSON.parse(s.result) : null })),
      events,
      files,
    };
  }

  async listJobs(limit = 50) {
    return this.db.all(
      "SELECT id, kind, title, status, error, created_at, started_at, finished_at FROM jobs ORDER BY created_at DESC LIMIT ?",
      [limit],
    );
  }

  async deleteJob(jobId) {
    this.cancel(jobId);
    for (const table of ["steps", "events", "files"]) await this.db.run(`DELETE FROM ${table} WHERE job_id=?`, [jobId]);
    await this.db.run("DELETE FROM jobs WHERE id=?", [jobId]);
    fs.rmSync(this.workspace(jobId), { recursive: true, force: true });
  }

  // ---------- creation ----------

  /** kind: file | repo | website. input: {question?, url?, fileName?} */
  async createJob(kind, input, { uploadedFile } = {}) {
    if (input.question && !aiConfigured()) {
      throw new Error("AI investigations are not set up yet: ANTHROPIC_API_KEY is missing on the server. Run a scan without a question, or add the key in Render.");
    }
    const id = crypto.randomBytes(8).toString("hex");
    const ws = this.workspace(id);
    fs.mkdirSync(path.join(ws, "target"), { recursive: true });
    let title;
    if (kind === "file") {
      if (uploadedFile) {
        const name = safeName(input.fileName || "upload.bin");
        fs.renameSync(uploadedFile, path.join(ws, "target", name));
        input.fileName = name;
        title = name;
      } else {
        await assertPublicUrl(input.url);
        title = decodeURIComponent(new URL(input.url).pathname.split("/").filter(Boolean).pop() || new URL(input.url).host);
      }
    } else if (kind === "repo") {
      const gh = parseGitHubUrl(input.url || "");
      if (!gh) throw new Error("Enter a GitHub repository URL like https://github.com/owner/repo.");
      title = `${gh.owner}/${gh.repo}${gh.ref !== "HEAD" ? `@${gh.ref}` : ""}`;
    } else if (kind === "website") {
      const url = await assertPublicUrl(input.url);
      title = url.host + (url.pathname !== "/" ? url.pathname : "");
    } else {
      throw new Error("Unknown investigation type.");
    }
    if (input.question) title = `${title} — ${input.question}`.slice(0, 200);
    await this.db.run(
      "INSERT INTO jobs (id, kind, title, status, input, created_at) VALUES (?,?,?,?,?,?)",
      [id, kind, title.slice(0, 200), "queued", JSON.stringify(input), now()],
    );
    await this.event(id, "info", "Queued.");
    this.enqueue({ jobId: id, type: "pipeline" });
    return id;
  }

  /** Start a fresh investigation with the same input. */
  async rerun(jobId) {
    const job = await this.db.get("SELECT * FROM jobs WHERE id=?", [jobId]);
    if (!job) throw new Error("Investigation not found.");
    const input = JSON.parse(job.input);
    if (job.kind === "file" && input.source === "upload") {
      const file = job.target && path.join(this.workspace(jobId), job.target);
      if (!file || !fs.existsSync(file)) throw new Error("The uploaded file is no longer on the server. Upload it again from New.");
      const copy = path.join(this.workRoot, `.rerun-${crypto.randomBytes(6).toString("hex")}`);
      fs.copyFileSync(file, copy);
      return this.createJob("file", { ...input }, { uploadedFile: copy });
    }
    return this.createJob(job.kind, { ...input });
  }

  /** Run one more REA command on an existing job's target. */
  async addCommand(jobId, command, args) {
    const job = await this.db.get("SELECT * FROM jobs WHERE id=?", [jobId]);
    if (!job) throw new Error("Investigation not found.");
    if (["queued", "running"].includes(job.status)) throw new Error("Wait for the current run to finish first.");
    const ws = this.workspace(jobId);
    if (!job.target || !fs.existsSync(path.join(ws, job.target))) {
      throw new Error("The target is no longer on the server (it is kept only until the server restarts). Start a new investigation to analyse it again.");
    }
    const catalog = await loadCatalog();
    const entry = catalog.find((c) => c.name === command);
    if (!entry) throw new Error("That command is not available.");
    if (entry.group === "website") throw new Error("Website commands run as part of a website investigation.");
    const clean = await validateCommand(command, args, { workspace: ws });
    await this.setJob(jobId, { status: "queued", error: null });
    const seq = await this.addStep(jobId, `${command}`, command, clean);
    await this.event(jobId, "info", `Queued ${command}.`);
    this.enqueue({ jobId, type: "command", seq });
    return seq;
  }

  enqueue(task) {
    this.queue.push(task);
    this.pump();
  }

  cancel(jobId) {
    const index = this.queue.findIndex((t) => t.jobId === jobId);
    if (index >= 0) {
      this.queue.splice(index, 1);
      this.setJob(jobId, { status: "cancelled", error: "Cancelled before it started.", finished_at: now() }).catch(() => {});
    }
    this.controllers.get(jobId)?.abort();
  }

  async pump() {
    if (this.active || this.queue.length === 0) return;
    const task = this.queue.shift();
    this.active = task;
    const controller = new AbortController();
    this.controllers.set(task.jobId, controller);
    try {
      await this.setJob(task.jobId, { status: "running", started_at: now(), error: null });
      if (task.type === "pipeline") await this.runPipeline(task.jobId, controller.signal);
      else await this.runSingleCommand(task.jobId, task.seq, controller.signal);
      const failed = await this.db.get("SELECT COUNT(*) AS n FROM steps WHERE job_id=? AND status='failed'", [task.jobId]);
      const succeeded = await this.db.get("SELECT COUNT(*) AS n FROM steps WHERE job_id=? AND status='succeeded'", [task.jobId]);
      const status = Number(succeeded.n) === 0 && Number(failed.n) > 0 ? "failed" : "succeeded";
      await this.setJob(task.jobId, {
        status,
        finished_at: now(),
        ...(status === "failed" ? { error: "Every REA step failed; see the step details." } : {}),
      });
      await this.event(task.jobId, "info", status === "succeeded" ? "Finished." : "Finished with errors.");
    } catch (error) {
      const cancelled = controller.signal.aborted;
      await this.setJob(task.jobId, {
        status: cancelled ? "cancelled" : "failed",
        error: cancelled ? "Cancelled." : error.message,
        finished_at: now(),
      }).catch(() => {});
      await this.db.run("UPDATE steps SET status='cancelled', finished_at=? WHERE job_id=? AND status IN ('queued','running')", [now(), task.jobId]).catch(() => {});
      await this.event(task.jobId, "error", cancelled ? "Cancelled." : error.message).catch(() => {});
    } finally {
      this.controllers.delete(task.jobId);
      this.active = null;
      setImmediate(() => this.pump());
    }
  }

  // ---------- running ----------

  /** Run REA as a recorded step. Returns the runRea outcome. */
  async step(jobId, label, command, args, { signal, timeoutMs, seq } = {}) {
    const ws = this.workspace(jobId);
    seq ??= await this.addStep(jobId, label, command, args);
    await this.setStep(jobId, seq, { status: "running", started_at: now() });
    await this.event(jobId, "step", `Running ${label}`);
    let lastProgressWrite = 0;
    const outcome = await runRea(command, args, {
      workspace: ws,
      signal,
      timeoutMs,
      onProgress: (message) => {
        const t = Date.now();
        if (t - lastProgressWrite > 1000) {
          lastProgressWrite = t;
          this.setStep(jobId, seq, { progress: message.slice(0, 500) }).catch(() => {});
        }
      },
    });
    if (signal?.aborted) {
      await this.setStep(jobId, seq, { status: "cancelled", finished_at: now() });
      throw new Error("Cancelled.");
    }
    if (outcome.ok && command === "capture-web-screenshot") await this.keepScreenshot(jobId, outcome.result);
    // Large embedded payloads (screenshots) are kept as files, not in the step record.
    let resultText = outcome.result
      ? JSON.stringify(outcome.result, (key, value) =>
          key === "data_base64" && typeof value === "string" && value.length > 2000 ? `[${value.length} base64 characters, saved as a file]` : value)
      : null;
    if (resultText && resultText.length > MAX_RESULT_CHARS) {
      resultText = JSON.stringify({ truncated: true, note: "The result was too large to store; download the complete Evidence instead.", head: resultText.slice(0, 20000) });
    }
    await this.setStep(jobId, seq, {
      status: outcome.ok ? "succeeded" : "failed",
      finished_at: now(),
      result: resultText,
      error: outcome.ok ? null : outcome.error,
      progress: `${(outcome.durationMs / 1000).toFixed(1)} s`,
    });
    if (outcome.ok && outcome.evidenceBundle && fs.existsSync(outcome.evidenceBundle)) {
      const size = fs.statSync(outcome.evidenceBundle).size;
      if (size <= MAX_EVIDENCE_BYTES) {
        await this.saveFile(jobId, `step-${seq}-evidence.json`, "application/json", fs.readFileSync(outcome.evidenceBundle));
      }
    }
    await this.event(jobId, outcome.ok ? "step-done" : "step-failed", outcome.ok ? `${label} finished` : `${label} failed: ${outcome.error}`);
    return { ...outcome, seq };
  }

  async runSingleCommand(jobId, seq, signal) {
    const row = await this.db.get("SELECT label, command, args FROM steps WHERE job_id=? AND seq=?", [jobId, seq]);
    await this.step(jobId, row.label, row.command, JSON.parse(row.args), { signal, seq });
  }

  async runPipeline(jobId, signal) {
    const job = await this.db.get("SELECT * FROM jobs WHERE id=?", [jobId]);
    const input = JSON.parse(job.input);
    const ws = this.workspace(jobId);
    const scan = [];
    let context = { target: null, description: job.title };
    let browser = null;
    try {
      if (job.kind === "file") {
        let name = input.fileName;
        if (!name) {
          await this.event(jobId, "info", `Downloading ${input.url}`);
          name = safeName(decodeURIComponent(new URL(input.url).pathname.split("/").pop() || "download.bin"));
          const got = await download(input.url, path.join(ws, "target", name), { maxBytes: MAX_UPLOAD_BYTES });
          await this.event(jobId, "info", `Downloaded ${(got.bytes / 1e6).toFixed(2)} MB.`);
        }
        const target = `target/${name}`;
        await this.setJob(jobId, { target });
        context = { target, description: `the file ${name} (${fs.statSync(path.join(ws, target)).size} bytes) at ${target}` };
        await this.scanTarget(jobId, target, scan, signal);
      } else if (job.kind === "repo") {
        const gh = parseGitHubUrl(input.url);
        const archive = path.join(ws, ".tmp-repo.tar.gz");
        fs.mkdirSync(path.join(ws, ".tmp"), { recursive: true });
        await this.event(jobId, "info", `Downloading ${gh.owner}/${gh.repo} from GitHub`);
        const got = await download(
          `https://codeload.github.com/${gh.owner}/${gh.repo}/tar.gz/${encodeURIComponent(gh.ref).replace(/%2F/g, "/")}`,
          archive,
          { maxBytes: MAX_UPLOAD_BYTES },
        ).catch((error) => {
          throw new Error(/HTTP 404/.test(error.message) ? "GitHub returned 404: the repository or branch does not exist, or it is private." : error.message);
        });
        await this.event(jobId, "info", `Downloaded ${(got.bytes / 1e6).toFixed(2)} MB; extracting.`);
        const dir = path.join(ws, "target", gh.repo);
        fs.mkdirSync(dir, { recursive: true });
        await exec("tar", ["-xzf", archive, "-C", dir, "--strip-components=1", "--no-same-owner", "--no-same-permissions"], { timeout: 120000 });
        fs.rmSync(archive, { force: true });
        const target = `target/${gh.repo}`;
        await this.setJob(jobId, { target });
        context = { target, description: `the GitHub repository ${gh.owner}/${gh.repo} (ref ${gh.ref}), extracted at ${target}` };
        await this.scanTarget(jobId, target, scan, signal, { directory: true });
      } else if (job.kind === "website") {
        await this.event(jobId, "info", `Opening ${input.url} in headless Chromium`);
        browser = await openPage(input.url, { workspace: ws });
        await this.event(jobId, "info", `Page loaded: ${browser.title || browser.pageUrl}`);
        const origin = new URL(browser.pageUrl).origin;
        context = { target: "(website)", description: `the website ${browser.pageUrl} (title: ${browser.title || "none"})`, cdpEndpoint: browser.endpoint, targetId: browser.targetId };
        await this.step(jobId, "Screenshot", "capture-web-screenshot", [browser.endpoint, browser.targetId, "--allowed-origins", origin], { signal, timeoutMs: 120000 });
        scan.push(await this.step(jobId, "Page inspection", "inspect-web-page", [browser.endpoint, browser.targetId, "--observation-ms", "3000", "--include-storage-keys", "--allowed-origins", origin], { signal, timeoutMs: 180000 }));
        scan.push(await this.step(jobId, "Script bundle analysis", "analyze-web-bundle", [browser.endpoint, browser.targetId, "--observation-ms", "2000", "--max-heap-mb", process.env.WEB_ANALYZER_HEAP_MB || "256", "--total-analysis-timeout-ms", "240000"], { signal, timeoutMs: 420000 }));
      }

      if (input.question) {
        await this.event(jobId, "info", "Starting the AI investigation.");
        const scanSummary = scan
          .filter(Boolean)
          .map((s) => `### ${s.seq}. ${s.ok ? "succeeded" : "failed"}\n${s.ok ? JSON.stringify(s.result).slice(0, 12000) : s.error}`)
          .join("\n\n") || "(no initial scan)";
        const report = await investigate({
          question: input.question,
          workspace: ws,
          context,
          scanSummary,
          hooks: {
            signal,
            event: (kind, message) => this.event(jobId, kind, message).catch(() => {}),
            runCommand: async (command, args, purpose) => {
              let clean;
              try {
                clean = await validateCommand(command, args, { workspace: ws, cdpEndpoint: browser?.endpoint });
              } catch (error) {
                await this.event(jobId, "tool", `Refused ${command}: ${error.message}`);
                return { ok: false, text: error.message };
              }
              await this.event(jobId, "tool", `${purpose || command}`);
              const outcome = await this.step(jobId, `AI: ${command}`, command, clean, { signal, timeoutMs: 8 * 60 * 1000 });
              return { ok: outcome.ok, text: outcome.ok ? JSON.stringify(outcome.result) : `REA error: ${outcome.error}` };
            },
          },
        });
        await this.setJob(jobId, { report });
        await this.event(jobId, "info", "Report written.");
      }
    } finally {
      browser?.close();
    }
  }

  async keepScreenshot(jobId, result) {
    const text = JSON.stringify(result);
    const match = /"data_base64"\s*:\s*"([A-Za-z0-9+/=]{200,})"/.exec(text);
    if (match) await this.saveFile(jobId, "screenshot.png", "image/png", Buffer.from(match[1], "base64"));
  }

  async scanTarget(jobId, target, scan, signal, { directory = false } = {}) {
    const ws = this.workspace(jobId);
    const first = await this.step(jobId, "Artifact inspection", "inspect-artifact", [target, "--integrity-policy", "record-and-continue"], { signal });
    scan.push(first);
    const catalog = new Set((await loadCatalog()).map((c) => c.name));
    const probes = [];
    if (first.ok) {
      const nextProbes = await findNextProbes(first);
      for (const p of nextProbes) {
        const name = String(p.operation || "").replace(/_/g, "-");
        if (AUTO_PROBES.has(name) && catalog.has(name) && !probes.includes(name)) probes.push(name);
      }
    }
    if (directory && !probes.includes("analyze-javascript-application") && looksLikeJavaScriptApp(path.join(ws, target))) {
      probes.push("analyze-javascript-application");
    }
    for (const name of probes.slice(0, 6)) {
      const args = name === "analyze-javascript-application" ? [target, "--integrity-policy", "record-and-continue"] : [target];
      scan.push(await this.step(jobId, name, name, args, { signal }));
    }
    if (!directory) {
      scan.push(await this.step(jobId, "Printable strings", "inspect-file-strings", [target, "--min-length", "6"], { signal }));
    }
  }
}

async function findNextProbes(outcome) {
  const direct = outcome.result?.normalized_result?.next_probes;
  if (Array.isArray(direct)) return direct;
  if (outcome.evidenceBundle && fs.existsSync(outcome.evidenceBundle) && fs.statSync(outcome.evidenceBundle).size < 64 * 1024 * 1024) {
    try {
      const text = fs.readFileSync(outcome.evidenceBundle, "utf8");
      const found = [];
      const re = /"next_probes":(\[[^\]]*\])/g;
      let m;
      while ((m = re.exec(text)) && found.length < 40) {
        try { found.push(...JSON.parse(m[1])); } catch {}
      }
      return found;
    } catch {}
  }
  return [];
}

function looksLikeJavaScriptApp(dir) {
  try {
    const entries = fs.readdirSync(dir);
    return entries.includes("package.json") || entries.some((e) => e.endsWith(".asar"));
  } catch {
    return false;
  }
}

export function safeName(name) {
  const base = path.basename(String(name)).replace(/[^\w.\-+@ ()]/g, "_").replace(/^\.+/, "").slice(0, 120);
  return base || "file.bin";
}
