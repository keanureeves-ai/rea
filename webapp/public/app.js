"use strict";

const view = document.getElementById("view");
let session = null;
let pollTimer = null;
let commandsCache = null;

// ---------- utilities ----------

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "html") el.innerHTML = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

async function api(path, options = {}) {
  const init = { credentials: "same-origin", ...options, headers: { "x-rea-client": "1", ...(options.headers || {}) } };
  if (options.json !== undefined) {
    init.body = JSON.stringify(options.json);
    init.headers["content-type"] = "application/json";
    init.method = init.method || "POST";
  }
  const res = await fetch(path, init);
  let data = null;
  try { data = await res.json(); } catch {}
  if (res.status === 401 && !path.startsWith("/api/login")) {
    document.body.classList.remove("authed");
    renderLogin();
    throw new Error("Sign in first.");
  }
  if (!res.ok) throw new Error(data?.error || `Request failed (${res.status}).`);
  return data;
}

let toastTimer;
function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
}

function ago(iso) {
  if (!iso) return "";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}

function clock(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function duration(a, b) {
  if (!a) return "";
  const ms = (b ? new Date(b) : new Date()) - new Date(a);
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

const STATUS_TEXT = {
  queued: "Waiting", running: "Running", succeeded: "Done", failed: "Failed",
  interrupted: "Interrupted", cancelled: "Cancelled",
};
const KIND_TEXT = { file: "File", repo: "GitHub repository", website: "Website" };

function statusPill(status) {
  return h("span", { class: "status" }, h("span", { class: `dot s-${status}` }), STATUS_TEXT[status] || status);
}

function stopPolling() {
  clearTimeout(pollTimer);
  pollTimer = null;
}

// ---------- Markdown (escaped first, so model output cannot inject HTML) ----------

function inline(text) {
  return esc(text)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[^*])\*([^*\s][^*]*)\*/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
}

function markdown(src) {
  const lines = String(src).replace(/\r/g, "").split("\n");
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {
      const buf = [];
      i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++;
      out.push(`<pre><code>${esc(buf.join("\n"))}</code></pre>`);
      continue;
    }
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      const level = Math.min(4, heading[1].length + 1);
      out.push(`<h${level}>${inline(heading[2])}</h${level}>`);
      i++;
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
      const cells = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const head = cells(line);
      i += 2;
      const rows = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(cells(lines[i++]));
      out.push(`<table><thead><tr>${head.map((c) => `<th>${inline(c)}</th>`).join("")}</tr></thead><tbody>${rows
        .map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`)
        .join("")}</tbody></table>`);
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      const items = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, ""));
        i++;
      }
      const tag = ordered ? "ol" : "ul";
      out.push(`<${tag}>${items.map((it) => `<li>${inline(it)}</li>`).join("")}</${tag}>`);
      continue;
    }
    if (!line.trim()) {
      i++;
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|```|\s*([-*]|\d+\.)\s+|\s*\|)/.test(lines[i])) para.push(lines[i++]);
    if (para.length === 0) para.push(lines[i++]);
    out.push(`<p>${inline(para.join(" "))}</p>`);
  }
  return out.join("\n");
}

// ---------- JSON explorer (children render lazily when opened) ----------

function jsonNode(key, value, open = false) {
  const keyEl = key !== null ? h("span", { class: "k" }, `${key}: `) : null;
  if (value === null || typeof value !== "object") {
    let cls = "z";
    let text = String(value);
    if (typeof value === "string") {
      cls = "s";
      text = JSON.stringify(value.length > 2000 ? `${value.slice(0, 2000)}… (${value.length} chars)` : value);
    } else if (typeof value === "number") cls = "n";
    return h("div", { class: "leaf" }, keyEl, h("span", { class: cls }, text));
  }
  const isArray = Array.isArray(value);
  const entries = isArray ? value.map((v, i) => [i, v]) : Object.entries(value);
  const label = isArray ? `[${entries.length}]` : `{${entries.length}}`;
  const details = h("details", open ? { open: true } : {}, h("summary", {}, keyEl, label));
  let filled = false;
  const fill = () => {
    if (filled) return;
    filled = true;
    const max = 300;
    for (const [k, v] of entries.slice(0, max)) details.append(jsonNode(k, v));
    if (entries.length > max) details.append(h("div", { class: "z" }, `… ${entries.length - max} more not shown; download the Evidence for everything.`));
  };
  if (open) fill();
  details.addEventListener("toggle", fill);
  return details;
}

// ---------- result highlights ----------

function unwrap(result) {
  if (!result || typeof result !== "object") return { record: result };
  if (result.summary && result.summary.normalized_result) return { record: result.summary, summarized: true, delivery: result.delivery };
  return { record: result };
}

function collectFacts(obj, prefix = "", out = [], depth = 0) {
  if (!obj || typeof obj !== "object" || out.length >= 18) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (out.length >= 18) break;
    if (/(_id|sha256|digest|limitations|unknowns|evidence_links|local_path|path|coverage|_omitted|_retained)$/.test(k)) continue;
    const name = prefix ? `${prefix} ${k}` : k;
    if (v === null || v === "" || (Array.isArray(v) && v.length === 0)) continue;
    if (typeof v !== "object") out.push([name.replace(/_/g, " "), String(v)]);
    else if (Array.isArray(v)) {
      if (v.every((x) => typeof x !== "object")) out.push([name.replace(/_/g, " "), v.slice(0, 12).join(", ") + (v.length > 12 ? ` … (+${v.length - 12})` : "")]);
      else out.push([name.replace(/_/g, " "), `${v.length} item${v.length === 1 ? "" : "s"}`]);
    } else if (depth < 2) collectFacts(v, name, out, depth + 1);
  }
  return out;
}

function highlights(step, job) {
  const box = h("div");
  const { record, summarized } = unwrap(step.result);
  if (!record || typeof record !== "object") return box;
  if (record.truncated) {
    box.append(h("p", { class: "muted" }, record.note));
    return box;
  }
  const nr = record.normalized_result || {};
  const subject = record.subject?.identity;
  if (subject) {
    const bits = [subject.format, subject.architecture, subject.kind === "url" ? subject.url : null].filter((x) => x && x !== "unknown");
    if (bits.length) box.append(h("p", {}, h("strong", {}, "Identified: "), bits.join(", ")));
  }
  if (summarized) {
    box.append(h("p", { class: "muted" }, "REA returned a summary because the complete Evidence is large. Download it below for every record."));
  }
  const factSource = nr.summary && typeof nr.summary === "object" ? nr.summary : nr;
  const facts = collectFacts(factSource);
  if (facts.length) {
    box.append(h("table", { class: "facts" }, h("tbody", {}, facts.map(([k, v]) => h("tr", {}, h("th", {}, k), h("td", {}, v.length > 400 ? `${v.slice(0, 400)}…` : v))))));
  }
  const probes = Array.isArray(nr.next_probes) ? nr.next_probes : [];
  if (probes.length && job.targetPresent && !["queued", "running"].includes(job.status)) {
    box.append(h("h3", {}, "Suggested next probes"));
    const row = h("div", { class: "row" });
    for (const p of probes) {
      const name = String(p.operation || "").replace(/_/g, "-");
      const available = commandsCache?.some((c) => c.name === name);
      row.append(
        h("button", {
          class: "btn quiet small",
          type: "button",
          disabled: !available,
          title: available ? p.rationale : "Not available on this server",
          onclick: () => queueCommand(job.id, name, [job.target]),
        }, name),
      );
    }
    box.append(row);
  }
  const limits = [...new Set([...(record.limitations || []), ...(nr.unknowns || [])])].slice(0, 6);
  if (limits.length) {
    box.append(h("h3", {}, "Limits REA reported"));
    box.append(h("ul", { class: "bullets" }, limits.map((l) => h("li", {}, String(l)))));
  }
  return box;
}

// ---------- views ----------

function setNav(route) {
  for (const a of document.querySelectorAll(".bar-link[href]")) {
    a.toggleAttribute("aria-current", a.getAttribute("href") === route);
    if (a.getAttribute("href") === route) a.setAttribute("aria-current", "page");
  }
}

function renderLogin(message) {
  stopPolling();
  view.replaceChildren();
  const pw = h("input", { type: "password", id: "pw", autocomplete: "current-password", required: true });
  const err = h("div");
  const form = h("form", {
    class: "panel",
    onsubmit: async (e) => {
      e.preventDefault();
      err.replaceChildren();
      try {
        await api("/api/login", { json: { password: pw.value } });
        await boot();
      } catch (error) {
        err.replaceChildren(h("div", { class: "notice error" }, error.message));
      }
    },
  },
    h("label", { class: "field", for: "pw" }, "Password"),
    pw,
    err,
    h("button", { class: "btn block", type: "submit" }, "Sign in"),
  );
  view.append(
    h("h1", {}, "REA Web"),
    h("p", { class: "lede" }, "Reverse engineer files, GitHub repositories and websites from your phone, with the REA engine running on this server."),
    session && !session.passwordConfigured
      ? h("div", { class: "notice error" }, "APP_PASSWORD is not set on the server. Add it in the Render dashboard under Environment, then reload.")
      : null,
    message ? h("div", { class: "notice" }, message) : null,
    form,
  );
  pw.focus();
}

function capabilityStrip() {
  return h("ul", { class: "caps", "aria-label": "Server capabilities" },
    h("li", { class: "on" }, `REA ${session.reaVersion}`),
    h("li", { class: session.websiteAnalysis ? "on" : "off" }, session.websiteAnalysis ? "Website analysis" : "No website analysis"),
    h("li", { class: session.aiEnabled ? "on" : "off" }, session.aiEnabled ? "AI investigations" : "AI not set up"),
    h("li", { class: session.nativeDecompiler ? "on" : "off" }, session.nativeDecompiler ? "Ghidra decompiler" : "Disassembly via objdump"),
    h("li", { class: session.storage === "postgres" ? "on" : "off" }, session.storage === "postgres" ? "History saved in Postgres" : "Local history"),
  );
}

async function renderHome() {
  stopPolling();
  setNav("#/");
  let mode = "file";
  const modes = [
    ["file", "File"],
    ["repo", "GitHub repo"],
    ["website", "Website"],
  ];
  const seg = h("div", { class: "segmented", role: "group", "aria-label": "What to investigate" });
  const body = h("div");
  const question = h("textarea", {
    id: "question",
    placeholder: session.aiEnabled ? "For example: How does this app check its licence key? Which servers does it talk to?" : "AI is not set up on this server yet",
    disabled: !session.aiEnabled,
  });
  const err = h("div");
  const submit = h("button", { class: "btn block", type: "submit" }, "Start investigation");

  const fileInput = h("input", { type: "file", id: "file" });
  const fileUrl = h("input", { type: "url", id: "fileurl", placeholder: "https://example.com/app.apk", inputmode: "url", autocapitalize: "off", autocorrect: "off" });
  const repoUrl = h("input", { type: "url", id: "repourl", placeholder: "https://github.com/owner/repo", inputmode: "url", autocapitalize: "off", autocorrect: "off" });
  const siteUrl = h("input", { type: "url", id: "siteurl", placeholder: "https://example.com", inputmode: "url", autocapitalize: "off", autocorrect: "off" });

  const panes = {
    file: h("div", {},
      h("label", { class: "field", for: "file" }, "Upload a file"),
      fileInput,
      h("p", { class: "hint" }, `Binaries, APKs, .NET assemblies, packages, firmware, archives and more, up to ${session.maxUploadMb} MB. On iPhone, pick from Files or iCloud Drive.`),
      h("label", { class: "field", for: "fileurl" }, "Or download it from a link"),
      fileUrl,
    ),
    repo: h("div", {},
      h("label", { class: "field", for: "repourl" }, "Public GitHub repository"),
      repoUrl,
      h("p", { class: "hint" }, "Add /tree/branch-name to pick a branch. JavaScript and Electron projects get a full application reconstruction."),
    ),
    website: h("div", {},
      h("label", { class: "field", for: "siteurl" }, "Website address"),
      siteUrl,
      h("p", { class: "hint" }, session.websiteAnalysis
        ? "Opened in a headless browser on the server: REA captures a screenshot, the page's network and storage, and analyses its scripts for endpoints."
        : "Chromium is not installed on this server, so website analysis is unavailable."),
    ),
  };
  const draw = () => {
    for (const b of seg.children) b.setAttribute("aria-pressed", String(b.dataset.mode === mode));
    body.replaceChildren(panes[mode]);
  };
  for (const [key, text] of modes) {
    seg.append(h("button", { type: "button", "data-mode": key, onclick: () => { mode = key; err.replaceChildren(); draw(); } }, text));
  }
  draw();

  const form = h("form", {
    class: "panel",
    onsubmit: async (e) => {
      e.preventDefault();
      err.replaceChildren();
      submit.disabled = true;
      submit.textContent = "Starting…";
      try {
        let res;
        const q = question.value.trim();
        if (mode === "file" && fileInput.files[0]) {
          const fd = new FormData();
          if (q) fd.append("question", q);
          fd.append("file", fileInput.files[0]);
          submit.textContent = "Uploading…";
          res = await api("/api/jobs", { method: "POST", body: fd });
        } else {
          const url = { file: fileUrl, repo: repoUrl, website: siteUrl }[mode].value.trim();
          if (!url) throw new Error(mode === "file" ? "Choose a file or paste a download link." : "Enter a URL.");
          res = await api("/api/jobs", { json: { kind: mode, url, question: q } });
        }
        location.hash = `#/job/${res.id}`;
      } catch (error) {
        err.replaceChildren(h("div", { class: "notice error" }, error.message));
        submit.disabled = false;
        submit.textContent = "Start investigation";
      }
    },
  },
    seg,
    body,
    h("label", { class: "field", for: "question" }, "Question for the AI investigator (optional)"),
    question,
    h("p", { class: "hint" }, session.aiEnabled
      ? "With a question, Claude drives REA step by step and writes a report with the evidence. Without one, REA runs its standard scan."
      : "Add ANTHROPIC_API_KEY in the Render dashboard to turn on AI investigations. Scans work without it."),
    err,
    submit,
  );

  const recent = h("div");
  view.replaceChildren(
    h("h1", {}, "New investigation"),
    h("p", { class: "lede" }, "Choose what to look inside. REA reads it statically on the server and never runs it."),
    capabilityStrip(),
    form,
    h("h2", {}, "Recent"),
    recent,
  );
  try {
    const { jobs } = await api("/api/jobs");
    recent.replaceChildren(jobs.length ? jobList(jobs.slice(0, 5)) : h("p", { class: "muted" }, "Investigations you start appear here."));
    if (jobs.length > 5) recent.append(h("p", {}, h("a", { href: "#/history" }, `See all ${jobs.length}`)));
  } catch (error) {
    recent.replaceChildren(h("div", { class: "notice error" }, error.message));
  }
}

function jobList(jobs) {
  return h("ul", { class: "list" }, jobs.map((j) =>
    h("li", {}, h("a", { href: `#/job/${j.id}` },
      h("span", { class: `dot s-${j.status}` }),
      h("span", { class: "t" }, j.title),
      h("span", { class: "m" }, `${KIND_TEXT[j.kind] || j.kind}, ${STATUS_TEXT[j.status] || j.status}, ${ago(j.created_at)}`),
    )),
  ));
}

async function renderHistory() {
  stopPolling();
  setNav("#/history");
  view.replaceChildren(h("h1", {}, "History"), h("p", { class: "muted" }, "Loading…"));
  try {
    const { jobs } = await api("/api/jobs");
    view.replaceChildren(
      h("h1", {}, "History"),
      h("p", { class: "lede" }, "Every investigation and its results are kept until you delete them."),
      jobs.length ? jobList(jobs) : h("div", { class: "panel center" }, h("p", {}, "No investigations yet."), h("a", { class: "btn", href: "#/" }, "Start one")),
    );
  } catch (error) {
    view.replaceChildren(h("h1", {}, "History"), h("div", { class: "notice error" }, error.message));
  }
}

async function queueCommand(jobId, command, args) {
  try {
    await api(`/api/jobs/${jobId}/commands`, { json: { command, args } });
    toast(`Queued ${command}`);
    renderJob(jobId, { keepScroll: true });
  } catch (error) {
    toast(error.message);
  }
}

function splitArgs(text) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(text))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

async function commandPanel(job) {
  if (!commandsCache) commandsCache = (await api("/api/commands")).commands;
  const usable = commandsCache.filter((c) => c.group !== "website");
  const select = h("select", { id: "cmd" }, usable.map((c) => h("option", { value: c.name }, c.name)));
  const args = h("input", { type: "text", id: "args", autocapitalize: "off", autocorrect: "off", spellcheck: "false" });
  const desc = h("p", { class: "hint" });
  const help = h("div");
  const sync = () => {
    const c = usable.find((x) => x.name === select.value);
    desc.textContent = c?.description || "";
    args.value = c?.takesPath ? job.target : "";
    if (c?.name === "inspect-with-objdump") args.value = `${job.target} disassemble`;
    help.replaceChildren();
  };
  select.addEventListener("change", sync);
  select.value = usable.some((c) => c.name === "inspect-with-objdump") ? "inspect-with-objdump" : usable[0]?.name;
  sync();
  return h("form", {
    class: "panel",
    onsubmit: (e) => {
      e.preventDefault();
      queueCommand(job.id, select.value, splitArgs(args.value));
    },
  },
    h("label", { class: "field", for: "cmd" }, "Command"),
    select,
    desc,
    h("label", { class: "field", for: "args" }, "Arguments"),
    args,
    h("p", { class: "hint" }, `The target is ${job.target}. Paths must stay inside this investigation.`),
    h("div", { class: "row" },
      h("button", { class: "btn", type: "submit" }, "Run command"),
      h("button", {
        class: "btn quiet",
        type: "button",
        onclick: async () => {
          help.replaceChildren(h("p", { class: "muted" }, "Loading…"));
          try {
            const { help: text } = await api(`/api/commands/${select.value}/help`);
            help.replaceChildren(h("div", { class: "help" }, text));
          } catch (error) {
            help.replaceChildren(h("div", { class: "notice error" }, error.message));
          }
        },
      }, "Show options"),
    ),
    help,
  );
}

const openSteps = new Set();
let lastSignature = "";

async function renderJob(id, { keepScroll = false, fromPoll = false } = {}) {
  if (!fromPoll) {
    stopPolling();
    lastSignature = "";
    if (!keepScroll) view.replaceChildren(h("p", { class: "muted" }, "Loading…"));
  }
  setNav("");
  let job;
  try {
    ({ job } = await api(`/api/jobs/${id}`));
  } catch (error) {
    if (!fromPoll) view.replaceChildren(h("h1", {}, "Investigation"), h("div", { class: "notice error" }, error.message), h("a", { href: "#/" }, "Back"));
    else pollTimer = setTimeout(() => renderJob(id, { fromPoll: true }), 4000);
    return;
  }
  if (!commandsCache) {
    try { commandsCache = (await api("/api/commands")).commands; } catch {}
  }
  const live = ["queued", "running"].includes(job.status);
  const signature = JSON.stringify([job.status, job.steps.map((s) => [s.status, s.progress]), job.events.length, job.report?.length, job.files.length]);
  if (fromPoll && signature === lastSignature) {
    pollTimer = setTimeout(() => renderJob(id, { fromPoll: true }), 2000);
    return;
  }
  lastSignature = signature;
  const scrollY = window.scrollY;

  const header = h("div", {},
    h("div", { class: "row" }, statusPill(job.status), h("span", { class: "muted" }, `${KIND_TEXT[job.kind]}, started ${ago(job.created_at)}${job.finished_at ? `, took ${duration(job.created_at, job.finished_at)}` : ""}`)),
    h("h1", {}, job.input.question ? job.input.question : job.title),
    job.input.question ? h("p", { class: "lede" }, job.title.split(" — ")[0]) : null,
  );

  const notices = [];
  if (job.status === "queued") notices.push(h("div", { class: "notice" }, job.queuePosition > 1 ? `Waiting for ${job.queuePosition - 1} other investigation${job.queuePosition > 2 ? "s" : ""} to finish.` : "Starting…"));
  if (job.error) notices.push(h("div", { class: `notice ${job.status === "interrupted" || job.status === "cancelled" ? "" : "error"}` }, job.error));

  const actions = h("div", { class: "row" });
  if (live) {
    actions.append(h("button", { class: "btn danger small", type: "button", onclick: async () => { await api(`/api/jobs/${id}/cancel`, { method: "POST" }); toast("Cancelling…"); } }, "Cancel"));
  } else {
    actions.append(
      h("button", {
        class: "btn small",
        type: "button",
        onclick: async () => {
          try {
            const res = await api(`/api/jobs/${id}/rerun`, { method: "POST" });
            location.hash = `#/job/${res.id}`;
          } catch (error) {
            toast(error.message);
          }
        },
      }, "Run again"),
      h("a", { class: "btn quiet small", href: `/api/jobs/${id}/export` }, "Download all results"),
      h("button", {
        class: "btn danger small",
        type: "button",
        onclick: async () => {
          if (!confirm("Delete this investigation and its results?")) return;
          await api(`/api/jobs/${id}`, { method: "DELETE" });
          location.hash = "#/history";
        },
      }, "Delete"),
    );
  }

  const sections = [header, ...notices, actions];

  if (job.report) {
    sections.push(h("h2", {}, "Report"), h("article", { class: "report", html: markdown(job.report) }));
  }

  if (job.files.some((f) => f.name === "screenshot.png")) {
    sections.push(h("h2", {}, "Screenshot"), h("img", { class: "screenshot", src: `/api/jobs/${id}/files/screenshot.png`, alt: "The page as the server's browser saw it" }));
  }

  sections.push(h("h2", {}, "REA steps"));
  if (job.steps.length === 0) sections.push(h("p", { class: "muted" }, live ? "Preparing the target…" : "No REA steps ran."));
  const trace = h("ol", { class: "trace" });
  for (const step of job.steps) {
    const key = `${id}:${step.seq}`;
    const evidence = job.files.find((f) => f.name === `step-${step.seq}-evidence.json`);
    const details = h("details", { class: "step", ...(openSteps.has(key) ? { open: true } : {}) },
      h("summary", {},
        h("span", { class: "name" }, step.label),
        h("span", { class: "time" }, step.status === "running" ? duration(step.started_at) : step.status === "succeeded" ? step.progress || "" : STATUS_TEXT[step.status] || step.status),
        h("span", { class: "cmd" }, `rea ${step.command} ${step.args.join(" ")}`),
        step.status === "running" && step.progress ? h("span", { class: "progress" }, step.progress) : null,
        step.error ? h("span", { class: "err" }, step.error.slice(0, 600)) : null,
      ),
    );
    let filled = false;
    const fill = () => {
      if (filled || !details.open) return;
      filled = true;
      const body = h("div", { class: "step-body" });
      if (step.result) {
        body.append(highlights(step, job));
        body.append(jsonNode(null, unwrap(step.result).record, true));
      } else if (!step.error) {
        body.append(h("p", { class: "muted" }, step.status === "running" ? "Running…" : "No result."));
      }
      if (evidence) body.append(h("p", {}, h("a", { class: "btn quiet small", href: `/api/jobs/${id}/files/${evidence.name}` }, "Download complete Evidence")));
      details.append(body);
    };
    details.addEventListener("toggle", () => {
      if (details.open) openSteps.add(key);
      else openSteps.delete(key);
      fill();
    });
    fill();
    trace.append(h("li", {}, h("span", { class: `node s-${step.status}` }), details));
  }
  sections.push(trace);

  if (!live && job.targetPresent) {
    sections.push(h("h2", {}, "Run another REA command"));
    try {
      sections.push(await commandPanel(job));
    } catch (error) {
      sections.push(h("div", { class: "notice error" }, error.message));
    }
  } else if (!live && job.target && !job.targetPresent) {
    sections.push(h("p", { class: "muted" }, "The target file is no longer on the server (it is kept only until the server restarts), so new commands cannot run. The results above are saved."));
  }

  sections.push(h("h2", {}, "Activity"));
  sections.push(h("ol", { class: "feed" }, job.events.slice(-80).map((e) =>
    h("li", {}, h("time", {}, clock(e.at)), h("span", { class: `k-${e.kind}` }, e.message)),
  )));

  view.replaceChildren(...sections);
  if (fromPoll || keepScroll) window.scrollTo(0, scrollY);
  if (live) pollTimer = setTimeout(() => renderJob(id, { fromPoll: true }), 2000);
}

// ---------- routing ----------

function route() {
  if (!document.body.classList.contains("authed")) return;
  const hash = location.hash || "#/";
  const job = /^#\/job\/([a-f0-9]{16})$/.exec(hash);
  if (job) renderJob(job[1]);
  else if (hash === "#/history") renderHistory();
  else renderHome();
  view.focus({ preventScroll: true });
}

async function boot() {
  try {
    session = await fetch("/api/session", { credentials: "same-origin" }).then((r) => r.json());
  } catch {
    view.replaceChildren(h("div", { class: "notice error" }, "Cannot reach the server. Check your connection and reload."));
    return;
  }
  if (!session.authenticated) {
    document.body.classList.remove("authed");
    renderLogin();
    return;
  }
  document.body.classList.add("authed");
  route();
}

window.addEventListener("hashchange", route);
document.getElementById("logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  document.body.classList.remove("authed");
  renderLogin("Signed out.");
});
document.addEventListener("visibilitychange", () => {
  // Safari pauses timers in background tabs; refresh when the page returns.
  const job = /^#\/job\/([a-f0-9]{16})$/.exec(location.hash);
  if (document.visibilityState === "visible" && job && pollTimer) {
    stopPolling();
    renderJob(job[1], { fromPoll: true, keepScroll: true });
  }
});
boot();
