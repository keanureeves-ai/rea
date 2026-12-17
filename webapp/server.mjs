// REA Web: a password-protected browser front end for the REA engine.
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Busboy from "busboy";
import { openDatabase } from "./lib/db.mjs";
import { JobManager, MAX_UPLOAD_BYTES } from "./lib/jobs.mjs";
import { loadCatalog, commandHelp, nativeEnabled, REA_VERSION } from "./lib/rea.mjs";
import { chromiumAvailable } from "./lib/browser.mjs";
import { aiConfigured, AI_MODEL } from "./lib/agent.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(here, "public");
const PORT = Number(process.env.PORT || 10000);
const HOST = process.env.HOST || "0.0.0.0";
const DATA_DIR = process.env.DATA_DIR || path.join(here, "data");
const APP_PASSWORD = process.env.APP_PASSWORD || "";
const NO_PASSWORD = !APP_PASSWORD && process.env.ALLOW_NO_PASSWORD === "true";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.createHash("sha256").update(`rea-web:${APP_PASSWORD}`).digest("hex");
const SESSION_DAYS = 30;

const db = await openDatabase({ databaseUrl: process.env.DATABASE_URL, dataDir: DATA_DIR });
const jobs = new JobManager({ db, dataDir: DATA_DIR });
const interrupted = await jobs.recover();
const catalogCount = (await loadCatalog()).length;
console.log(`REA Web: REA ${REA_VERSION}, ${catalogCount} commands, storage=${db.kind}, AI=${aiConfigured()}, chromium=${chromiumAvailable()}, interrupted=${interrupted}`);

// ---------- helpers ----------

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json",
  ".webmanifest": "application/manifest+json",
  ".ico": "image/x-icon",
};

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy":
    "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

function send(res, status, body, headers = {}) {
  const isBuffer = Buffer.isBuffer(body);
  const payload = isBuffer || typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "content-type": isBuffer || typeof body === "string" ? headers["content-type"] || "text/plain; charset=utf-8" : "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...headers,
  });
  res.end(payload);
}

function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function authenticated(req) {
  if (NO_PASSWORD) return true;
  if (!APP_PASSWORD) return false;
  const token = parseCookies(req).rea_session || "";
  const [expiry, mac] = token.split(".");
  if (!expiry || !mac || Number(expiry) < Date.now()) return false;
  const expected = sign(expiry);
  return expected.length === mac.length && crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(mac));
}

function sessionCookie(req, value, maxAge) {
  const secure = req.headers["x-forwarded-proto"] === "https" || process.env.RENDER ? "; Secure" : "";
  return `rea_session=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

async function readJson(req, limit = 256 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw Object.assign(new Error("Request body too large."), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
  } catch {
    throw Object.assign(new Error("Invalid JSON."), { status: 400 });
  }
}

function readMultipart(req) {
  return new Promise((resolve, reject) => {
    const fields = {};
    let file = null;
    let tooLarge = false;
    const uploadDir = path.join(DATA_DIR, "uploads");
    fs.mkdirSync(uploadDir, { recursive: true });
    let busboy;
    try {
      busboy = Busboy({ headers: req.headers, limits: { fileSize: MAX_UPLOAD_BYTES, files: 1, fields: 20, fieldSize: 64 * 1024 } });
    } catch (error) {
      reject(Object.assign(error, { status: 400 }));
      return;
    }
    const writes = [];
    busboy.on("field", (name, value) => {
      fields[name] = value;
    });
    busboy.on("file", (_name, stream, info) => {
      const tmp = path.join(uploadDir, crypto.randomBytes(8).toString("hex"));
      file = { path: tmp, name: info.filename || "upload.bin", size: 0 };
      const out = fs.createWriteStream(tmp);
      stream.on("data", (d) => (file.size += d.length));
      stream.on("limit", () => {
        tooLarge = true;
      });
      writes.push(new Promise((r) => out.on("close", r)));
      stream.pipe(out);
    });
    busboy.on("error", reject);
    busboy.on("close", async () => {
      await Promise.all(writes);
      if (tooLarge) {
        if (file) fs.rmSync(file.path, { force: true });
        reject(Object.assign(new Error(`The file is larger than the ${Math.round(MAX_UPLOAD_BYTES / 1048576)} MB limit.`), { status: 413 }));
        return;
      }
      resolve({ fields, file });
    });
    req.pipe(busboy);
  });
}

const loginAttempts = new Map();
function rateLimited(ip) {
  const t = Date.now();
  const entry = loginAttempts.get(ip) || { count: 0, since: t };
  if (t - entry.since > 15 * 60 * 1000) {
    entry.count = 0;
    entry.since = t;
  }
  entry.count++;
  loginAttempts.set(ip, entry);
  return entry.count > 10;
}

function serveStatic(req, res, pathname) {
  let rel = pathname === "/" ? "/index.html" : pathname;
  if (!path.extname(rel)) rel = "/index.html"; // client-side routes
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    send(res, 404, "Not found");
    return;
  }
  const ext = path.extname(file);
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    "content-type": MIME[ext] || "application/octet-stream",
    "cache-control": ext === ".html" ? "no-cache" : "public, max-age=300",
  });
  fs.createReadStream(file).pipe(res);
}

// ---------- routes ----------

async function api(req, res, url) {
  const { pathname } = url;
  const method = req.method;

  if (pathname === "/api/session" && method === "GET") {
    return send(res, 200, {
      authenticated: authenticated(req),
      passwordConfigured: Boolean(APP_PASSWORD) || NO_PASSWORD,
      reaVersion: REA_VERSION,
      aiEnabled: aiConfigured(),
      aiModel: aiConfigured() ? AI_MODEL : null,
      nativeDecompiler: nativeEnabled(),
      websiteAnalysis: chromiumAvailable(),
      storage: db.kind,
      maxUploadMb: Math.round(MAX_UPLOAD_BYTES / 1048576),
    });
  }

  if (pathname === "/api/login" && method === "POST") {
    if (!APP_PASSWORD) return send(res, 503, { error: "APP_PASSWORD is not set on the server." });
    const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
    if (rateLimited(ip)) return send(res, 429, { error: "Too many attempts. Wait 15 minutes and try again." });
    const { password } = await readJson(req);
    const a = crypto.createHash("sha256").update(String(password || "")).digest();
    const b = crypto.createHash("sha256").update(APP_PASSWORD).digest();
    if (!crypto.timingSafeEqual(a, b)) return send(res, 401, { error: "Wrong password." });
    loginAttempts.delete(ip);
    const expiry = String(Date.now() + SESSION_DAYS * 86400 * 1000);
    return send(res, 200, { ok: true }, { "set-cookie": sessionCookie(req, `${expiry}.${sign(expiry)}`, SESSION_DAYS * 86400) });
  }

  if (pathname === "/api/logout" && method === "POST") {
    return send(res, 200, { ok: true }, { "set-cookie": sessionCookie(req, "", 0) });
  }

  if (!authenticated(req)) return send(res, 401, { error: "Sign in first." });
  if (method !== "GET" && req.headers["x-rea-client"] !== "1") return send(res, 403, { error: "Missing client header." });

  if (pathname === "/api/commands" && method === "GET") {
    return send(res, 200, { commands: await loadCatalog() });
  }
  let m;
  if ((m = /^\/api\/commands\/([a-z0-9-]+)\/help$/.exec(pathname)) && method === "GET") {
    return send(res, 200, { help: await commandHelp(m[1]) });
  }

  if (pathname === "/api/jobs" && method === "GET") {
    return send(res, 200, { jobs: await jobs.listJobs(100) });
  }

  if (pathname === "/api/jobs" && method === "POST") {
    const type = req.headers["content-type"] || "";
    let kind;
    let input;
    let uploadedFile;
    if (type.startsWith("multipart/form-data")) {
      const { fields, file } = await readMultipart(req);
      if (!file || file.size === 0) {
        if (file) fs.rmSync(file.path, { force: true });
        return send(res, 400, { error: "Choose a file to upload." });
      }
      kind = "file";
      input = { source: "upload", fileName: file.name, question: (fields.question || "").trim() || undefined };
      uploadedFile = file.path;
    } else {
      const body = await readJson(req);
      kind = body.kind;
      input = { source: "url", url: String(body.url || "").trim(), question: String(body.question || "").trim() || undefined };
      if (!input.url) return send(res, 400, { error: "Enter a URL." });
    }
    if (input.question && input.question.length > 4000) return send(res, 400, { error: "Keep the question under 4000 characters." });
    try {
      const id = await jobs.createJob(kind, input, { uploadedFile });
      return send(res, 201, { id });
    } catch (error) {
      if (uploadedFile) fs.rmSync(uploadedFile, { force: true });
      return send(res, 400, { error: error.message });
    }
  }

  if ((m = /^\/api\/jobs\/([a-f0-9]{16})(\/.*)?$/.exec(pathname))) {
    const id = m[1];
    const sub = m[2] || "";
    if (!sub && method === "GET") {
      const job = await jobs.getJob(id);
      return job ? send(res, 200, { job }) : send(res, 404, { error: "Investigation not found." });
    }
    if (!sub && method === "DELETE") {
      await jobs.deleteJob(id);
      return send(res, 200, { ok: true });
    }
    if (sub === "/cancel" && method === "POST") {
      jobs.cancel(id);
      return send(res, 200, { ok: true });
    }
    if (sub === "/rerun" && method === "POST") {
      try {
        return send(res, 201, { id: await jobs.rerun(id) });
      } catch (error) {
        return send(res, 400, { error: error.message });
      }
    }
    if (sub === "/commands" && method === "POST") {
      const body = await readJson(req);
      try {
        const seq = await jobs.addCommand(id, String(body.command || ""), Array.isArray(body.args) ? body.args.map(String) : []);
        return send(res, 201, { seq });
      } catch (error) {
        return send(res, 400, { error: error.message });
      }
    }
    if ((m = /^\/files\/([\w.-]+)$/.exec(sub)) && method === "GET") {
      const file = await jobs.getFile(id, m[1]);
      if (!file) return send(res, 404, { error: "File not found." });
      const inline = file.mime.startsWith("image/");
      return send(res, 200, file.buffer, {
        "content-type": file.mime,
        "content-disposition": `${inline ? "inline" : "attachment"}; filename="${id}-${file.name}"`,
        "cache-control": "private, max-age=3600",
      });
    }
    if (sub === "/export" && method === "GET") {
      const job = await jobs.getJob(id);
      if (!job) return send(res, 404, { error: "Investigation not found." });
      return send(res, 200, JSON.stringify(job, null, 2), {
        "content-type": "application/json",
        "content-disposition": `attachment; filename="rea-investigation-${id}.json"`,
      });
    }
  }
  return send(res, 404, { error: "Not found." });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname === "/healthz") return send(res, 200, { ok: true });
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, "Method not allowed");
    return serveStatic(req, res, url.pathname);
  } catch (error) {
    console.error(error);
    if (!res.headersSent) send(res, error.status || 500, { error: error.status ? error.message : "Internal server error." });
    else res.end();
  }
});
server.requestTimeout = 15 * 60 * 1000;
server.listen(PORT, HOST, () => console.log(`REA Web listening on http://${HOST}:${PORT}`));

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    console.log(`Received ${signal}; shutting down.`);
    server.close();
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
