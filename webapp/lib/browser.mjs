// Launches a private headless Chromium with a loopback DevTools endpoint so
// REA's website commands (which attach over CDP) can analyse a page.
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

function findChromium() {
  const candidates = [
    process.env.CHROMIUM_PATH,
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
  ];
  try {
    for (const dir of fs.readdirSync("/opt/pw-browsers")) {
      if (dir.startsWith("chromium-")) candidates.push(`/opt/pw-browsers/${dir}/chrome-linux64/chrome`);
    }
  } catch {}
  return candidates.find((c) => c && fs.existsSync(c));
}

export function chromiumAvailable() {
  return Boolean(findChromium());
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function openPage(url, { workspace, settleMs = 6000 } = {}) {
  const executable = findChromium();
  if (!executable) throw new Error("Chromium is not installed on this server, so websites cannot be analysed.");
  const port = await freePort();
  const profile = path.join(workspace, ".chromium");
  fs.mkdirSync(profile, { recursive: true });
  const args = [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-background-networking",
    "--mute-audio",
    "--window-size=1280,900",
    `--remote-debugging-port=${port}`,
    "--remote-debugging-address=127.0.0.1",
    `--user-data-dir=${profile}`,
    "about:blank",
  ];
  if (process.env.CHROMIUM_PROXY) args.splice(-1, 0, `--proxy-server=${process.env.CHROMIUM_PROXY}`, "--ignore-certificate-errors");
  const child = spawn(executable, args, { stdio: "ignore", detached: true });
  const close = () => {
    try { process.kill(-child.pid, "SIGKILL"); } catch {}
  };
  const endpoint = `http://127.0.0.1:${port}`;
  try {
    let ready = false;
    for (let i = 0; i < 60 && !ready; i++) {
      await sleep(250);
      ready = await fetch(`${endpoint}/json/version`).then((r) => r.ok, () => false);
    }
    if (!ready) throw new Error("Chromium did not start in time.");
    const created = await fetch(`${endpoint}/json/new?${encodeURI(url)}`, { method: "PUT" }).then((r) => r.json());
    await sleep(settleMs);
    const targets = await fetch(`${endpoint}/json/list`).then((r) => r.json());
    const target = targets.find((t) => t.id === created.id) || targets.find((t) => t.type === "page" && t.url !== "about:blank");
    if (!target) throw new Error("The page did not open.");
    return { endpoint, targetId: target.id, pageUrl: target.url, title: target.title, close };
  } catch (error) {
    close();
    throw error;
  }
}
