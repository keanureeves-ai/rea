// Network helpers: public-URL checks (so the server cannot be pointed at its
// own private network) and size-capped downloads.
import dns from "node:dns/promises";
import net from "node:net";
import fs from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

function privateAddress(address) {
  if (net.isIPv4(address)) {
    const [a, b] = address.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19)) || a >= 224
    );
  }
  const lower = address.toLowerCase();
  if (lower.startsWith("::ffff:")) return privateAddress(lower.slice(7));
  return lower === "::" || lower === "::1" || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80");
}

/** Throws unless url is http(s) and every address it resolves to is public. */
export async function assertPublicUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error("That is not a valid URL.");
  }
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Only http:// and https:// URLs are supported.");
  if (url.username || url.password) throw new Error("URLs with embedded credentials are not accepted.");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true }).catch(() => [])).map((a) => a.address);
  if (addresses.length === 0) throw new Error(`Could not resolve ${host}.`);
  if (addresses.some(privateAddress)) throw new Error("Private or internal network addresses are not allowed.");
  return url;
}

/** Download a public URL to dest, following up to 5 redirects, capped at maxBytes. */
export async function download(input, dest, { maxBytes, timeoutMs = 120000 } = {}) {
  let current = input;
  for (let hop = 0; hop < 6; hop++) {
    await assertPublicUrl(current);
    const response = await fetch(current, {
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: { "user-agent": "rea-web/1.0" },
    });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      if (!location) throw new Error("Redirect without a location.");
      current = new URL(location, current).toString();
      continue;
    }
    if (!response.ok) throw new Error(`Download failed: HTTP ${response.status} from ${new URL(current).host}.`);
    const declared = Number(response.headers.get("content-length") || 0);
    if (declared > maxBytes) throw new Error(`The file is ${Math.round(declared / 1e6)} MB; the limit is ${Math.round(maxBytes / 1e6)} MB.`);
    let received = 0;
    const limiter = new TransformStream({
      transform(chunk, controller) {
        received += chunk.byteLength;
        if (received > maxBytes) controller.error(new Error(`The download exceeded the ${Math.round(maxBytes / 1e6)} MB limit.`));
        else controller.enqueue(chunk);
      },
    });
    await pipeline(Readable.fromWeb(response.body.pipeThrough(limiter)), fs.createWriteStream(dest));
    return { bytes: received, finalUrl: current, contentType: response.headers.get("content-type") || "" };
  }
  throw new Error("Too many redirects.");
}

/** Parse a GitHub repository URL into {owner, repo, ref}. */
export function parseGitHubUrl(input) {
  let url;
  try {
    url = new URL(input.trim());
  } catch {
    return null;
  }
  if (!/^(www\.)?github\.com$/i.test(url.hostname)) return null;
  const parts = url.pathname.split("/").filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/, "");
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;
  let ref = "HEAD";
  if (parts[2] === "tree" && parts[3]) ref = decodeURIComponent(parts.slice(3).join("/"));
  return { owner, repo, ref };
}
