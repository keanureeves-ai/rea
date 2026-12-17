# REA Web

A password-protected, mobile-first web interface for the REA reverse-engineering
engine. It runs the real `rea-agents` CLI on the server, so you can investigate
files, GitHub repositories and websites from a phone browser.

## What it does

- **File**: upload a file or give a download link. REA runs `inspect-artifact`,
  then the format-specific readers it suggests (ELF/PE/Mach-O headers, imports,
  exports, hardening, Go/Rust metadata, .NET, APK, packages, firmware and more),
  plus a strings pass.
- **GitHub repository**: downloads the repository archive and runs
  `inspect-artifact`, and `analyze-javascript-application` for JavaScript and
  Electron projects.
- **Website**: opens the page in the server's headless Chromium and runs
  `capture-web-screenshot`, `inspect-web-page` and `analyze-web-bundle`.
- **Follow-up commands**: run any of about 100 allowlisted static REA commands
  (for example `inspect-with-objdump target/app disassemble`) on the same target.
- **AI investigation** (optional): add a question and Claude drives REA step by
  step, then writes a report backed by the Evidence it collected.

Nothing submitted is executed: the commands offered read targets statically.
Every step's full JSON Evidence is browsable and downloadable, and history is
kept in Postgres.

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `APP_PASSWORD` | yes | Password for signing in. |
| `SESSION_SECRET` | recommended | Signs session cookies. |
| `DATABASE_URL` | recommended | Postgres for persistent history. Without it, SQLite in `DATA_DIR` is used and is lost on redeploy. |
| `ANTHROPIC_API_KEY` | for AI | Enables AI investigations. |
| `AI_MODEL` | no | Defaults to `claude-opus-5-5`. |
| `AI_EFFORT` | no | `low` to `max`; defaults to `high`. |
| `AI_MAX_TOOL_CALLS` | no | REA calls per AI investigation; defaults to 30. |
| `MAX_UPLOAD_MB` | no | Upload and download limit; defaults to 100. |

## Run locally

```bash
cd webapp
npm install
APP_PASSWORD=change-me node server.mjs   # http://localhost:10000
```

Or build the Docker image (includes Chromium and binutils):

```bash
docker build -t rea-web webapp
docker run -p 10000:10000 -e APP_PASSWORD=change-me rea-web
```

## Limits

- Native decompilation (Ghidra, Hopper, IDA) is not installed: Ghidra needs
  several GB of memory. Compiled code is covered by the header readers and
  REA's objdump-based disassembly.
- Uploaded targets live on the server's disk only until it restarts. Results
  and reports stay in the database.
- One investigation runs at a time; others wait in a queue.
