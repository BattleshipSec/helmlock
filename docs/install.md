# Installing helmlock

The [README](../README.md#install) lists the quick ways in. This page has the details.

## Released binaries

The main way in is npm:

```bash
npm install -g helmlock
helmlock demo
```

The npm package downloads the binary for your platform in an install script, so npm install scripts must be enabled. pnpm 10 blocks dependency install scripts by default: use the shell installer instead. `npx helmlock@latest demo` works without a global install.

Alternatives:

- **macOS and Linux (shell installer):**
  ```bash
  curl --proto '=https' --tlsv1.2 -LsSf https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.sh | sh
  ```
- **Windows (PowerShell installer):**
  ```powershell
  powershell -ExecutionPolicy Bypass -c "irm https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.ps1 | iex"
  ```
- The binaries are unsigned for now, so macOS Gatekeeper and Windows SmartScreen may warn the first time.

After an installer, run `helmlock demo` (synthetic data, a throwaway folder) or `helmlock` (your real sessions).

## Verify a download

Every release archive carries a GitHub build attestation and a SHA-256 checksum:

```bash
gh attestation verify helmlock-x86_64-unknown-linux-gnu.tar.xz --repo BattleshipSec/helmlock
sha256sum -c helmlock-x86_64-unknown-linux-gnu.tar.xz.sha256
```

The installers download the archive for your platform from the same release.

## Dev container (builds from source, no local toolchain)

Needs [Docker Desktop](https://www.docker.com/products/docker-desktop/), [VS Code](https://code.visualstudio.com) with the **Dev Containers** extension, and Git. Rust, Node and pnpm all live inside the container.

1. Clone the repo and open the folder in VS Code.
2. **To see your own sessions** (optional; the demo works without this): copy `.devcontainer/local.env.example` to `.devcontainer/local.env` and set `HELMLOCK_HOST_CLAUDE_PROJECTS` to your Claude Code `projects` folder, e.g. `/Users/<you>/.claude/projects` (macOS) or `/home/<you>/.claude/projects` (Linux). The folder is mounted read-only.
3. Run **Dev Containers: Reopen in Container** (the first build takes a few minutes).
4. In the container's terminal:
   ```bash
   pnpm -C web install --frozen-lockfile && pnpm -C web build
   cargo run -p helmlock -- demo --no-open --port 7777   # synthetic data
   cargo run -p helmlock -- up --no-open --port 7777     # your real sessions
   ```
5. Open the printed sign-in link (VS Code forwards the port; see the **Ports** tab).

The container has an outbound firewall; if a download fails, see [dev-environment.md](dev-environment.md), which also covers Windows paths and GitHub Codespaces (the demo works there, but Codespaces can't see your local sessions).

## From source

Needs Rust 1.89+, Node.js **24** (not 25+), pnpm (`corepack enable pnpm`), and a C compiler for the bundled SQLite: `xcode-select --install` on macOS, `build-essential` on Linux, Visual Studio Build Tools (C++) on Windows (the Rust installer offers it).

```bash
git clone https://github.com/BattleshipSec/helmlock.git
cd helmlock
pnpm -C web install --frozen-lockfile
pnpm -C web build
cargo install --path crates/cli
helmlock demo     # try it on synthetic data first
helmlock          # your real sessions: import, open the UI, keep recording
```

If `helmlock` isn't found afterwards, open a new terminal (it's installed to `~/.cargo/bin`).

