<div align="center">

<img src="docs/assets/logo.png" alt="ShieldDeck Logo" width="88" height="88" />

# ShieldDeck

**Self-hosted, ultra-lightweight (~70 MB idle RAM) Multi-VPS Security & Vulnerability Management Panel.**
Spin up in 30 seconds with a single Docker container — scan **Linux OS packages** (Ubuntu, Debian, Alpine), **running Docker images**, and **Node.js projects** across all your VPS hosts over **Agentless SSH** with a central embedded **Trivy** engine.

[![License](https://img.shields.io/badge/License-Apache--2.0-10b981?style=flat-square)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/TheSytx/ShieldDeck?style=flat-square&color=10b981&label=Release)](https://github.com/TheSytx/ShieldDeck/releases)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Read--Only-05d7a0?style=flat-square&labelColor=18181b)](https://shielddeck-demo.sytx.dev)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2Fthesytx%2Fshielddeck-18181b?style=flat-square&logo=docker&logoColor=05d7a0)](https://github.com/TheSytx/ShieldDeck/pkgs/container/shielddeck)
[![Multi-Arch](https://img.shields.io/badge/Platforms-linux%2Famd64%20%7C%20linux%2Farm64-18181b?style=flat-square&labelColor=09090b&color=10b981)](https://github.com/TheSytx/ShieldDeck/pkgs/container/shielddeck)

<br />

**Live Demo (Read-Only):** **[shielddeck-demo.sytx.dev](https://shielddeck-demo.sytx.dev)** — Instant, no-login preview running in `DEMO_MODE=true` with sample servers, deduplicated CVEs, CISA KEV badges, Docker digest updates, and 30-day analytics.

</div>

---

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="ShieldDeck Security Overview Dashboard" width="100%" />
</p>

---

## Why ShieldDeck?

- **100% Agentless SSH Architecture with TOFU Host Key Verification:** Never install Trivy, agents, or background daemons on your target VPS servers. ShieldDeck pins each server's `SHA256` SSH host key fingerprint on first use, blocks unexpected key changes with security alerts, pulls only minimal package metadata (`/etc/os-release`, `dpkg`/`apk`/`rpm` status, and Node.js lockfiles), and runs every scan centrally.
- **Smart Auto-Discovery & Target Pinning:** Run **Discover Targets** on any server (or trigger your first scan directly) to detect OS packages, running Docker containers, and Node.js projects (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) while pruning heavy folders (`node_modules`, `.git`, `dist`, `.next`, `.nuxt`, `/var/lib/docker`). Pin or unpin targets or add custom ones manually.
- **Low-RAM Sequential Trivy Queue (`concurrency = 1`):** Jobs execute in a strict FIFO queue with a shared 6-hour cached Trivy vulnerability DB, automatic `/tmp/scan-<id>` cleanup, and graceful warning handling for locally built Docker images.
- **Live SSE Console & CVE Diffing:** Stream scan progress and dark monospace scanner logs in real time via Server-Sent Events, with automatic `+new` and `-fixed` CVE diff tracking on every run.
- **Actionable Vulnerability Explorer:** Unified CVE table with `Fixable only` enabled by default, click-to-open detail drawer with one-click copyable remediation commands (`apt`, `apk`, `npm`/`pnpm`/`yarn`, `docker compose`), and audit-trailed `Ignore / Acknowledge` suppression rules.
- **Local SQLite Analytics, Schedules & Alerts:** Segmented severity distribution bar, Recharts historical trends, riskiest hosts/targets ranking, global & per-server cron schedules, and Discord / Telegram / Generic Webhook notifications for newly introduced fixable Critical/High CVEs.
- **Encrypted Credentials & First-Run Protection:** First-run `/setup` wizard protected by a one-time setup token (`bcryptjs` + HTTP-only signed session cookies) and **AES-256-GCM** encryption inside SQLite for all SSH private keys, passphrases, passwords, private registry tokens, and webhook URLs.
- **Single Multi-Arch Container (`linux/amd64` & `linux/arm64`):** Bundles Node.js 22, Express, compiled React SPA, SQLite, and the official architecture-matched Trivy binary into one container with a single `/app/data` volume.

---

## Screenshots

| Unified Vulnerabilities Explorer | One-Click Remediation & CVE Drawer |
| :---: | :---: |
| ![ShieldDeck Vulnerabilities](docs/screenshots/vulnerabilities.png) | ![ShieldDeck Vulnerability Details Drawer](docs/screenshots/vulnerabilities-details.png) |

| Auto-Discovered Targets & Pinning | Live SSE Scanner Console |
| :---: | :---: |
| ![ShieldDeck Targets](docs/screenshots/targets.png) | ![ShieldDeck Live Scanner Console](docs/screenshots/scan-detail.png) |

<p align="center">
  <img src="docs/screenshots/analytics.png" alt="ShieldDeck Local SQLite Security Analytics" width="100%" />
</p>

---

## 30-Second Quick Start

### Option A: Docker Compose (Recommended)

Create a `docker-compose.yml` file (matches the repository's `docker-compose.yml`):

```yaml
services:
  shielddeck:
    image: ghcr.io/thesytx/shielddeck:latest
    # Uncomment the line below to build locally from source instead:
    # build: .
    container_name: shielddeck
    restart: unless-stopped
    ports:
      - "${BIND_IP:-127.0.0.1}:${PORT:-3000}:3000"
    environment:
      NODE_ENV: production
      PORT: 3000
      DATA_DIR: /app/data
      TRIVY_CACHE_DIR: /app/data/trivy-cache
      # Optional: provide a fixed 32+ char secret; otherwise persisted in /app/data/.secret
      # APP_SECRET: change-me-to-a-long-random-hex-secret
      # Optional: fix the one-time /setup token (otherwise auto-generated and printed in container logs)
      # SETUP_TOKEN: change-me-one-time-setup-token
      # Set to true when serving behind an HTTPS reverse proxy (Nginx, Caddy, Traefik, Cloudflare Tunnel)
      COOKIE_SECURE: "${COOKIE_SECURE:-false}"
      # Set to true to launch an isolated, read-only live demo with sample data
      DEMO_MODE: "${DEMO_MODE:-false}"
      # Set to true to disable periodic GitHub release update checks
      DISABLE_UPDATE_CHECK: "${DISABLE_UPDATE_CHECK:-false}"
    volumes:
      - shielddeck_data:/app/data
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:3000/api/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s

volumes:
  shielddeck_data:
```

Start the container:

```bash
docker compose up -d
```

> **Network Binding & Access:** By default, ShieldDeck binds to `127.0.0.1:3000` so the panel is not exposed directly on public interfaces.
> - **Reverse Proxy / Cloudflare Tunnel (Recommended):** Proxy HTTPS traffic to `http://127.0.0.1:3000` and set `COOKIE_SECURE=true`.
> - **Quick SSH Tunnel from a remote VPS:** `ssh -L 3000:127.0.0.1:3000 user@your-vps`, then open `http://localhost:3000`.
> - **Private LAN access:** Set `BIND_IP=0.0.0.0` in your `.env` file before running `docker compose up -d`.

### Option B: Single-Line `docker run`

```bash
docker run -d \
  --name shielddeck \
  --restart unless-stopped \
  -p 127.0.0.1:3000:3000 \
  -v shielddeck_data:/app/data \
  ghcr.io/thesytx/shielddeck:latest
```

### Option C: Try Locally in Read-Only Demo Mode (No VPS Required)

Preview all screens with realistic sample servers, CISA KEV badges, Docker digest updates, and 30-day analytics without connecting any host or touching a production database:

```bash
docker run --rm -p 127.0.0.1:3000:3000 -e DEMO_MODE=true ghcr.io/thesytx/shielddeck:latest
```

### Option D: Build Locally from Source

```bash
git clone https://github.com/TheSytx/ShieldDeck.git
cd ShieldDeck
docker build -t shielddeck:local .
docker run -d --name shielddeck -p 127.0.0.1:3000:3000 -v shielddeck_data:/app/data shielddeck:local
```

### First-Run Setup

1. Retrieve the one-time setup token printed at startup (unless you pre-set `SETUP_TOKEN`):
   ```bash
   docker logs shielddeck
   ```
2. Open **[http://localhost:3000](http://localhost:3000)** — ShieldDeck redirects automatically to `/setup`.
3. Paste the one-time setup token and create your local administrator account (the token is immediately invalidated once setup completes).
4. Go to **Servers → Add Server**, click **Test Connection** to verify and pin the host's `SHA256` SSH fingerprint, click **Discover Targets**, and trigger your first scan.

---

## Target Host Setup (Dedicated SSH User)

Instead of connecting as `root`, you can create a dedicated non-root `shielddeck` user on each target Linux VPS:

```bash
# 1. Create a dedicated user without a login password
sudo adduser --disabled-password --gecos "ShieldDeck Scanner" shielddeck

# 2. (Optional) Grant Docker inspection access if you want to discover running containers
sudo usermod -aG docker shielddeck

# 3. Prepare SSH authorized_keys directory
sudo install -d -m 700 -o shielddeck -g shielddeck /home/shielddeck/.ssh
```

> **Security Note on the `docker` Group:** On Linux, membership in the `docker` group is effectively **root-equivalent** because anyone who can talk to `/var/run/docker.sock` can mount the host filesystem. If you only want to scan **OS packages** and **Node.js projects**, omit step 2 (`usermod -aG docker`) — ShieldDeck will gracefully skip Docker container discovery and still scan all accessible OS and Node.js targets.

Harden `/home/shielddeck/.ssh/authorized_keys` by restricting the SSH key options so the key cannot be used for port forwarding, agent forwarding, X11, or interactive PTY shells:

```text
no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA... shielddeck-scanner
```

```bash
sudo chmod 600 /home/shielddeck/.ssh/authorized_keys
sudo chown shielddeck:shielddeck /home/shielddeck/.ssh/authorized_keys
```

---

## Architecture Overview

```text
ShieldDeck Container (Node.js 22 + Express + SQLite + Embedded Trivy)
   │
   ├── Agentless SSH / SFTP ──▶ Target Linux VPS Hosts
   │     ├── OS Packages: /etc/os-release + /var/lib/dpkg/status or /lib/apk/db/installed
   │     ├── Docker Containers: docker ps --format '{{.Names}}\t{{.Image}}\t{{.ID}}'
   │     └── Node.js Projects: maxdepth 4 lockfiles (pruning node_modules, .git, dist, .next, ...)
   │
   ├── Central Trivy Engine (FIFO Queue, Concurrency = 1)
   │     ├── Shared DB Cache: /app/data/trivy-cache (auto-refreshed every 6h)
   │     ├── trivy rootfs  -> Staged OS package metadata (/tmp/scan-<id>/os-*)
   │     ├── trivy fs      -> Staged Node.js lockfiles (/tmp/scan-<id>/node-*)
   │     └── trivy image   -> Pinned Docker image references
   │
   └── Persistent Volume (/app/data)
         ├── shielddeck.db (SQLite + Drizzle ORM)
         ├── .secret       (Auto-generated master key for AES-256-GCM)
         └── trivy-cache/  (Shared Trivy vulnerability database)
```

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `BIND_IP` | `127.0.0.1` | Host interface address bound by `docker-compose.yml` (set `0.0.0.0` for LAN exposure) |
| `PORT` | `3000` | HTTP port for both `/api/*` and the static React SPA |
| `DATA_DIR` | `/app/data` | Persistent storage directory for SQLite and `.secret` |
| `TRIVY_CACHE_DIR` | `/app/data/trivy-cache` | Local Trivy vulnerability DB cache |
| `TRIVY_BIN` | `/usr/local/bin/trivy` | Path to the Trivy CLI binary |
| `APP_SECRET` | *(auto-generated)* | Master encryption secret (32+ chars); persisted in `$DATA_DIR/.secret` if omitted |
| `SETUP_TOKEN` | *(auto-generated)* | Optional fixed one-time token for `/setup`; auto-generated and printed to stdout on first boot when omitted |
| `COOKIE_SECURE` | `false` | Set `true` when serving behind an HTTPS reverse proxy or Cloudflare Tunnel |
| `DEMO_MODE` | `false` | Set `true` to run an isolated, read-only demo with pre-seeded sample data and zero external SSH/Trivy/network calls |
| `DISABLE_UPDATE_CHECK` | `false` | Set `true` to disable periodic GitHub release version checks |

---

## Local Development

```bash
# Install dependencies across all workspaces (shared, server, client)
npm install

# Run Express backend (port 3000) and Vite frontend (port 5173) concurrently
npm run dev

# Run strict TypeScript type-checking across all workspaces
npm run type-check

# Build shared, server, and client for production
npm run build
```

---

## License

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for the full license text.
