<div align="center">

<img src="docs/assets/logo.svg" alt="ShieldDeck Logo" width="88" height="88" />

# ShieldDeck

**Self-hosted, ultra-lightweight (~70 MB idle RAM) Multi-VPS Security & Vulnerability Management Panel.**
Spin up in 30 seconds with a single Docker container — scan **Linux OS packages** (Ubuntu, Debian, Alpine), **running Docker images**, and **Node.js projects** across all your VPS hosts over **Agentless SSH** with a central embedded **Trivy** engine.

[![License](https://img.shields.io/badge/License-Apache--2.0-10b981?style=flat-square)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/TheSytx/ShieldDeck?style=flat-square&color=10b981&label=Release)](https://github.com/TheSytx/ShieldDeck/releases)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2Fthesytx%2Fshielddeck-18181b?style=flat-square&logo=docker&logoColor=05d7a0)](https://github.com/TheSytx/ShieldDeck/pkgs/container/shielddeck)
[![Multi-Arch](https://img.shields.io/badge/Platforms-linux%2Famd64%20%7C%20linux%2Farm64-18181b?style=flat-square&labelColor=09090b&color=10b981)](https://github.com/TheSytx/ShieldDeck/pkgs/container/shielddeck)

</div>

---

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="ShieldDeck Security Overview Dashboard" width="100%" />
</p>

---

## Why ShieldDeck?

- **100% Agentless SSH Architecture:** Never install Trivy, agents, or background daemons on your target VPS servers. ShieldDeck connects over SSH/SFTP, pulls only minimal package metadata (`/etc/os-release`, `dpkg`/`apk` status, and Node.js lockfiles), and runs every scan centrally.
- **Smart Auto-Discovery & Target Pinning:** Run **Discover Targets** on any server (or trigger your first scan directly) to detect OS packages, running Docker containers, and Node.js projects (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) while pruning heavy folders (`node_modules`, `.git`, `dist`, `.next`, `.nuxt`, `/var/lib/docker`). Pin or unpin targets or add custom ones manually.
- **Low-RAM Sequential Trivy Queue (`concurrency = 1`):** Jobs execute in a strict FIFO queue with a shared 6-hour cached Trivy vulnerability DB, automatic `/tmp/scan-<id>` cleanup, and graceful warning handling for locally built Docker images.
- **Live SSE Console & CVE Diffing:** Stream scan progress and dark monospace scanner logs in real time via Server-Sent Events, with automatic `+new` and `-fixed` CVE diff tracking on every run.
- **Actionable Vulnerability Explorer:** Unified CVE table with `Fixable only` enabled by default, click-to-open detail drawer with one-click copyable remediation commands (`apt`, `apk`, `npm`/`pnpm`/`yarn`, `docker compose`), and audit-trailed `Ignore / Acknowledge` suppression rules.
- **Local SQLite Analytics, Schedules & Alerts:** Segmented severity distribution bar, Recharts historical trends, riskiest hosts/targets ranking, global & per-server cron schedules, and Discord / Telegram / Generic Webhook notifications for newly introduced fixable Critical/High CVEs.
- **Encrypted Credentials at Rest:** First-run `/setup` wizard (`bcryptjs` + HTTP-only signed session cookies) and **AES-256-GCM** encryption inside SQLite for all SSH private keys, passphrases, passwords, and webhook URLs.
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

Create a `docker-compose.yml` file:

```yaml
services:
  shielddeck:
    image: ghcr.io/thesytx/shielddeck:latest
    container_name: shielddeck
    restart: unless-stopped
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
      - PORT=3000
      - DATA_DIR=/app/data
      - TRIVY_CACHE_DIR=/app/data/trivy-cache
      - COOKIE_SECURE=false
    volumes:
      - shielddeck_data:/app/data

volumes:
  shielddeck_data:
```

Start the container:

```bash
docker compose up -d
```

### Option B: Single-Line `docker run`

```bash
docker run -d \
  --name shielddeck \
  --restart unless-stopped \
  -p 3000:3000 \
  -v shielddeck_data:/app/data \
  ghcr.io/thesytx/shielddeck:latest
```

### Option C: Build Locally from Source

```bash
git clone https://github.com/TheSytx/ShieldDeck.git
cd ShieldDeck
docker build -t shielddeck:local .
docker run -d --name shielddeck -p 3000:3000 -v shielddeck_data:/app/data shielddeck:local
```

Then open **[http://localhost:3000](http://localhost:3000)**:

1. ShieldDeck opens the `/setup` wizard automatically on first boot.
2. Create your local administrator account.
3. Go to **Servers → Add Server**, test your SSH connection, click **Discover Targets**, and trigger your first scan.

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
| `PORT` | `3000` | HTTP port for both `/api/*` and the static React SPA |
| `DATA_DIR` | `/app/data` | Persistent storage directory for SQLite and `.secret` |
| `TRIVY_CACHE_DIR` | `/app/data/trivy-cache` | Local Trivy vulnerability DB cache |
| `TRIVY_BIN` | `/usr/local/bin/trivy` | Path to the Trivy CLI binary |
| `APP_SECRET` | *(auto-generated)* | Master encryption secret (32+ chars); persisted in `$DATA_DIR/.secret` if omitted |
| `COOKIE_SECURE` | `false` | Set `true` when serving behind an HTTPS reverse proxy |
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
