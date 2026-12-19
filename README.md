# VulnWatch

Automated daily security and vulnerability auditing for Debian systems, powered by sandboxed Claude Code and delivered to Discord.

[![Debian](https://img.shields.io/badge/Debian-12%20%7C%2013%20%7C%20testing%20%7C%20sid-A81D33)](https://www.debian.org/)
[![Python](https://img.shields.io/badge/Python-3%20(stdlib%20only)-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ECC71.svg)](LICENSE)

## Overview

Each day on a Debian host, VulnWatch runs a multi-stage audit pipeline:

1. **Deterministic collection (`root`, no AI, ~2-5 min)**: gathers open CVEs via `debsecan`, cross-references them with the **CISA KEV** catalog (actively exploited vulnerabilities) and **EPSS** scores, collects pending security updates, listening ports, network connections, user accounts and SSH keys, persistence mechanisms, modified package binaries (`dpkg --verify`), SUID/SGID files, suspicious processes, system/auth/web logs, and non-apt software, then computes **day-over-day diffs**.
2. **Prioritization and caching**: only high-priority, uncached CVEs are queued for AI analysis under a daily quota, avoiding redundant lookups across runs.
3. **Read-only Claude Code analysis**: produces structured findings per vulnerability (CVE/DSA, mechanism, remediation, and whether indicators suggest local exploitation) using restricted web lookups (Debian Security Tracker first).
4. **Discord reporting and archiving**: posts summary embeds with the full Markdown report attached, then merges validated cache updates.
5. **Sunday deep audit**: audits its own prompt and permissions, performs a full **exposed services audit** (web apps, APIs, databases, OSV dependency checks, and incremental code review), and sends a **weekly reminder** of unresolved issues.

## Architecture

```mermaid
flowchart TD
    T["systemd timer<br/>06:17 +/- 10 min"] --> S["vulnwatch.service"]

    subgraph ROOT1 ["1. Collection & Integrity (root, no AI)"]
        C["lib/collect.sh + prioritize.py<br/>CVEs (debsecan/KEV/EPSS), IOCs, diffs"]
        SV["lib/services.py (Sunday)<br/>Ports, probes, OSV, redacted copies"]
        I["lib/integrity.py<br/>SHA-256 baseline (chattr +i), perms, dpkg"]
    end

    subgraph CLAUDE ["2. AI Analysis (user: vulnwatch, read-only sandbox)"]
        A1["lib/analyze.sh - Pass 1<br/>Haiku (quiet day) or Sonnet (alert/Sunday)"]
        A2["lib/analyze.sh - Pass 2 (Sunday)<br/>Sonnet - modified exposed code only"]
    end

    subgraph ROOT2 ["3. Post-processing (root, ExecStopPost)"]
        P["lib/post.py<br/>JSON validation, cache updates"]
        D["Discord Webhook<br/>Embeds + .md report"]
        R["/var/lib/vulnwatch/reports/YYYY-MM-DD.md"]
    end

    S --> C
    C -. "Sunday / force-services" .-> SV
    C --> I
    I --> A1
    SV -. "If code changed" .-> A2
    A1 --> P
    A2 -.-> P
    P --> D
    P --> R
```

## Capabilities

| Area | Details |
|---|---|
| **CVEs & Prioritization** | `debsecan` (`DEBSECAN_SUITE=auto`), CISA KEV and EPSS enrichment, distinction between installable updates and blocked fixes (`hold`, pinning, missing repo component), noise suppression for obsolete unused packages. |
| **Intrusion Detection (IOCs)** | New listening ports, new SUID/SGID binaries (excluding container storage), altered package files (`dpkg --verify`), extra UID 0 accounts, SSH key changes, persistence changes (`cron`, `systemd`, APT hooks, profiles, `ld.so.preload`), `memfd`/deleted/`/tmp` processes, unexpected shell or interpreter network connections, SSH/`sudo`/web logs, optional Sunday `rkhunter` run. |
| **Non-apt Software** | Tracks running Docker images, `/usr/local` pip packages, global `npm`, `snap`, and `flatpak`, checked via web search within a daily quota (`SOFTWARE_CHECK_MAX`). |
| **Exposed Services Audit** *(Sunday)* | Firewall (`nftables`/`ufw`) and Docker port-mapping analysis, reverse-proxy mapping (nginx, Apache, Caddy), non-destructive local probes, OSV dependency auditing, secret detection, and incremental code review. |
| **Reminders & Tracking** | Daily re-detailing of open KEV/critical issues with a one-line summary of other open findings; weekly Sunday digest listing all open package CVEs (with age in days, fix availability, KEV status), open code findings, severe service issues, and items resolved over the past 7 days. |

## Weekly Exposed Services Audit (Sunday)

### 1. Deterministic checks without AI (`lib/services.py`)

- **Network exposure**: listening address of every port, estimated firewall policy (`nftables`/`ufw`: open, restricted to specific IPs or VPN interfaces, or blocked), Docker-published ports (which bypass `ufw`), and local services exposed behind nginx, Apache, or Caddy reverse proxies.
- **Non-destructive local probes** *(GET requests sent from the host's own IP)*:
  - Unauthenticated services: Redis, Memcached, Elasticsearch, CouchDB, Docker API, and exposed databases.
  - Web exposure checks: downloadable `.git` and `.env`, `phpinfo`, `server-status`, Spring `actuator`, `pprof`, phpMyAdmin, and directory listings.
  - TLS and HTTP hygiene: certificate expiration and protocol version, HTTP without HTTPS redirect, missing security headers, and disclosed server versions.
- **Static project analysis** *(code behind exposed ports, web roots, `docker compose`, `SERVICE_EXTRA_PATHS`)*:
  - Vulnerable dependencies via the **OSV** API (`npm`, `PyPI`, `Composer`, `RubyGems`, `Go`, `Cargo`, excluding dev dependencies).
  - Plaintext secret detection, route discovery, and dangerous sinks (shell execution, concatenated SQL, `eval`, unsafe deserialization, SSTI, user-controlled file paths or URLs, debug mode, permissive CORS, unverified TLS, JWT issues).

### 2. Incremental code review with Claude (Pass 2, Sonnet — only when needed)

- **Per-file SHA-256 tracking**: unchanged projects are skipped (0 tokens). Modified projects are reviewed **incrementally**: only changed files are sent, along with open findings to verify whether they have been fixed. A full review is forced every `SERVICE_FULL_REVIEW_WEEKS` weeks.
- **Quotas**: capped at `SERVICE_REVIEW_MAX_PROJECTS` projects and `SERVICE_REVIEW_MAX_FILES` files per project each Sunday. Deferred files retain their previous hash and are picked up the following Sunday.
- **Redacted copies only (`run/review/`)**: API keys, tokens, passwords, and embedded URL credentials are replaced with `[SECRET]` before Claude sees the code; `.env` files are never copied. Claude never contacts services or attempts exploitation.
- **Persistent finding state**: findings remain in `state/services-cache.json` with their first-seen date until a subsequent review of the affected file confirms remediation.

> Firewall exposure is estimated from inside the host. Confirm it externally once (e.g., `nmap -Pn -p- <public-ip>`).
> To run the services audit on another day:
> ```bash
> sudo touch /var/lib/vulnwatch/force-services && sudo systemctl start vulnwatch.service
> ```

## Automatic Model Selection

| Scenario | Model | Rationale |
|---|---|---|
| Quiet day (nothing new, no IOCs) | `haiku` | Digest review with little or no web research; fast and inexpensive extraction/triage. |
| New priority CVEs, KEV, IOCs, failed integrity check, Sunday, or first run | `sonnet` | Requires reachability/exploitability judgment, log correlation, and stronger prompt-injection resilience. |
| Sunday exposed-services code review (modified projects only) | `sonnet` (`MODEL_SERVICES`) | Tracing untrusted input from request to dangerous sink requires deeper reasoning than Haiku provides. |

Model selection reasons are recorded in `triage.json` and printed at the bottom of each report. To pin a single model permanently, set `FORCE_MODEL=sonnet` in `/etc/vulnwatch/vulnwatch.conf`.

## Noise Filtering

- **Debian suite detection**: `DEBSECAN_SUITE=auto` uses the actual suite providing `base-files` (on `sid`, `/etc/os-release` reports `forky`, whose tracker data lists no available fixes).
- **Available updates vs. blocked fixes**: security updates are packages that `apt` can upgrade and for which `debsecan` reports a fix (works without a `-security` repository, including on testing/sid). Blocked fixes are fixes published in the suite that `apt` cannot install (missing repo component such as `non-free-firmware`, pinning, or `apt-mark hold`).
- **Obsolete package versions**: CVEs on obsolete or superseded packages (old kernels, old shared libraries such as `libavutil59` alongside `libavutil61`) that ship no executable commands and have no files loaded by any running process are grouped into a single purge recommendation rather than analyzed individually. The running kernel and the newest installed kernel are never excluded.
- **Network connections**: shells (`bash`, `nc`, `socat`, etc.) with active connections always alert; interpreters (`python`, `node`, `php`, etc.) alert only in a previously unseen context (systemd unit or session + user).
- **SUID tracking**: container storage directories are excluded via `SUID_EXCLUDE`.
- **Web logs**: Sunday self-probes (`User-Agent: vulnwatch-selfcheck` originating from a local host IP) are ignored; identical requests from external IPs still alert.
- **Exposure classification**: services reachable from the LAN or restricted only by GeoIP are treated as public; "restricted" means limited to specific IP addresses or a VPN interface. A firewall is considered effective only if it blocks or restricts at least one common port (default-accept chains created by Docker/LXC do not count). Docker-published ports are only considered filtered by prerouting rules.

## Installation

Supported on **Debian 12 (Bookworm), 13 (Trixie), testing, and sid**.

### 1. Clone and install

```bash
git clone https://github.com/Poul0s/vulnwatch.git
cd vulnwatch
sudo ./install.sh
```

Forgejo mirror: `git clone https://git.psalame.fr/psalame/vulnwatch.git`

`install.sh` installs required packages (`debsecan`, `jq`, `curl`, `ca-certificates`, `gnupg`, `python3`, `bubblewrap`, `socat`, `e2fsprogs`, and `needrestart` when safe to install), adds Anthropic's signed `apt` repository for `claude-code` (verifying the GPG key fingerprint), creates the unprivileged `vulnwatch` user, deploys all files, and generates the immutable SHA-256 baseline.

Note the `prompt.md` SHA-256 fingerprint printed at the end of installation **outside the machine** (for example, in a password manager).

### 2. Configure Claude authentication

```bash
# Option A - Claude Pro/Max subscription (run on any machine with a browser):
claude setup-token                  # outputs a 1-year OAuth token
sudo nano /etc/vulnwatch/claude.env # CLAUDE_CODE_OAUTH_TOKEN=...

# Option B - Anthropic Console API key (pay-as-you-go):
sudo nano /etc/vulnwatch/claude.env # ANTHROPIC_API_KEY=...
```

### 3. Configure the Discord webhook

In Discord: *Channel Settings -> Integrations -> Webhooks -> New Webhook -> Copy Webhook URL*.

```bash
sudo nano /etc/vulnwatch/discord.env
# DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
```

### 4. Initial run and testing

```bash
# First manual run (populates the cache; takes longer than subsequent runs)
sudo systemctl start vulnwatch.service
journalctl -u vulnwatch -f

# Test full Sunday mode (prompt audit + exposed services + weekly reminder)
sudo touch /var/lib/vulnwatch/force-sunday && sudo systemctl start vulnwatch.service
```

### Scheduling

`vulnwatch.timer` runs daily at **06:17** (+/- 10 minutes, with `Persistent=true` to catch up after downtime).

- Change the schedule:
  ```bash
  sudo systemctl edit --full vulnwatch.timer
  sudo ./install.sh --rebaseline
  ```
- Use `cron` instead of the systemd timer (keeping `vulnwatch.service` for sandboxing):
  ```bash
  sudo systemctl disable --now vulnwatch.timer
  echo '17 6 * * * root systemctl start vulnwatch.service' | sudo tee /etc/cron.d/vulnwatch
  ```

## Security Model

An AI agent reading system logs, third-party code, and web pages will eventually encounter prompt injection attempts. VulnWatch is designed with defense in depth:

| Layer | Controls |
|---|---|
| **Strict read-only permissions** | Tools limited to `Read`, `Grep`, `Glob`, `Bash` (read-only command allowlist), `WebSearch`, and `WebFetch` (security domains allowlist). Runs with `--permission-mode dontAsk` and `disableBypassPermissionsMode`. |
| **OS & sandbox isolation** | Dedicated unprivileged `vulnwatch` account, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `bubblewrap` sandbox **with no network access** for `Bash`, and Claude credentials stripped from sandboxed command environments. |
| **Secret isolation** | `/etc/vulnwatch/discord.env` (`root:root 600`) is read only by `post.py` as `root` and is never accessible to Claude. `@everyone`, `@here`, and `<@...>` mentions are neutralized before posting. |
| **Delegated writes** | Claude never writes to the cache directly. It returns `cache_updates` inside a schema-validated JSON payload (`etc/report.schema.json`), which `post.py` filters, truncates, and merges. |
| **Configuration lockdown** | `--safe-mode` + `--setting-sources project` prevents loading any `CLAUDE.md`, hooks, MCP servers, skills, or auto-memory from the `vulnwatch` home directory; only root-owned `/etc/vulnwatch/claude-settings.json` applies. |
| **Signed binary provenance** | `claude-code` is installed from Anthropic's signed `apt` repository (GPG fingerprint verified during setup) and checked daily via `dpkg --verify`. |

### Two-Tier Prompt Integrity Verification

Because a language model cannot reliably detect tampering with its own instructions:

1. **Deterministic daily check (`lib/integrity.py`)**: verifies SHA-256 checksums of prompts, settings, scripts, and systemd units against `/etc/vulnwatch/baseline.sha256` (immutable via `chattr +i`), ownership and file modes, unexpected files, systemd drop-in overrides, persistence artifacts in `vulnwatch`'s home directory, invisible Unicode characters in `prompt.md`, and `dpkg --verify` on `claude-code`. Any failure marks the report red and forces Sonnet.
2. **Semantic Sunday audit**: Claude inspects its prompt, permissions, and cached summaries as untrusted data to flag foreign instructions.

The Sunday report displays the prefix of `prompt.md`'s SHA-256 hash; compare it against the copy stored **off-host** (the only reliable check if an attacker gained `root`). After any intentional change to prompts, scripts, or settings, run:

```bash
sudo ./install.sh --rebaseline
```

## Configuration and Cost Controls

Non-secret settings live in `/etc/vulnwatch/vulnwatch.conf`:

| Setting | Default | Description |
|---|---|---|
| `HOST_LABEL` | *(hostname)* | Host label shown in Discord embeds |
| `MODEL_ROUTINE` / `MODEL_DEEP` | `haiku` / `sonnet` | Models selected by triage (override with `FORCE_MODEL`) |
| `MAX_BUDGET_USD` / `MAX_BUDGET_USD_SERVICES` | `1.50` / `3.00` | Per-run USD caps (estimated cost is shown in Discord) |
| `MAX_TURNS_DEEP` / `MAX_TURNS_ROUTINE` | `45` / `20` | Maximum Claude turns per run |
| `SHORTLIST_MAX` / `RESEARCH_MAX` | `40` / `12` | Daily CVE shortlist size and max web-researched CVEs |
| `SOFTWARE_CHECK_MAX` | `5` | Max non-apt software packages checked per day |
| `DEBSECAN_SUITE` | `auto` | Debian suite for `debsecan` (`auto`, `bookworm`, `trixie`, `forky`, `sid`) |
| `ENABLE_BASH` | `1` | Enable sandboxed `Bash` tool (`0` if `bubblewrap` is unavailable, e.g. LXC) |
| `SERVICE_REVIEW_MAX_PROJECTS` / `_FILES` | `3` / `60` | Weekly exposed-code review quotas |
| `SERVICE_FULL_REVIEW_WEEKS` | `12` | Force a full project review after N unchanged weeks |
| `SERVICE_EXTRA_PATHS` | *(empty)* | Space-separated extra project directories to include on Sundays |

**Known limits**: the initial run populates the CVE cache and clears the backlog over a few days; log inspection covers the interval since the previous run; "no indicators found" is not proof of absence of compromise.

## Project Structure

```text
vulnwatch/
├── install.sh                    # Installer, Claude Code APT repo, permissions & SHA-256 baseline
├── etc/
│   ├── vulnwatch.conf            # Non-secret configuration (models, quotas, exclusions)
│   ├── claude-settings.json      # Read-only tool permissions, allow/deny lists & sandbox config
│   ├── prompt.md                 # Daily and Sunday audit instructions
│   ├── prompt-services.md        # Exposed-services code review instructions
│   ├── report.schema.json        # Strict JSON schema for the main audit output
│   └── services.schema.json      # Strict JSON schema for the services review output
├── lib/
│   ├── collect.sh                # Root system snapshot, daily diff, and IOC collection
│   ├── prioritize.py             # debsecan + CISA KEV + EPSS prioritization and model triage
│   ├── services.py               # Firewall/proxy analysis, probes, OSV checks, and redacted copies
│   ├── integrity.py              # Deterministic integrity checker (baseline, perms, artifacts)
│   ├── analyze.sh                # Sandboxed Claude Code orchestration (pass 1 & pass 2)
│   └── post.py                   # Output validation, cache merging, .md archiving, Discord webhook
└── systemd/
    ├── vulnwatch.service         # Hardened oneshot unit (root pre/post, vulnwatch for AI)
    └── vulnwatch.timer           # Daily trigger at 06:17 +/- 10 min (Persistent=true)
```

## Troubleshooting

| Symptom | Resolution |
|---|---|
| Claude analysis fails with `sandbox` in `stderr` | `bubblewrap` cannot start (e.g. LXC container or disabled user namespaces). Set `ENABLE_BASH=0` in `/etc/vulnwatch/vulnwatch.conf`, then run `sudo ./install.sh --rebaseline`. |
| `unknown option '--safe-mode'` or `--permission-prompts` | Outdated `claude-code` package: run `sudo apt update && sudo apt install --only-upgrade claude-code`. As a last resort, set `SAFE_MODE=0`. |
| `authentication_failed` | OAuth token expired (1-year lifetime): regenerate with `claude setup-token` and update `/etc/vulnwatch/claude.env`. |
| Nothing posted to Discord | Check `journalctl -u vulnwatch` (lines from `post.py`). The full report is still written to `/var/lib/vulnwatch/reports/`. |
| Integrity check failed after an intentional edit | Recompute the baseline: `sudo ./install.sh --rebaseline`. |

Useful runtime files:
- `/var/lib/vulnwatch/run/digest.md` — compacted host snapshot read by Claude
- `/var/lib/vulnwatch/out/claude-output.json` — raw structured Claude output
- `/var/lib/vulnwatch/state/cache.json` — persistent vulnerability cache

## Uninstall

```bash
sudo systemctl disable --now vulnwatch.timer
sudo chattr -i /etc/vulnwatch/baseline.sha256
sudo rm -rf /etc/vulnwatch /usr/local/lib/vulnwatch /var/lib/vulnwatch \
  /etc/systemd/system/vulnwatch.{service,timer}
sudo systemctl daemon-reload
sudo userdel vulnwatch
```

## License

Released under the [MIT License](LICENSE).
