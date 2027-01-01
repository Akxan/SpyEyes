<div align="center">

# 🔍 SpyEyes — All-in-One OSINT Toolkit

### Username search · Subdomain enumeration · Email harvesting · IP / Phone / WHOIS lookup — one Python CLI

**一站式开源情报(OSINT)命令行工具 · 中英双语**

[![CI](https://github.com/Akxan/SpyEyes/actions/workflows/ci.yml/badge.svg)](https://github.com/Akxan/SpyEyes/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Akxan/SpyEyes/branch/main/graph/badge.svg)](https://codecov.io/gh/Akxan/SpyEyes)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-1783%20passed-success.svg)](tests/)
[![Platforms](https://img.shields.io/badge/platforms-2963-orange.svg)](#-comparison-with-similar-tools)
[![Reports](https://img.shields.io/badge/reports-8%20formats-9cf.svg)](#-report-formats-8-types)
[![Commands](https://img.shields.io/badge/commands-14-blueviolet.svg)](docs/TUTORIAL.md)
[![Version](https://img.shields.io/badge/version-1.9.0-blueviolet.svg)](docs/CHANGELOG.md)
[![Docs](https://img.shields.io/badge/docs-online-blue.svg)](https://akxan.github.io/SpyEyes/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows%20%7C%20Termux-lightgrey)](#-installation)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](docs/CONTRIBUTING.md)
[![Maintenance](https://img.shields.io/maintenance/yes/2026.svg)](https://github.com/Akxan/SpyEyes/commits/main)

[![Stars](https://img.shields.io/github/stars/Akxan/SpyEyes?style=social)](https://github.com/Akxan/SpyEyes/stargazers)
[![Forks](https://img.shields.io/github/forks/Akxan/SpyEyes?style=social)](https://github.com/Akxan/SpyEyes/network/members)
[![Issues](https://img.shields.io/github/issues/Akxan/SpyEyes.svg)](https://github.com/Akxan/SpyEyes/issues)
[![Last Commit](https://img.shields.io/github/last-commit/Akxan/SpyEyes.svg)](https://github.com/Akxan/SpyEyes/commits/main)

**🇬🇧 English · [🇨🇳 简体中文](README.zh-CN.md)**

[**📖 Tutorial**](docs/TUTORIAL.md) · [**📝 Changelog**](docs/CHANGELOG.md) · [**❓ FAQ**](#-faq) · [**🐛 Report Bug**](https://github.com/Akxan/SpyEyes/issues) · [**🤝 Contribute**](docs/CONTRIBUTING.md)

</div>

---

## 📖 What is SpyEyes?

**SpyEyes is a free, open-source OSINT (open-source intelligence) toolkit for the command line, written in Python.** One install gives you 14 commands that cover the everyday reconnaissance workflow:

- **Username search** — check one username across **2,963 websites** (social networks, forums, code hosts, Chinese- and Spanish-language platforms), with hit verification to filter false positives
- **Subdomain enumeration** — 6 passive sources (crt.sh, CertSpotter, HackerTarget, AlienVault OTX, Wayback Machine, optional subfinder) + DNS bruteforce + HTTP probing
- **Domain email harvesting** — 6 free sources plus an in-domain crawler, no sign-up
- **IP geolocation, phone number lookup, WHOIS, MX records, email validation**
- **`investigate`** — one domain in, a consolidated multi-source dossier and relationship graph out
- **8 report formats** — JSON, Markdown, HTML, PDF, TXT, CSV, XMind and an interactive graph

It needs **no API keys**, runs on **macOS, Linux, Windows and Termux**, and is **fully bilingual (English / 简体中文)** — interface, error messages and report content.

| | |
|---|---|
| **Type** | OSINT / reconnaissance command-line toolkit |
| **Language** | Python 3.10+ |
| **License** | Apache-2.0 — free for personal and commercial use |
| **Install** | `pipx install git+https://github.com/Akxan/SpyEyes.git` |
| **API keys** | None required (optional free keys raise rate limits) |
| **Interface** | CLI subcommands + interactive menu, English / 简体中文 |

Built for **security researchers, penetration testers, bug bounty hunters, SOC analysts, threat hunters, red / blue teams and CTF players**.

### 💎 Highlights

- **14 commands in one tool, fully bilingual**: UI, error messages and **report content** all follow `--lang`
- **2963 username platforms**: merged from Maigret + Sherlock + WhatsMyName, including 45 Chinese-region + 33 Spanish-region + 704 forums; 150-thread concurrency, full scan in ~20 s; keyword + `must_contain` double check + block detection + hit verification (each hit is re-checked with a random gibberish username; sites that say "exists" for anything are not counted); `permute` variations and `--recursive` follow-up scans
- **Subdomains from 7 dimensions**: 6 passive sources (crt.sh / CertSpotter / HackerTarget / OTX / Wayback / optional subfinder with 30+ sources) + DNS bruteforce + JS/HTML host extraction + DNS validation + HTTP probe + wildcard detection; `--alive-only` adds an HTTP filter automatically under wildcard DNS / DNS hijacking
- **Domain email harvest — free, no sign-up**: crt.sh + WHOIS + Bing + DuckDuckGo + Wayback + GitHub run concurrently, plus a parallel multi-target crawler (in-domain URLs only) and `--guess` name-pattern generation
- **`investigate` dossier**: give it one domain — WHOIS + MX + subdomains + domain emails run concurrently, then it pivots automatically (alive-subdomain IPs → IP enrichment; personal-looking emails → username scan) into one consolidated report and relationship graph
- **Monitoring & batch**: `diff old.json new.json` shows added / removed / changed results between two scans; `--batch domains.txt` scans many domains with one report each
- **8 report formats**: JSON / Markdown / HTML / PDF / TXT / CSV / XMind / relationship graph. HTML reports have search, status filters, sortable columns and a phone layout; reports load nothing from the network; CSV is formula-injection safe and opens in Excel without mojibake
- **Low-friction daily use**: one `~/.spyeyes/env` file for all API keys; live progress for every long-running step; interactive-mode reports default to `<project_root>/Downloads/` (source) or `~/Downloads/spyeyes/` (packaged install)
- **Update check + one-click upgrade**: 24 h-cached check against GitHub Releases; `spyeyes upgrade` detects pip / pipx / source installs and only upgrades PEP 668 environments (e.g. Homebrew) after you confirm
- **Calm colors**: body text in your terminal's own color, color only as accents — readable on dark / light backgrounds and on Windows; `SPYEYES_THEME=classic` restores the old bright green, `--no-color` / `NO_COLOR` turns color off
- **1,783 pytest tests** (92% line coverage): ruff / mypy / bandit clean, CI on Linux × Python 3.10–3.14 and macOS / Windows × Python 3.10 & 3.14

---

## ✨ Features

<table>
<tr>
<td width="50%">

### 🌐 IP Tracking
- **IPv4 & IPv6** support
- Country, city, ISP, ASN, geo-coords
- Auto-generated Google Maps link
- **Chinese country names** (180+ regions)

### 📡 My IP
- Show current public egress IP
- Real-time refresh after VPN/proxy switch

### 📱 Phone Tracking
- Chinese region info (北京市 / 上海市 ...)
- Chinese carriers (中国移动 / 联通 / 电信)
- Timezone, E.164 / international / mobile-dial format
- 12 number type categories (mobile / landline / VoIP / pager ...)

### 👤 Username Scan
- **2963 platforms** (Maigret + Sherlock + WhatsMyName, with Maigret engine resolution)
- **45 Chinese-region** + **33 Spanish-region** + **704 forums**
- **150-thread concurrent**, full ~20s, quick mode ~10s
- Dual detection: not-found patterns + must-contain + block detection (WAF challenges / rate limits are not reported as "not found")
- **Hit verification**: every hit is re-checked with a random gibberish username; sites where gibberish also "exists" are marked *unverifiable* and not counted
- Shows hits only by default, use `--all` for full report
- `--recursive` for follow-up scans (depth 0-2), `permute` subcommand for username variations

</td>
<td width="50%">

### 🔍 Domain WHOIS
- RDAP first (HTTPS, works where port 43 is blocked), classic WHOIS fills the gaps
- Registrar, registrant (or "hidden"), dates, status, DNSSEC, abuse contact
- **Who runs it**: hosting provider + country, DNS provider, mail provider, CDN detection

### 📨 Domain MX Records
- All MX records sorted by preference
- Useful for email infrastructure intel

### ✉️ Email Validation
- Regex format check
- MX record validation (no test emails sent)
- Privacy-respecting: zero traces

### 🌐 Subdomain Enumeration
- **Passive multi-source (6 sources)**: `crt.sh` + CertSpotter + HackerTarget + AlienVault OTX + Wayback Machine in concurrent fan-out
- **Optional subfinder relay**: auto-detects `subfinder` binary and relays to 30+ sources (virustotal / shodan / censys / chaos / fofa / quake / securitytrails ...); zero overhead if not installed
- **DNS dictionary bruteforce (opt-in)**: built-in ~220 high-hit prefixes + `SPYEYES_DNS_WORDLIST=/path` for custom big wordlists; `--bruteforce` to enable
- **JS / HTML host extraction (default on)**: regex-scans the already-fetched 16KB probe body for hardcoded host references (e.g. `fetch('https://api.example.com/...')`), then re-resolves found hosts; `--no-js-extract` to disable
- **DNS validation**: A / AAAA / CNAME (default 30 workers)
- **HTTP probe**: status_code + `<title>` (`--no-probe` to skip)
- **Wildcard detection**: 32-char random prefix probe; flags unreliable results
- All 8 report formats supported (HTML clickable links for alive subs)

### 📊 OSINT Monitoring / Batch
- **Diff mode**: `spyeyes diff old.json new.json` — find **added / removed / changed** subdomains across two scans (essential for continuous monitoring)
- **Batch domain input**: `spyeyes subdomain --batch domains.txt --batch-save-dir reports/` — per-domain reports, Ctrl+C interruptible
- **`--alive-only` everywhere**: filters CLI / JSON / all 8 export formats

### 🕵 Investigate
- `spyeyes investigate example.com`: WHOIS + MX + subdomains + domain emails, **4 tasks concurrently**
- **One-way pivots**: alive-subdomain IPs → IP enrichment; personal-looking email local-parts → username scan (role accounts like noreply / info / admin are skipped)
- Size it with `--depth 0|1` / `--budget SECONDS` / `--max-pivot-ips` / `--max-pivot-emails`
- Reports: every format has the full set of sections, `.graph.html` draws the investigation graph, JSON always has the full data

### 🚀 General Enhancements
- **CLI args mode**: scriptable
- **JSON output**: pipe-friendly with jq
- **Result saving**: `--save DIR` auto-persistence
- **100% progress feedback**: every >2s operation has live progress
- **Color terminal**: calm default palette (body text in your terminal's own color, color only as accents — readable on dark and light backgrounds); `SPYEYES_THEME=classic` brings back the old bright-green look; disable with `--no-color` or the `NO_COLOR` env var
- **One-click upgrade**: `spyeyes upgrade` / menu `[12]`
- **Cross-platform**: macOS / Linux / Windows / Termux

</td>
</tr>
</table>

---

## 🆚 Comparison with similar tools

| Tool | IP | Phone | Username | WHOIS | MX | Email | Subdomain | Domain Emails | Diff | Batch | Reports | Chinese |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| [Sherlock](https://github.com/sherlock-project/sherlock) | ❌ | ❌ | ✅ (400+) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | 1 | ❌ |
| [Maigret](https://github.com/soxoj/maigret) | ❌ | ❌ | ✅ (3000+) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | 1-2 | ❌ |
| [holehe](https://github.com/megadose/holehe) | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | 1 | ❌ |
| [theHarvester](https://github.com/laramies/theHarvester) | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ | ✅ | ✅ (some paid) | ❌ | ❌ | 1-2 | ❌ |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ✅ | 1 | ❌ |
| [Recon-ng](https://github.com/lanmaster53/recon-ng) | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | 1 | ❌ |
| **SpyEyes** | ✅ | ✅ | ✅ **(2963)** | ✅ | ✅ | ✅ | ✅ **(7 dim)** | ✅ **(6 free)** | ✅ | ✅ | **8** | ✅ |

> 💡 **Positioning**: SpyEyes is an **all-in-one, bilingual, report-rich** OSINT toolkit. For username search alone, Maigret extracts more detail per site; SpyEyes covers the whole reconnaissance pass — 14 commands, 8 export formats, English / 简体中文 — in one tool.

---

## 🛠 Tech Stack

<div align="center">

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Requests](https://img.shields.io/badge/Requests-2C5BB4?style=for-the-badge&logo=python&logoColor=white)
![Pytest](https://img.shields.io/badge/Pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)

</div>

| Layer | Tech / Library | Purpose |
|---|---|---|
| **Language** | Python 3.10+ | Core |
| **HTTP** | `requests` | API calls |
| **Phone parser** | `phonenumbers` | Google's official phone number library |
| **DNS** | `dnspython` | MX / A / AAAA queries |
| **RDAP / WHOIS** | IANA RDAP bootstrap + `python-whois` | Domain registration |
| **Concurrency** | `concurrent.futures.ThreadPoolExecutor` | Multi-platform parallel scan |
| **CLI** | `argparse` | Command-line parsing |
| **Terminal** | ANSI escape sequences | Colored output + TTY detection |
| **Testing** | `pytest` + `unittest.mock` | Unit tests + HTTP mocking |
| **CI/CD** | GitHub Actions | Cross-platform multi-version auto-testing |
| **Data sources** | `ipwho.is` · `api.ipify.org` · registry RDAP servers | IP information, domain registration |

---

## 🚀 Quick Start

### One-liner install & run (macOS / Linux)

```bash
git clone https://github.com/Akxan/SpyEyes.git && \
cd SpyEyes && \
python3 -m venv .venv && \
source .venv/bin/activate && \
pip install -r requirements.txt && \
python3 -m spyeyes
```

### Try it instantly

```bash
# Look up Google DNS
python3 -m spyeyes ip 8.8.8.8

# Show your public IP
python3 -m spyeyes myip

# Parse a phone number
python3 -m spyeyes phone +12025550100

# Scan a username
python3 -m spyeyes user torvalds

# Domain registration + hosting / DNS / mail providers
python3 -m spyeyes whois example.com

# MX records
python3 -m spyeyes mx gmail.com

# Email validation
python3 -m spyeyes email someone@gmail.com

# Subdomain enumeration
python3 -m spyeyes subdomain example.com                                     # 6 sources passive + DNS + HTTP probe + JS extract (default all on)
python3 -m spyeyes subdomain example.com --bruteforce                        # add built-in 220-word dict bruteforce
SPYEYES_DNS_WORDLIST=~/all.txt spyeyes subdomain example.com --bruteforce    # custom big wordlist
python3 -m spyeyes subdomain example.com --alive-only --save report.html     # only alive subs (cleaner report)
python3 -m spyeyes subdomain example.com --no-js-extract --no-probe          # passive only, fastest
python3 -m spyeyes subdomain example.com --max-hosts 20000                  # very large domains (default: verify up to 5000 candidates)
python3 -m spyeyes subdomain example.com --json | jq '.subdomains[] | select(.alive)'

# Batch domain scan
python3 -m spyeyes subdomain --batch domains.txt --batch-save-dir reports/ --alive-only
# domains.txt: one domain per line; # comments + blank lines skipped; per-domain HTML report

# Diff mode — OSINT continuous monitoring
python3 -m spyeyes subdomain example.com --json > monday.json
python3 -m spyeyes subdomain example.com --json > friday.json   # rescan days later
python3 -m spyeyes diff monday.json friday.json --save diff.html   # added / removed / changed subdomains

# Domain email harvest (6 sources concurrent, all free)
python3 -m spyeyes domain-emails example.com           # crt.sh + WHOIS + Bing + DDG + Wayback + GitHub all concurrent
python3 -m spyeyes domain-emails example.com --guess "John Doe,Jane Smith"   # + pattern generation
python3 -m spyeyes domain-emails example.com --no-crawl   # 6 passive sources only, fastest

# Investigate (one domain → consolidated multi-source dossier)
python3 -m spyeyes investigate example.com --save dossier.html   # whois + mx + subdomains + emails concurrently, then IP / username pivots
python3 -m spyeyes investigate example.com --depth 0             # 4 atomic tasks only, no pivots (faster)

# Check for / install updates
python3 -m spyeyes upgrade --check     # check only
python3 -m spyeyes upgrade --yes       # upgrade without prompting (source installs only get the git pull hint)

# Query history (~/.spyeyes/history.jsonl, disable with SPYEYES_NO_HISTORY=1)
python3 -m spyeyes history --search torvalds

# JSON + save
python3 -m spyeyes ip 8.8.8.8 --json --save results/
```

### Reports / permutations / recursion

```bash
# 1) 8 report formats — auto-dispatched by --save file extension
python3 -m spyeyes user torvalds --save report.html       # HTML (styled)
python3 -m spyeyes user torvalds --save report.pdf        # PDF (needs spyeyes[pdf])
python3 -m spyeyes user torvalds --save report.xmind      # XMind 8 mind-map
python3 -m spyeyes user torvalds --save report.graph.html # relationship graph
python3 -m spyeyes user torvalds --save report.csv        # CSV (injection-protected)
python3 -m spyeyes user torvalds --save report.txt        # Plain text
python3 -m spyeyes user torvalds --save report.md         # Markdown
python3 -m spyeyes user torvalds --save report.json       # JSON

# 2) Reports follow UI language
python3 -m spyeyes --lang zh user torvalds --save zh.html
python3 -m spyeyes --lang en user torvalds --save en.html

# 3) Maigret-style permute (method=all adds _prefix/suffix_)
python3 -m spyeyes permute "John Doe"                     # strict (default)
python3 -m spyeyes permute "John Doe" --method all
python3 -m spyeyes permute "Linus Torvalds" --scan --quick  # permute + auto-scan

# 4) Recursive scan
python3 -m spyeyes user torvalds --recursive --depth 2

# 5) Default 150-thread concurrency, adjustable
python3 -m spyeyes user torvalds --workers 200
```

---

## 📦 Installation

### macOS (venv recommended)

```bash
brew install python3 git
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### Linux (Debian/Ubuntu)

```bash
sudo apt-get install git python3 python3-pip python3-venv
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### Termux (Android)

```bash
pkg install git python
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
pip install -r requirements.txt
```

### Windows

```powershell
# Install Python 3 from python.org, check "Add to PATH"
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### Register the `spyeyes` command (optional)

```bash
# Editable install inside the source checkout (then run `spyeyes` from anywhere; upgrade with git pull && pip install -e .)
pip install -e .

# Or install straight from GitHub without cloning (then `spyeyes upgrade` can upgrade it for you)
pipx install git+https://github.com/Akxan/SpyEyes.git
# PDF reports need reportlab: pip install -e ".[pdf]" inside the checkout (or simply pip install reportlab)
```

---

## 🔑 API keys (optional, free)

SpyEyes works out of the box with free sources and no keys. Optional keys go in `~/.spyeyes/env` (one `KEY=VALUE` per line, auto-loaded at startup; variables already exported in your shell win):

```bash
mkdir -p ~/.spyeyes
cat > ~/.spyeyes/env << 'EOF'
SPYEYES_OTX_API_KEY=your_otx_key
SPYEYES_CERTSPOTTER_API_KEY=your_certspotter_key
PDCP_API_KEY=your_pdcp_key
SPYEYES_GITHUB_TOKEN=ghp_your_token
# SPYEYES_PHONE_API_KEY=numverify:your_key
# SPYEYES_DNS_WORDLIST=/path/to/all.txt
# SPYEYES_REPORTS_DIR=/var/log/spyeyes
# SPYEYES_NO_UPDATE_CHECK=1
# SPYEYES_NO_HISTORY=1
EOF
chmod 600 ~/.spyeyes/env
```

| Key | Purpose |
|---|---|
| `SPYEYES_OTX_API_KEY` | AlienVault OTX (subdomain passive DNS) — higher quota |
| `SPYEYES_CERTSPOTTER_API_KEY` | SSLMate CertSpotter (CT logs) — higher quota |
| `PDCP_API_KEY` | ProjectDiscovery key, read by the optional `subfinder` binary |
| `SPYEYES_GITHUB_TOKEN` | GitHub commit-email search (domain-emails) — higher rate limit |
| `SPYEYES_PHONE_API_KEY` | `numverify:KEY` enables realtime phone carrier lookup |
| `SPYEYES_DNS_WORDLIST` | Custom wordlist for `subdomain --bruteforce` (`SPYEYES_BRUTEFORCE=1` = always bruteforce) |
| `SPYEYES_REPORTS_DIR` | Fixed interactive report dir (default: `<repo>/Downloads/` for source installs, `~/Downloads/spyeyes/` for pip/pipx) |
| `SPYEYES_NO_UPDATE_CHECK` | `1` disables the 24h-cached GitHub release check |
| `SPYEYES_NO_HISTORY` | `1` stops writing `~/.spyeyes/history.jsonl` |
| `SPYEYES_LANG` | Default UI language when no `--lang` / saved config (`zh*` → Chinese, otherwise English) |

---

## 📋 Usage

### 1️⃣ Interactive menu mode

```bash
python3 -m spyeyes
```

```
[ 1 ] IP Tracker
[ 2 ] My Public IP
[ 3 ] Phone Number Tracker
[ 4 ] Username Scanner
[ 5 ] Domain WHOIS Lookup
[ 6 ] Domain MX Records
[ 7 ] Email Validator
[ 8 ] Subdomain Enumeration
[ 9 ] Domain Emails (OSINT email harvest)
[ 10 ] Investigate (multi-source dossier)
[ 11 ] Language / 语言
[ 12 ] Check & Upgrade SpyEyes
[ 0 ] Exit

  (In any sub-menu, enter 0 or press Enter to return here)
```

> **Menu flow**:
> - **First run** (no `~/.spyeyes/config.json`) shows a language picker; the choice is saved
> - **Startup upgrade prompt**: if a newer release is cached and stdin is a TTY, you're asked `Upgrade now? [Y/n]` before the menu; N goes straight to the menu. On a source install, Y only shows the `git pull && pip install -e .` hint and then continues into the menu
> - `[4]` Username: pick a strategy (scan as-is / permute + scan / permute only) → scan mode → optional recursion
> - `[8]` Subdomain: domain → HTTP probe? → DNS bruteforce? → 4 live stages → before saving, asked whether to hide unreachable hosts
> - `[9]` Domain emails: domain → include alive subdomains? → crawl depth (standard 200 pages / deep 500 / quick 50) → optional name-pattern guessing → optional SMTP verify
> - `[10]` Investigate: domain → pivot depth (standard with pivots / atomic only)
> - `[11]` switches zh/en UI instantly and saves it; `[12]` forces a GitHub Releases check and offers a Y/N upgrade
> - Entering `0` or an empty line at **any** sub-prompt returns to the main menu

### 2️⃣ CLI mode (script-friendly)

```bash
# Basic
python3 -m spyeyes <subcommand> <args> [--json] [--save DIR|FILE] [--no-color] [--lang zh|en] [--no-update-check]

# Pipe with jq
python3 -m spyeyes ip 8.8.8.8 --json | jq -r '.country'

# Bulk
for ip in 8.8.8.8 1.1.1.1 9.9.9.9; do
  python3 -m spyeyes ip "$ip" --json | jq -r '.ip + " -> " + .country'
done
```

**UI language priority**: `--lang` flag > `~/.spyeyes/config.json` > env `SPYEYES_LANG` / `LC_ALL` / `LANG` (a value starting with `zh` → Chinese, anything else → English).

**Exit codes**: `0` success · `1` query failed (including batch `whois` / `mx` / `subdomain --batch` where any item failed) · `2` usage / argument error. `upgrade` additionally returns `2` without a TTY and without `--yes`, and `130` on Ctrl-C.

### 3️⃣ Full tutorial (Chinese)

📖 **[TUTORIAL.md](docs/TUTORIAL.md)** — covers every feature in depth (currently Chinese only; English version planned).

---

## 📊 Report formats (8 types)

Auto-dispatched by `--save <file>` extension. All formats follow the current UI language (zh/en):

| Format | Suffix | Implementation | Use case |
|---|---|---|---|
| **JSON** | `.json` | stdlib | Pipelines, scripts, API integration |
| **Markdown** | `.md` | stdlib (with injection escaping) | GitHub Issues, notes, wiki |
| **HTML** | `.html` | stdlib, one self-contained file | Search, filter and sort in any browser; email attachments; phones |
| **PDF** | `.pdf` | reportlab (optional `[pdf]`) | Formal investigation reports, archive |
| **TXT** | `.txt` | stdlib | Paste into tickets / IM / email |
| **CSV** | `.csv` | csv stdlib + Excel-formula injection guard (UTF-8 with BOM so Excel shows Chinese correctly) | Excel / Google Sheets / pandas |
| **XMind** | `.xmind` | zipfile + xml stdlib | Mind-map (XMind 8 compatible) |
| **Graph** | `.graph.html` | stdlib, static SVG (works offline) | Who is connected to what: domain → hosts → IPs, emails → accounts |

```bash
python3 -m spyeyes user torvalds --save report.html
python3 -m spyeyes user torvalds --save report.xmind
python3 -m spyeyes user torvalds --save report.graph.html
```

**Interactive mode**: after picking "Save report", you'll see a `[1] JSON ... [8] Graph` numeric chooser. Default path depends on how SpyEyes was installed (source install → `<project_root>/Downloads/`, pip/brew install → `~/Downloads/spyeyes/`, override with `SPYEYES_REPORTS_DIR=path`). After saving, you'll be asked "Save another format?" — chain multiple format outputs in one session.

> **Security**: HTML / Graph use `_html_escape` against XSS; CSV cells starting with `= + - @ \t \r` are prefixed with `'` to neutralize Excel/Sheets formula injection; HTML and graph pages load no external resources, and their Content-Security-Policy allows only the page's own script to run.

> **Notes**:
> - `--save DIR/` (trailing slash or existing directory) always writes **JSON** with timestamped names — to pick a format, give a concrete file path like `--save report.html`
> - `investigate` reports: every format has the full set of sections, `.graph.html` renders the investigation graph (domain → subdomains / MX / emails → IPs / platform accounts), JSON always has the full data
> - **Report content follows `--lang`** — including CSV column headers (zh outputs `分类,平台,主页地址,状态`). Downstream scripts (pandas/jq) needing stable column names should pin `--lang en` or read JSON instead.

---

## 🧪 Tests

```bash
# Runtime + dev/test deps (pytest / ruff / mypy / bandit), and register the spyeyes command
pip install -r requirements-dev.txt
pip install -e .

pytest tests/ -v
pytest tests/ --cov=spyeyes --cov-report=term-missing

# Lint (same as the CI lint job)
ruff check .
mypy spyeyes tools/build_platforms.py --ignore-missing-imports
bandit -c pyproject.toml -r spyeyes/ tools/ -ll
```

- ✅ **1,783 tests**, all network access mocked (no real requests)
- ✅ Pure functions + HTTP mocking + edge cases + SSRF/ReDoS defenses + 8 report formats × 2 languages + en/zh translation key parity
- ✅ GitHub Actions: Linux × Python 3.10–3.14, macOS / **Windows** × Python 3.10 & 3.14
- ✅ Dedicated lint job (ruff + mypy + bandit) gates the test matrix

---

## 📁 Project Structure

```
SpyEyes/
├── spyeyes/                    # Main package
│   ├── __init__.py             # Main code (all features + i18n + __version__)
│   ├── __main__.py             # python -m spyeyes entry point
│   └── data/platforms.json     # 2963-platform database (Maigret + Sherlock + WhatsMyName merged)
├── README.md                   # English README (you are here)
├── README.zh-CN.md             # 简体中文 README
├── CLAUDE.md                   # Architecture conventions / dev notes
├── pyproject.toml              # Package metadata (version, extras, entry point)
├── LICENSE                     # Apache 2.0
├── NOTICE                      # 版权声明
├── requirements.txt            # Runtime deps
├── requirements-dev.txt        # Dev/test deps (pytest, ruff, mypy, bandit)
├── docs/                       # 📚 All documentation
│   ├── TUTORIAL.md             # Detailed tutorial (Chinese)
│   ├── CHANGELOG.md            # Version history
│   ├── CONTRIBUTING.md         # Contribution guide
│   ├── SECURITY.md             # Security policy
│   ├── index.md / _config.yml  # GitHub Pages landing page
│   └── design/                 # Feature design docs
├── tools/
│   └── build_platforms.py      # Refresh platform DB (atomic write + retries)
├── tests/
│   ├── conftest.py             # autouse fixture (global state isolation)
│   ├── test_spyeyes.py         # Core tests
│   ├── test_investigate.py     # Investigate tests
│   └── test_build_platforms.py # Build tool tests
├── .github/
│   ├── workflows/ci.yml        # CI (lint job + multi-OS × multi-Python matrix)
│   ├── ISSUE_TEMPLATE/         # Issue templates
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── dependabot.yml          # Auto dependency updates
```

---

## 🎯 Use Cases

- 🛡 **Enterprise Blue Team / SOC**: analyze suspicious IPs, investigate phishing domains
- 🎯 **Red Team / Pentest**: rapid info-gathering during recon
- 🏆 **CTF / OSINT competitions**: quick lookup tool
- 🕵 **Security research**: bulk IP attribution, domain reputation
- 📞 **Phone scam identification**: check unknown caller origin and carrier
- 📧 **Email marketing**: pre-filter mailing lists for valid addresses
- 🌍 **Personal use**: check VPN exit, audit DNS configs

---

## ❓ FAQ

### Is SpyEyes free? Do I need API keys?

Yes. SpyEyes is free and open source under the Apache-2.0 license, and every command works without any API key. Optional free keys (AlienVault OTX, CertSpotter, GitHub, ProjectDiscovery) only raise rate limits — see [API keys](#-api-keys-optional-free).

### How is SpyEyes different from Sherlock or Maigret?

Sherlock and Maigret are username-search tools. SpyEyes reuses their site lists (merged with WhatsMyName — 2,963 sites in total) and adds subdomain enumeration, domain email harvesting, IP / phone / WHOIS / MX lookups, an `investigate` workflow and 8 report formats in the same CLI. If you only need username search and want the profile details Maigret extracts from each site, use Maigret; if you want one tool for the whole reconnaissance pass, use SpyEyes.

### How do I find every account that uses a username?

```bash
spyeyes user torvalds                 # scan all 2,963 sites (~30 s)
spyeyes user torvalds --quick         # skip the long tail (~1,400 sites)
spyeyes user torvalds --save r.html   # save an HTML report
```

### How accurate is the username search?

Every hit is re-checked with a random gibberish username. If the site also says the gibberish name "exists" (login walls, soft-404 pages, DNS hijacking), the hit is reported as **unverifiable** and not counted. WAF challenges and rate limits are reported as **blocked** instead of "not found". Login-walled sites such as Instagram, LinkedIn and TikTok cannot be checked reliably without an account, by this or any similar tool.

### How do I enumerate the subdomains of a domain?

```bash
spyeyes subdomain example.com --alive-only
```

Six passive sources (crt.sh, CertSpotter, HackerTarget, AlienVault OTX, Wayback Machine, optional subfinder) run concurrently, followed by DNS validation and an HTTP probe. Add `--bruteforce` for a DNS dictionary pass.

### How do I find the email addresses of a domain?

```bash
spyeyes domain-emails example.com
```

It queries crt.sh, WHOIS, Bing, DuckDuckGo, the Wayback Machine and GitHub, then crawls the site itself. `--guess "John Doe"` adds name-pattern candidates.

### Does SpyEyes support Chinese? 支持中文吗?

Yes — the interface, error messages and reports are fully bilingual. Use `--lang zh` or `--lang en`. 中文文档见 [README.zh-CN.md](README.zh-CN.md)。

### Is it legal to use SpyEyes?

SpyEyes only queries publicly available sources. Use it for your own assets, authorized penetration tests, research and education; you are responsible for complying with local law — see the **Disclaimer** section below.

---

## 📈 Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Akxan/SpyEyes&type=Date)](https://star-history.com/#Akxan/SpyEyes&Date)

---

## 🤝 Contributing

PRs, Issues, and Stars all welcome!

Read [CONTRIBUTING.md](docs/CONTRIBUTING.md) for development workflow and code conventions.

<a href="https://github.com/Akxan/SpyEyes/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=Akxan/SpyEyes" />
</a>

---

## 🔒 Security

Found a security issue? Please report responsibly via [SECURITY.md](docs/SECURITY.md) — do not open public issues for security bugs.

---

## 📄 License

[**Apache License 2.0**](LICENSE) — free for personal and commercial use, with explicit patent grant and trademark protection. See [NOTICE](NOTICE) for required attribution. The bundled site database is derived from Maigret (MIT), Sherlock (MIT) and WhatsMyName (CC BY-SA 4.0); those portions remain under their own licenses — see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

## 🙏 Acknowledgments

- 🌟 **[Maigret](https://github.com/soxoj/maigret)** (MIT), **[Sherlock](https://github.com/sherlock-project/sherlock)** (MIT) and **[WhatsMyName](https://github.com/WebBreacher/WhatsMyName)** (CC BY-SA 4.0, © Micah Hoffman) — the username site database in `spyeyes/data/platforms.json` is derived from these three projects; those portions remain under their original licenses (see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))
- 🌟 **[Google libphonenumber](https://github.com/google/libphonenumber)** — industry-standard phone number library
- 🌟 **[ipwho.is](https://ipwho.is/)** — free, stable, info-rich IP geolocation API
- 🌟 **[ipify.org](https://www.ipify.org/)** — clean public IP lookup service
- 🌟 All open-source security tool contributors ❤️

---

## ⚠️ Disclaimer

This tool is for **legitimate security research, self-audit, CTF, and educational purposes only**.

❌ **Prohibited uses**:
- Tracking, harassing, or doxing individuals
- Unauthorized network scanning or intrusion
- Commercial use of harvested personal data

✅ **Permitted uses**:
- Self-audit of your own assets
- Authorized penetration testing
- Lookup of fully public information
- Education, research, open-source contribution

Users assume all legal responsibility. See [TUTORIAL.md - Legal Notice](docs/TUTORIAL.md#法律与道德提醒) for details.

---

## 🔍 Keywords

`OSINT` `information-gathering` `IP-tracker` `phone-tracker` `username-search` `WHOIS` `MX-records` `email-verification` `subdomain-enumeration` `subdomain-finder` `email-harvester` `domain-emails` `crtsh` `certspotter` `certificate-transparency` `cybersecurity` `pentest` `CTF` `red-team` `blue-team` `Python OSINT` `Chinese OSINT toolkit` `osint-tool` `ip-tracker` `phone-tracker` `username-search` `whois-lookup` `dns-lookup` `email-verification` `reconnaissance` `editorial-reports`

---

<div align="center">

**If this project helps you, please ⭐ star it to support development!**

[⬆ Back to top](#-spyeyes)

</div>
