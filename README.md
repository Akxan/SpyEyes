<div align="center">

# 🔍 SpyEyes — All-in-One OSINT Toolkit

### Username search · Subdomain enumeration · Email harvesting · IP / Phone / WHOIS lookup — one Python CLI

**一站式开源情报(OSINT)命令行工具 · 中英双语**

[![CI](https://github.com/Akxan/SpyEyes/actions/workflows/ci.yml/badge.svg)](https://github.com/Akxan/SpyEyes/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Akxan/SpyEyes/branch/main/graph/badge.svg)](https://codecov.io/gh/Akxan/SpyEyes)
[![Version](https://img.shields.io/badge/version-1.9.1-0b7a70.svg)](docs/CHANGELOG.md)
[![Tests](https://img.shields.io/badge/tests-2043%20passed-success.svg)](tests/)
[![Platforms](https://img.shields.io/badge/username%20sites-2795-orange.svg)](#commands)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![OS](https://img.shields.io/badge/OS-macOS%20%7C%20Linux%20%7C%20Windows%20%7C%20Termux-lightgrey)](#installation)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**English · [简体中文](README.zh-CN.md)**

[**Website**](https://akxan.github.io/SpyEyes/) · [**Tutorial (中文)**](docs/TUTORIAL.md) · [**Changelog**](docs/CHANGELOG.md) · [**FAQ**](#faq) · [**Report a bug**](https://github.com/Akxan/SpyEyes/issues)

</div>

![SpyEyes in a terminal: a WHOIS lookup of python.org with its hosting, DNS and mail providers, a username search for octocat across 327 code sites, and a subdomain scan saved as an HTML report](docs/assets/demo/commands.en.gif)

<sub>A real session: <code>whois</code>, <code>user</code> and <code>subdomain</code>. The wait during the subdomain scan is sped up 10×.</sub>

## What is SpyEyes?

**SpyEyes is a free, open-source OSINT (open-source intelligence) toolkit for the command line, written in Python.** One install gives you 14 commands that cover the everyday reconnaissance workflow:

- **Username search** — check one username across **2,795 websites** (social networks, forums, code hosts, Chinese- and Spanish-language platforms), and re-check every hit to filter false positives
- **Subdomain enumeration** — 6 passive sources (crt.sh, CertSpotter, HackerTarget, AlienVault OTX, Wayback Machine, optional subfinder), optional DNS bruteforce, DNS validation and an HTTP probe
- **Domain email harvesting** — 6 free sources plus a crawler that stays inside the domain
- **WHOIS with provider detection** — registrar, registrant, dates, and who runs the hosting, DNS and mail
- **IP geolocation, phone number lookup, MX records, email validation**
- **`myip`** — your public IP, and your real IP when a proxy or VPN is on
- **`investigate`** — one domain in, one report and relationship graph out
- **8 report formats** — HTML, relationship graph, PDF, Markdown, TXT, CSV, XMind and JSON

| | |
|---|---|
| **Type** | OSINT / reconnaissance command-line toolkit |
| **Language** | Python 3.10+ |
| **License** | Apache-2.0 — free for personal and commercial use |
| **Install** | `pipx install git+https://github.com/Akxan/SpyEyes.git` |
| **API keys** | None required (optional free keys raise rate limits) |
| **Interface** | CLI subcommands + interactive menu, English / 简体中文 |
| **Runs on** | macOS, Linux, Windows, Termux (Android) |

It is built for security researchers, penetration testers, bug bounty hunters, SOC analysts, threat hunters, red and blue teams, and CTF players.

## Export your results

Every command can save its result in 8 formats. On the command line, the file extension picks the format:

```bash
spyeyes subdomain python.org --alive-only --save python.org.html
```

In the interactive menu, pick a format from the list, then save the same result in as many others as you need:

![The interactive menu saves one WHOIS result first as HTML, then as PDF](docs/assets/demo/export.en.gif)

### HTML: search, filter, sort, copy

One self-contained file that opens in any browser and loads nothing from the internet. Search as you type, click the bar to filter by status, click a heading to sort, or copy a whole column.

![Searching, filtering and sorting a subdomain report in the browser](docs/assets/demo/report.en.gif)

<table>
<tr>
<td width="72%"><img src="docs/assets/demo/html.en.png" alt="HTML report of the python.org subdomains with a search box, a status bar and a table of hosts"></td>
<td width="28%"><img src="docs/assets/demo/phone.en.png" alt="The same HTML report on a phone: every row becomes a card"></td>
</tr>
<tr>
<td align="center">On a computer</td>
<td align="center">On a phone</td>
</tr>
</table>

### Relationship graph: what is connected to what

Columns run from left to right, and hosts that use the same servers lead to the same node. Point at a node to highlight everything it is connected to.

![Relationship graph of python.org: thirteen hosts share one group of servers, four others share a second one](docs/assets/demo/graph.en.png)

### PDF: ready to hand over

Black on white, with selectable text, clickable links and embedded fonts.

![First pages of the WHOIS and subdomain PDF reports](docs/assets/demo/pdf.en.png)

### TXT and CSV: for tickets and spreadsheets

![The plain-text report and the CSV file opened as a spreadsheet](docs/assets/demo/text.en.png)

### Open the example files

These files were all made by SpyEyes from one scan of python.org:

| Format | Example | Good for |
|---|---|---|
| **HTML** `.html` | [Subdomains](https://akxan.github.io/SpyEyes/examples/python.org-subdomains.html) · [WHOIS](https://akxan.github.io/SpyEyes/examples/python.org-whois.html) | Reading, searching and sharing |
| **Graph** `.graph.html` | [Subdomains](https://akxan.github.io/SpyEyes/examples/python.org-subdomains.graph.html) · [WHOIS](https://akxan.github.io/SpyEyes/examples/python.org-whois.graph.html) | Seeing which hosts share a server |
| **PDF** `.pdf` | [Subdomains](docs/examples/python.org-subdomains.pdf) · [WHOIS](docs/examples/python.org-whois.pdf) | Formal reports, archive (needs `reportlab`) |
| **Markdown** `.md` | [Subdomains](docs/examples/python.org-subdomains.md) | GitHub issues, wikis, notes |
| **TXT** `.txt` | [Subdomains](docs/examples/python.org-subdomains.txt) | Tickets, chat, email |
| **CSV** `.csv` | [Subdomains](docs/examples/python.org-subdomains.csv) | Excel, Google Sheets |
| **XMind** `.xmind` | [Subdomains](docs/examples/python.org-subdomains.xmind) | Mind maps (XMind 8 and later) |
| **JSON** `.json` | [Subdomains](docs/examples/python.org-subdomains.json) | Scripts and other tools |

- Report text, including CSV headings, follows `--lang en` or `--lang zh`. Scripts should read JSON, whose keys never change with the language.
- `--save DIR/` (a folder) always writes JSON with a timestamped name. Give a file name to choose another format.
- Everything taken from other websites is escaped, CSV cells are protected against formula injection, and HTML reports only run their own script.

## Commands

| Command | What it does | Useful options |
|---|---|---|
| `user NAME` | Checks a username on 2,795 sites (about 30 s) | `--quick` only the 700 best-known sites (about 10 s) · `--category code,social` · `--recursive` · `--all` |
| `permute "John Doe"` | Lists likely usernames for a name, most likely first | `--scan` checks the 10 most likely ones · `--limit N` |
| `subdomain DOMAIN` | Finds subdomains and checks which ones are in use | `--alive-only` · `--bruteforce` · `--batch domains.txt` · `--max-hosts N` |
| `diff OLD.json NEW.json` | Compares two subdomain scans: new, gone and changed hosts | |
| `domain-emails DOMAIN` | Finds email addresses published for a domain | `--no-crawl` · `--max-pages N` · `--guess "John Doe"` · `--verify-smtp` |
| `investigate DOMAIN` | Runs WHOIS, MX, subdomains and emails together, then looks up the IPs and the mailbox names | `--depth 0` no follow-up · `--budget SECONDS` |
| `whois DOMAIN …` | Registration data (RDAP first, then WHOIS) plus hosting, DNS, mail and CDN providers | several domains at once |
| `mx DOMAIN …` | Mail servers and the mail provider | several domains at once |
| `email ADDRESS` | Checks the format and whether the domain accepts mail; sends nothing | |
| `ip ADDRESS` | Location, network, time zone, and whether it belongs to a hosting company | |
| `myip` | Your public IP, and your real IP behind a proxy or VPN | `--no-direct` skips the real-IP lookup |
| `phone NUMBER` | Region, carrier, number type, time zone and standard formats | |
| `history` | Your recent queries, stored only on your computer | `--search TEXT` · `--limit N` |
| `upgrade` | Checks for and installs a new version | `--check` · `--yes` |

Every command accepts `--json`, `--save FILE`, `--lang en|zh` and `--no-color`. Run `spyeyes COMMAND --help` for all options.

```bash
spyeyes user torvalds --quick
spyeyes whois example.com example.org --save domains.csv
spyeyes investigate example.com --save example.com.html

# Compare two scans to see what changed
spyeyes subdomain example.com --json > monday.json
spyeyes subdomain example.com --json > friday.json
spyeyes diff monday.json friday.json --save changes.html

# One report per domain
spyeyes subdomain --batch domains.txt --batch-save-dir reports/ --alive-only

# Use it in scripts
spyeyes subdomain example.com --json | jq -r '.subdomains[] | select(.alive) | .host'
```

## Results you can check

A scanner that quietly skips things is worse than no scanner, so SpyEyes tells you what it could not do:

- **Hits are verified.** Each username hit is checked again with a random gibberish name. If the site says the gibberish name exists too, the hit does not count.
- **"No answer" is not "not found".** Sites that block the request, limit the rate or require a login are counted separately. Well-known ones are listed with a link, so you can look yourself.
- **Failed sources are named.** If crt.sh is down or a search engine shows a bot check, the result says so, in the terminal and in every report.
- **Limits are shown.** When a large domain has more candidates than were checked, you see how many were skipped and which option raises the limit.

A match means the username is taken on that site. It does not prove that it is the same person.

## Which tool should I use?

| You need | Use |
|---|---|
| One tool for the whole pass — usernames, domains, emails, IPs, phones — with reports in English or Chinese | **SpyEyes** |
| Username search only, with profile details extracted from each site | [Maigret](https://github.com/soxoj/maigret) |
| A small, widely packaged username checker | [Sherlock](https://github.com/sherlock-project/sherlock) |
| Subdomains only, from many commercial sources | [Subfinder](https://github.com/projectdiscovery/subfinder) (SpyEyes uses it too, if it is installed) |
| Email harvesting through paid APIs | [theHarvester](https://github.com/laramies/theHarvester) |
| Which sites an email address is registered on | [holehe](https://github.com/megadose/holehe) |

## Installation

SpyEyes needs Python 3.10 or newer. The simplest way is [pipx](https://pipx.pypa.io/), which keeps it apart from your other Python packages:

```bash
pipx install git+https://github.com/Akxan/SpyEyes.git
pipx inject spyeyes reportlab      # optional: PDF reports
spyeyes
```

<details>
<summary><b>macOS</b></summary>

```bash
brew install pipx && pipx ensurepath
pipx install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>Linux (Debian / Ubuntu)</b></summary>

```bash
sudo apt install pipx git && pipx ensurepath
pipx install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>Windows</b></summary>

Install Python 3 from [python.org](https://www.python.org/downloads/) (tick "Add to PATH") and [Git](https://git-scm.com/downloads/win), then in PowerShell:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
# open a new window
pipx install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>Termux (Android)</b></summary>

```bash
pkg install git python
pip install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>From source</b></summary>

```bash
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[pdf]"
spyeyes                                              # or: python -m spyeyes
```
</details>

To upgrade, run `spyeyes upgrade`. It recognizes pip and pipx installs, and asks before changing a Homebrew or system Python. For a source checkout, use `git pull`.

## Usage

### Interactive menu

Run `spyeyes` without arguments:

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
```

The first run asks for a language. After each result you can save it in one or more formats, by default to `~/Downloads/spyeyes/` (or `Downloads/` inside a source checkout). Enter `0` or an empty line at any question to go back.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | The query failed, or at least one item of a batch failed |
| `2` | Wrong arguments, an unreadable file, or a report that could not be saved |

`upgrade` also returns `2` when it needs a confirmation but has no terminal, and `130` on Ctrl-C.

### Settings and API keys (optional)

SpyEyes works without any keys. Settings go into `~/.spyeyes/env`, one `KEY=VALUE` per line. Variables exported in your shell win.

```bash
mkdir -p ~/.spyeyes
cat > ~/.spyeyes/env << 'EOF'
SPYEYES_OTX_API_KEY=your_otx_key
SPYEYES_GITHUB_TOKEN=ghp_your_token
EOF
chmod 600 ~/.spyeyes/env
```

| Key | Purpose |
|---|---|
| `SPYEYES_OTX_API_KEY` | AlienVault OTX: higher quota for subdomains |
| `SPYEYES_CERTSPOTTER_API_KEY` | CertSpotter: higher quota and more result pages |
| `SPYEYES_GITHUB_TOKEN` | GitHub: higher rate limit for domain emails |
| `PDCP_API_KEY` | ProjectDiscovery key, read by `subfinder` if you have it installed |
| `SPYEYES_PHONE_API_KEY` | `numverify:KEY` looks up the current carrier of a number |
| `SPYEYES_DNS_WORDLIST` | Your own word list for `subdomain --bruteforce` |
| `SPYEYES_BRUTEFORCE` | `1` always runs the DNS bruteforce |
| `SPYEYES_REPORTS_DIR` | Folder for reports saved from the menu |
| `SPYEYES_LANG` | Default language when none is saved (`zh` or `en`) |
| `SPYEYES_THEME` | `classic` brings back the bright green colors |
| `SPYEYES_NO_HISTORY` | `1` stops writing the query history |
| `SPYEYES_NO_UPDATE_CHECK` | `1` turns off the daily check for a new version |

Language priority: `--lang`, then the language saved from the menu, then `SPYEYES_LANG` / `LC_ALL` / `LANG`.

## FAQ

### Is SpyEyes free? Do I need API keys?

Yes, it is free. SpyEyes is open source under the Apache-2.0 license, and every command works without any API key. Optional free keys (AlienVault OTX, CertSpotter, GitHub, ProjectDiscovery) only raise rate limits — see [Settings and API keys](#settings-and-api-keys-optional).

### How is SpyEyes different from Sherlock or Maigret?

Sherlock and Maigret are username-search tools. SpyEyes reuses their site lists (merged with WhatsMyName, tested and cleaned up — 2,795 sites in total) and adds subdomain enumeration, domain email harvesting, IP, phone, WHOIS and MX lookups, an `investigate` workflow and 8 report formats in the same command-line tool.

### How do I find every account that uses a username?

```bash
spyeyes user torvalds                 # all 2,795 sites, about 30 seconds
spyeyes user torvalds --quick         # the 700 best-known sites, about 10 seconds
spyeyes user torvalds --save r.html   # save an HTML report
```

### How accurate is the username search?

Every hit is checked again with a random gibberish username. Sites that say the gibberish name exists are not counted. Sites that block the request, limit the rate or require a login are reported as "no answer" rather than "not found", and well-known ones are listed with a link. Login-walled sites such as Instagram, LinkedIn and TikTok cannot be checked reliably without an account, by this or any similar tool.

### How do I find the subdomains of a domain?

```bash
spyeyes subdomain example.com --alive-only
```

Six passive sources run at the same time, followed by DNS validation and an HTTP probe. Add `--bruteforce` for a dictionary pass. No tool can find every subdomain: names that never appeared in a certificate, an archive or a DNS database stay hidden.

### How do I find the email addresses of a domain?

```bash
spyeyes domain-emails example.com
```

It queries crt.sh, WHOIS, Bing, DuckDuckGo, the Wayback Machine and GitHub, then reads the site itself. It finds addresses that were published somewhere, not every mailbox that exists. `--guess "John Doe"` adds likely addresses for a name.

### Why does `myip` show two addresses?

Because a proxy or VPN is on. One is the address websites see, the other is your real one. To find the real one, SpyEyes asks ipwho.is and a public STUN server directly, outside the proxy. `spyeyes myip --no-direct` turns that off.

### Does SpyEyes support Chinese? 支持中文吗?

Yes. The interface, error messages and reports are available in English and Simplified Chinese. Use `--lang zh` or `--lang en`. 中文文档见 [README.zh-CN.md](README.zh-CN.md)。

### Is it legal to use SpyEyes?

SpyEyes only queries publicly available sources. Use it on your own assets, in authorized security tests, and for research or education. You are responsible for complying with local law — see the [disclaimer](#disclaimer).

## Development

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest tests/                                                    # 2,043 tests, no real network access
ruff check . && mypy spyeyes tools/build_platforms.py --ignore-missing-imports
```

CI runs on Linux with Python 3.10–3.14, and on macOS and Windows with Python 3.10 and 3.14. All of the program lives in [`spyeyes/__init__.py`](spyeyes/__init__.py), and the site list in [`spyeyes/data/platforms.json`](spyeyes/data/platforms.json).

Pull requests, issues and stars are welcome. Start with [CONTRIBUTING.md](docs/CONTRIBUTING.md). Please report security problems privately, as described in [SECURITY.md](docs/SECURITY.md), which also lists what SpyEyes stores and sends.

[![Star history of Akxan/SpyEyes](https://api.star-history.com/svg?repos=Akxan/SpyEyes&type=Date)](https://star-history.com/#Akxan/SpyEyes&Date)

## License and credits

[Apache License 2.0](LICENSE), see [NOTICE](NOTICE). The site list is derived from [Maigret](https://github.com/soxoj/maigret) (MIT), [Sherlock](https://github.com/sherlock-project/sherlock) (MIT) and [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) (CC BY-SA 4.0, © Micah Hoffman). Those parts stay under their own licenses, see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

SpyEyes also relies on [libphonenumber](https://github.com/google/libphonenumber) for phone numbers, [ipwho.is](https://ipwho.is/) for IP locations and [ipify](https://www.ipify.org/) for the public IP.

## Disclaimer

SpyEyes is for legitimate security research, self-audits, CTFs and education.

- **Do not** use it to track, harass or dox people, to scan networks without permission, or to sell personal data.
- **Do** use it on your own assets, in authorized tests, and for information that is fully public.

You are responsible for how you use it.
