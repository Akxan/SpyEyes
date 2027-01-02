<div align="center">

# 🔍 SpyEyes —— 一站式 OSINT 工具箱

### 用户名搜索 · 子域名枚举 · 域名邮箱 · IP / 电话 / WHOIS 查询 —— 一个命令行工具全搞定

[![CI](https://github.com/Akxan/SpyEyes/actions/workflows/ci.yml/badge.svg)](https://github.com/Akxan/SpyEyes/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Akxan/SpyEyes/branch/main/graph/badge.svg)](https://codecov.io/gh/Akxan/SpyEyes)
[![Version](https://img.shields.io/badge/version-1.9.1-0b7a70.svg)](docs/CHANGELOG.md)
[![Tests](https://img.shields.io/badge/tests-2043%20passed-success.svg)](tests/)
[![Platforms](https://img.shields.io/badge/用户名平台-2795-orange.svg)](#命令一览)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![OS](https://img.shields.io/badge/系统-macOS%20%7C%20Linux%20%7C%20Windows%20%7C%20Termux-lightgrey)](#安装)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**[English](README.md) · 简体中文**

[**官网**](https://akxan.github.io/SpyEyes/) · [**详细教程**](docs/TUTORIAL.md) · [**更新日志**](docs/CHANGELOG.md) · [**常见问题**](#常见问题) · [**报告问题**](https://github.com/Akxan/SpyEyes/issues)

</div>

![在终端里使用 SpyEyes:查 python.org 的注册信息和服务器、DNS、邮件供应商,在 327 个代码类网站上查用户名 octocat,枚举子域名并存成 HTML 报告](docs/assets/demo/commands.zh.gif)

<sub>真实运行录屏,依次是 <code>whois</code>、<code>user</code>、<code>subdomain</code>。子域名枚举的等待过程加速了 10 倍。</sub>

## SpyEyes 是什么?

**SpyEyes 是一款免费开源的 OSINT(开源情报)命令行工具,用 Python 编写。** 一次安装,14 个命令,覆盖日常信息收集的整个流程:

- **用户名搜索** —— 在 **2795 个网站**上查同一个用户名(社交、论坛、代码托管、中文圈和西语圈平台),每个命中都会复查,过滤误报
- **子域名枚举** —— 6 个被动数据源(crt.sh、CertSpotter、HackerTarget、AlienVault OTX、Wayback Machine、可选的 subfinder),可选 DNS 字典爆破,再做 DNS 验证和网页探测
- **域名邮箱** —— 6 个免费数据源,加一个只在本域内活动的爬虫
- **WHOIS 与供应商识别** —— 注册商、负责人、注册和到期时间,以及服务器、DNS、邮箱各由谁提供
- **IP 归属地、电话号码、MX 记录、邮箱验证**
- **`myip`** —— 你的公网 IP;开着代理或 VPN 时,同时显示真实 IP
- **`investigate`** —— 输入一个域名,得到一份完整报告和关系图
- **8 种报告格式** —— HTML、关系图、PDF、Markdown、TXT、CSV、XMind、JSON

| | |
|---|---|
| **类型** | OSINT / 信息收集命令行工具 |
| **语言** | Python 3.10+ |
| **许可证** | Apache-2.0,个人和商业使用都免费 |
| **安装** | `pipx install git+https://github.com/Akxan/SpyEyes.git` |
| **API key** | 不需要(可选的免费 key 能提高查询额度) |
| **界面** | 命令行 + 交互菜单,简体中文 / English |
| **支持系统** | macOS、Linux、Windows、Termux(Android) |

适合安全研究人员、渗透测试工程师、漏洞赏金猎人、SOC 分析师、威胁分析人员、红蓝队成员和 CTF 玩家。

## 导出结果

每个命令的结果都能存成 8 种格式。命令行里按文件后缀决定格式:

```bash
spyeyes subdomain python.org --alive-only --save python.org.html
```

交互菜单里从列表中选一种格式,保存后还能接着存成其它格式:

![在交互菜单里把同一份 WHOIS 结果先存成 HTML,再存成 PDF](docs/assets/demo/export.zh.gif)

### HTML:搜索、筛选、排序、复制

一个独立文件,任何浏览器都能打开,不从网上加载任何东西。可以边输入边搜索,点占比条按状态筛选,点表头排序,一键复制整列。

![在浏览器里搜索、筛选、排序子域名报告](docs/assets/demo/report.zh.gif)

<table>
<tr>
<td width="72%"><img src="docs/assets/demo/html.zh.png" alt="python.org 子域名的 HTML 报告,上方是搜索框和状态占比条,下面是主机表格"></td>
<td width="28%"><img src="docs/assets/demo/phone.zh.png" alt="同一份 HTML 报告在手机上,每一行变成一张小卡"></td>
</tr>
<tr>
<td align="center">电脑上</td>
<td align="center">手机上</td>
</tr>
</table>

### 关系图:谁和谁有关联

从左到右分列,用同一组服务器的主机连到同一个节点。鼠标指向某个节点,与它相连的全部高亮。

![python.org 的关系图:13 个主机共用一组服务器,另外 4 个共用第二组](docs/assets/demo/graph.zh.png)

### PDF:可以直接交付

白底黑字,文字可选中,网址可点击,中文字体已嵌入文件。

![WHOIS 和子域名两份 PDF 报告的首页](docs/assets/demo/pdf.zh.png)

### TXT 和 CSV:贴进工单、放进表格

![纯文本报告,以及用表格软件打开的 CSV](docs/assets/demo/text.zh.png)

### 打开示例文件看看

下面的文件都由 SpyEyes 从同一次 python.org 扫描生成(英文界面):

| 格式 | 示例 | 适合 |
|---|---|---|
| **HTML** `.html` | [子域名](https://akxan.github.io/SpyEyes/examples/python.org-subdomains.html) · [WHOIS](https://akxan.github.io/SpyEyes/examples/python.org-whois.html) | 阅读、搜索、分享 |
| **关系图** `.graph.html` | [子域名](https://akxan.github.io/SpyEyes/examples/python.org-subdomains.graph.html) · [WHOIS](https://akxan.github.io/SpyEyes/examples/python.org-whois.graph.html) | 看哪些主机放在同一台服务器上 |
| **PDF** `.pdf` | [子域名](docs/examples/python.org-subdomains.pdf) · [WHOIS](docs/examples/python.org-whois.pdf) | 正式报告、存档(需要 `reportlab`) |
| **Markdown** `.md` | [子域名](docs/examples/python.org-subdomains.md) | GitHub issue、wiki、笔记 |
| **TXT** `.txt` | [子域名](docs/examples/python.org-subdomains.txt) | 工单、聊天、邮件 |
| **CSV** `.csv` | [子域名](docs/examples/python.org-subdomains.csv) | Excel、Google Sheets |
| **XMind** `.xmind` | [子域名](docs/examples/python.org-subdomains.xmind) | 思维导图(XMind 8 格式) |
| **JSON** `.json` | [子域名](docs/examples/python.org-subdomains.json) | 脚本和其它工具 |

- 报告文字(包括 CSV 表头)跟随 `--lang zh` 或 `--lang en`。写脚本请读 JSON,它的字段名不随语言变化。
- `--save 目录/` 一律存成带时间戳的 JSON;要选别的格式,请写文件名。
- 来自其它网站的内容全部经过转义,CSV 防公式注入,HTML 报告只运行自带的脚本。

## 命令一览

| 命令 | 作用 | 常用选项 |
|---|---|---|
| `user 用户名` | 在 2795 个平台上查用户名(约 30 秒) | `--quick` 只查 700 个知名平台(约 10 秒)· `--category code,social` · `--recursive` · `--all` |
| `permute "John Doe"` | 列出一个名字可能用的用户名,最可能的在前 | `--scan` 扫描最可能的 10 个 · `--limit N` |
| `subdomain 域名` | 找子域名,并检查哪些在用 | `--alive-only` · `--bruteforce` · `--batch domains.txt` · `--max-hosts N` |
| `diff 旧.json 新.json` | 对比两次子域名扫描:新增、消失、有变化 | |
| `domain-emails 域名` | 找这个域名公开出现过的邮箱 | `--no-crawl` · `--max-pages N` · `--guess "John Doe"` · `--verify-smtp` |
| `investigate 域名` | 同时查 WHOIS、MX、子域名、邮箱,再继续查 IP 归属和邮箱用户名 | `--depth 0` 不继续往下查 · `--budget 秒` |
| `whois 域名 …` | 注册信息(先 RDAP 后 WHOIS),以及服务器、DNS、邮箱、CDN 供应商 | 可一次查多个 |
| `mx 域名 …` | 邮件服务器和邮件供应商 | 可一次查多个 |
| `email 邮箱` | 检查格式、域名能不能收邮件;不会发送邮件 | |
| `ip 地址` | 位置、所属网络、时区,是不是机房 IP | |
| `myip` | 你的公网 IP,以及代理或 VPN 后面的真实 IP | `--no-direct` 不查真实 IP |
| `phone 号码` | 归属地、运营商、号码类型、时区、标准写法 | |
| `history` | 最近的查询,只存在你的电脑上 | `--search 关键词` · `--limit N` |
| `upgrade` | 检查并安装新版本 | `--check` · `--yes` |

所有命令都支持 `--json`、`--save 文件`、`--lang zh|en`、`--no-color`。完整选项见 `spyeyes 命令 --help`。

```bash
spyeyes user torvalds --quick
spyeyes whois example.com example.org --save domains.csv
spyeyes investigate example.com --save example.com.html

# 对比两次扫描,看看有什么变化
spyeyes subdomain example.com --json > monday.json
spyeyes subdomain example.com --json > friday.json
spyeyes diff monday.json friday.json --save changes.html

# 批量扫描,一个域名一份报告
spyeyes subdomain --batch domains.txt --batch-save-dir reports/ --alive-only

# 在脚本里用
spyeyes subdomain example.com --json | jq -r '.subdomains[] | select(.alive) | .host'
```

## 结果经得起核对

悄悄漏掉东西的扫描器,比没有扫描器更糟。所以 SpyEyes 会告诉你哪些没查成:

- **命中会复查。** 每个命中的平台再用一个随机乱码用户名查一次,乱码也「存在」的平台不计入命中。
- **「没有回答」不等于「未找到」。** 拦截请求、限流或要求登录的平台单独统计;其中的知名平台会列出来并附上链接,可以自己点开看。
- **写明哪个数据源失败。** crt.sh 挂了、搜索引擎弹出验证页,终端和每一种报告里都会说明。
- **写明上限。** 大域名的候选超过验证数量时,会显示跳过了多少,以及用哪个选项调大。

命中只说明这个用户名在那个网站上有人用,不代表是同一个人。

## 该用哪个工具?

| 你的需求 | 推荐 |
|---|---|
| 一个工具查完用户名、域名、邮箱、IP、电话,并导出中文或英文报告 | **SpyEyes** |
| 只查用户名,并提取每个网站的个人资料 | [Maigret](https://github.com/soxoj/maigret) |
| 小巧、各系统都有现成安装包的用户名检查工具 | [Sherlock](https://github.com/sherlock-project/sherlock) |
| 只查子域名,接入大量商业数据源 | [Subfinder](https://github.com/projectdiscovery/subfinder)(装了的话 SpyEyes 也会用它) |
| 通过付费 API 挖邮箱 | [theHarvester](https://github.com/laramies/theHarvester) |
| 查一个邮箱注册过哪些网站 | [holehe](https://github.com/megadose/holehe) |

## 安装

需要 Python 3.10 或更新版本。最省事的是用 [pipx](https://pipx.pypa.io/),不会影响电脑上其它 Python 程序:

```bash
pipx install git+https://github.com/Akxan/SpyEyes.git
pipx inject spyeyes reportlab      # 可选:导出 PDF 需要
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
<summary><b>Linux(Debian / Ubuntu)</b></summary>

```bash
sudo apt install pipx git && pipx ensurepath
pipx install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>Windows</b></summary>

先安装 [Python 3](https://www.python.org/downloads/)(勾选「Add to PATH」)和 [Git](https://git-scm.com/downloads/win),再打开 PowerShell:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
# 重新打开一个窗口
pipx install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>Termux(Android)</b></summary>

```bash
pkg install git python
pip install git+https://github.com/Akxan/SpyEyes.git
```
</details>

<details>
<summary><b>从源码安装</b></summary>

```bash
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[pdf]"
spyeyes                                              # 或 python -m spyeyes
```
</details>

升级用 `spyeyes upgrade`,它能识别 pip 和 pipx 安装,要改动 Homebrew 或系统自带的 Python 时会先问你。源码安装请用 `git pull`。

## 使用方法

### 交互菜单

直接运行 `spyeyes`:

```
[ 1 ] IP 追踪
[ 2 ] 查看本机 IP
[ 3 ] 电话号码追踪
[ 4 ] 用户名追踪
[ 5 ] 域名 WHOIS 查询
[ 6 ] 域名 MX 记录
[ 7 ] 邮箱有效性检查
[ 8 ] 子域名枚举
[ 9 ] 域名邮箱枚举(OSINT 邮箱挖取)
[ 10 ] 综合调查 (多源整合档案)
[ 11 ] 切换语言 / Language
[ 12 ] 检查并升级 SpyEyes
[ 0 ] 退出
```

第一次运行会问用哪种语言。每次查完都可以存成一种或多种格式,默认存到 `~/Downloads/spyeyes/`(源码安装时是项目里的 `Downloads/`)。任何一步输入 `0` 或直接回车都能返回。

### 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 成功 |
| `1` | 查询失败,或批量查询中至少一项失败 |
| `2` | 参数错误、文件读不了,或报告没能存成 |

`upgrade` 需要确认但没有终端可问时也返回 `2`,按 Ctrl-C 返回 `130`。

### 设置与 API key(可选)

不配任何 key 也能用。设置写在 `~/.spyeyes/env`,每行一个 `KEY=VALUE`;shell 里已经 export 的变量优先。

```bash
mkdir -p ~/.spyeyes
cat > ~/.spyeyes/env << 'EOF'
SPYEYES_OTX_API_KEY=your_otx_key
SPYEYES_GITHUB_TOKEN=ghp_your_token
EOF
chmod 600 ~/.spyeyes/env
```

| 变量 | 作用 |
|---|---|
| `SPYEYES_OTX_API_KEY` | AlienVault OTX:提高子域名查询额度 |
| `SPYEYES_CERTSPOTTER_API_KEY` | CertSpotter:提高额度,能读更多页结果 |
| `SPYEYES_GITHUB_TOKEN` | GitHub:提高域名邮箱查询的频率上限 |
| `PDCP_API_KEY` | ProjectDiscovery 的 key,装了 `subfinder` 时由它读取 |
| `SPYEYES_PHONE_API_KEY` | `numverify:KEY`,查询号码当前实际的运营商 |
| `SPYEYES_DNS_WORDLIST` | `subdomain --bruteforce` 用的自定义字典 |
| `SPYEYES_BRUTEFORCE` | 设为 `1` 时始终做 DNS 字典爆破 |
| `SPYEYES_REPORTS_DIR` | 从菜单保存报告的目录 |
| `SPYEYES_LANG` | 没有保存过语言时的默认语言(`zh` 或 `en`) |
| `SPYEYES_THEME` | `classic` 找回旧版亮绿配色 |
| `SPYEYES_NO_HISTORY` | 设为 `1` 时不记录查询历史 |
| `SPYEYES_NO_UPDATE_CHECK` | 设为 `1` 时不检查新版本 |

语言的优先级:`--lang` > 菜单里保存的语言 > `SPYEYES_LANG` / `LC_ALL` / `LANG`。

## 常见问题

### SpyEyes 免费吗?需要 API key 吗?

免费。SpyEyes 以 Apache-2.0 许可证开源,所有命令不配 key 都能用。可选的免费 key(AlienVault OTX、CertSpotter、GitHub、ProjectDiscovery)只用来提高查询额度,见[设置与 API key](#设置与-api-key可选)。

### 和 Sherlock、Maigret 有什么区别?

Sherlock 和 Maigret 是用户名搜索工具。SpyEyes 用了它们的平台清单(与 WhatsMyName 合并,经过实测和清理,共 2795 个),并在同一个命令行工具里加上子域名枚举、域名邮箱、IP、电话、WHOIS、MX 查询、`investigate` 综合调查和 8 种报告格式。

### 怎么找出一个用户名的所有账号?

```bash
spyeyes user torvalds                 # 全部 2795 个平台,约 30 秒
spyeyes user torvalds --quick         # 700 个知名平台,约 10 秒
spyeyes user torvalds --save r.html   # 存成 HTML 报告
```

### 用户名搜索有多准?

每个命中都会再用随机乱码用户名查一次,对乱码也说「存在」的平台不计入命中。拦截请求、限流或要求登录的平台报告为「没有回答」,而不是「未找到」,其中的知名平台会附上链接。Instagram、LinkedIn、TikTok 这类要登录才能看的平台,没有账号就无法可靠判断,任何同类工具都一样。

### 怎么找一个域名的子域名?

```bash
spyeyes subdomain example.com --alive-only
```

6 个被动数据源同时查,再做 DNS 验证和网页探测。加 `--bruteforce` 会再用字典试一遍。没有工具能找全所有子域名:从没出现在证书、存档或 DNS 数据库里的名字是查不到的。

### 怎么找一个域名的邮箱?

```bash
spyeyes domain-emails example.com
```

会查 crt.sh、WHOIS、Bing、DuckDuckGo、Wayback Machine 和 GitHub,再读这个网站自己的页面。找到的是公开出现过的邮箱,不是这个域名的全部邮箱。`--guess "John Doe"` 会按姓名补上可能的写法。

### 为什么 `myip` 显示两个地址?

因为你开着代理或 VPN。一个是网站看到的地址,另一个是你的真实地址。为了查到真实地址,SpyEyes 会绕过代理,直接询问 ipwho.is 和一台公共 STUN 服务器;不想这么做可以加 `--no-direct`。

### 使用 SpyEyes 合法吗?

SpyEyes 只查询公开的数据源。请用于自己的资产、获得授权的安全测试,以及研究和教学。遵守当地法律是使用者自己的责任,见[免责声明](#免责声明)。

## 参与开发

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest tests/                                                    # 2043 个测试,不会真实联网
ruff check . && mypy spyeyes tools/build_platforms.py --ignore-missing-imports
```

CI 覆盖 Linux × Python 3.10–3.14,以及 macOS、Windows × Python 3.10 和 3.14。全部代码在 [`spyeyes/__init__.py`](spyeyes/__init__.py),平台清单在 [`spyeyes/data/platforms.json`](spyeyes/data/platforms.json)。

欢迎 PR、Issue 和 Star,请先看 [CONTRIBUTING.md](docs/CONTRIBUTING.md)。安全问题请按 [SECURITY.md](docs/SECURITY.md) 私下报告,那里也写明了 SpyEyes 在本地存什么、往外发什么。

[![Akxan/SpyEyes 的 Star 历史](https://api.star-history.com/svg?repos=Akxan/SpyEyes&type=Date)](https://star-history.com/#Akxan/SpyEyes&Date)

## 许可证与致谢

[Apache License 2.0](LICENSE),另见 [NOTICE](NOTICE)。平台清单派生自 [Maigret](https://github.com/soxoj/maigret)(MIT)、[Sherlock](https://github.com/sherlock-project/sherlock)(MIT)和 [WhatsMyName](https://github.com/WebBreacher/WhatsMyName)(CC BY-SA 4.0,© Micah Hoffman),这部分数据仍适用各自的许可证,见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。

SpyEyes 还用到 [libphonenumber](https://github.com/google/libphonenumber)(电话号码)、[ipwho.is](https://ipwho.is/)(IP 归属地)和 [ipify](https://www.ipify.org/)(公网 IP)。

## 免责声明

SpyEyes 仅用于合法的安全研究、自查、CTF 和教学。

- **不要**用它跟踪、骚扰或人肉搜索他人,不要在没有授权的情况下扫描网络,不要倒卖个人信息。
- **可以**用于自己的资产、获得授权的测试,以及完全公开的信息。

使用者需自行承担法律责任。
