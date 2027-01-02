# SpyEyes 详细使用教程

> 本文档面向中文用户，带你从零开始安装、运行、理解 SpyEyes 的所有功能。

## 目录

1. [工具简介](#工具简介)
2. [系统要求与依赖](#系统要求与依赖)
3. [安装步骤](#安装步骤)
   - [macOS](#macos-安装)
   - [Linux (Debian/Ubuntu)](#linux-debianubuntu-安装)
   - [Termux (Android)](#termux-android-安装)
   - [Windows](#windows-安装)
4. [API key 配置(可选)](#api-key-配置可选免费)
5. [启动与菜单导航](#启动与菜单导航)
6. [功能详解](#功能详解)
   - [① IP 追踪](#-ip-追踪)
   - [② 查看本机 IP](#-查看本机-ip)
   - [③ 电话号码追踪](#-电话号码追踪)
   - [④ 用户名追踪](#-用户名追踪)
   - [⑤ 域名 WHOIS 查询](#-域名-whois-查询)
   - [⑥ 域名 MX 记录](#-域名-mx-记录)
   - [⑦ 邮箱有效性检查](#-邮箱有效性检查)
   - [⑧ 子域名枚举](#-子域名枚举)
   - [⑨ 域名邮箱枚举](#-域名邮箱枚举)
   - [⑩ Diff 模式 + 批量域名](#-diff-模式--批量)
   - [⑪ 综合调查](#-综合调查)
   - [⑫ 一键升级 + 版本检查](#-一键升级--版本检查)
7. [命令行模式（脚本调用）](#命令行模式脚本调用)
8. [常见问题排查](#常见问题排查)
9. [已知限制](#已知限制)
10. [法律与道德提醒](#法律与道德提醒)

---

## 工具简介

SpyEyes 是一个用 Python 编写的命令行 OSINT 工具，作为 Python 包发布（`spyeyes/` 含 `__init__.py` + `__main__.py` + `data/`），通过交互式菜单提供以下信息查询能力：

| 功能 | 数据来源 | 是否需要联网 |
|---|---|---|
| IP 地址归属查询 | 公开 API：`ipwho.is`（HTTPS，含国家中文名） | 是 |
| 查看本机 IP（开代理时含真实 IP） | 公开 API：`api.ipify.org`、`ipwho.is` | 是 |
| 电话号码解析 | 本地 `phonenumbers` 库（中文运营商/归属地） | 否 |
| 用户名扫描 | 向 **2795 个**平台发请求（清单合并自 Maigret、Sherlock、WhatsMyName 并经过实测），150 线程并发 | 是 |
| 域名注册信息 + 供应商识别 | 各注册局的 RDAP 服务（名单来自 IANA）+ `python-whois`；供应商来自 DNS 记录和 `ipwho.is` | 是 |
| 域名 MX 记录查询 | `dnspython`，使用系统 DNS 解析 | 是 |
| 邮箱有效性验证 | 本地正则 + MX 记录检查 | 是 |
| 子域名枚举 | 6 被动源(crt.sh + CertSpotter + HackerTarget + OTX + Wayback)+ **可选 subfinder 30+ 源** + **DNS 字典爆破** + **JS/HTML body host 提取** + DNS A/AAAA/CNAME + HTTP probe | 是 |
| 域名邮箱枚举 | **6 源全并发**(crt.sh + WHOIS + Bing SERP + DuckDuckGo + Wayback + GitHub commits)**全免费** + 深度爬虫 + 模式生成 + 可选 SMTP 验证 | 是 |
| 对比两次子域名扫描（`diff`） | 对比两次子域 JSON 扫描结果,找出新增 / 消失 / 有变化的 | 否(纯本地计算) |
| 批量域名 | `--batch domains.txt` 逐个扫描,可写每域独立报告 | 是 |
| 综合调查（`investigate`） | 一个域名 → 同时查 WHOIS、MX、子域名、域名邮箱,再查 IP 归属和邮箱用户名,汇成一份报告 | 是 |
| 一键升级 | GitHub Releases 版本检查(24h 缓存)+ `spyeyes upgrade` 按安装方式自动升级 | 是 |
| 查询历史 | `spyeyes history`,读取 `~/.spyeyes/history.jsonl`(只存查询元数据) | 否 |

> 所有数据查询均依赖**公开渠道**，工具本身不存储任何个人信息，也不绕过任何访问控制。

---

## 系统要求与依赖

- **Python**：3.10 或更高（PEP 562 模块级 `__getattr__` + 类型注解）
- **Python 库**（已写入 `requirements.txt`）：
  - `requests` —— HTTP 请求
  - `phonenumbers` —— Google 的电话号码解析库
  - `dnspython` —— DNS 查询（MX 记录、邮箱验证）
  - `python-whois` —— WHOIS 查询
- **系统命令**：`git`（仅用于下载源码）
- **可选**：`reportlab`（PDF 报告，源码目录内 `pip install -e ".[pdf]"` 或直接 `pip install reportlab`）；`subfinder` 二进制（子域名接力 30+ 数据源）
- **可选（开发）**：`pip install -r requirements-dev.txt`（pytest / ruff / mypy / bandit）

---

## 安装步骤

### macOS 安装

macOS 自带的或 Homebrew 安装的 Python 默认启用了 [PEP 668](https://peps.python.org/pep-0668/) 保护，**直接 `pip3 install` 会被拒绝**。推荐使用虚拟环境：

```bash
# 1. 安装 Python 和 git（如果没装）
brew install python3 git

# 2. 克隆项目
cd ~/Documents/Code            # 选择你想放代码的目录
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes

# 3. 创建虚拟环境并激活
python3 -m venv .venv
source .venv/bin/activate

# 4. 安装依赖
pip install -r requirements.txt

# 5. 运行
python3 -m spyeyes
```

每次新开终端要再用，记得先 `cd SpyEyes && source .venv/bin/activate`。
不想激活的话，直接用绝对路径调用 venv 里的 Python：

```bash
~/Documents/Code/SpyEyes/.venv/bin/python -m spyeyes
```

### Linux (Debian/Ubuntu) 安装

```bash
sudo apt-get update
sudo apt-get install git python3 python3-pip python3-venv
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python3 -m venv .venv && source .venv/bin/activate   # 新版 Debian / Ubuntu 的系统 Python 禁止直接 pip install(PEP 668)
pip install -r requirements.txt
python3 -m spyeyes
```

### Termux (Android) 安装

```bash
pkg update
pkg install git python
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
pip install -r requirements.txt
python -m spyeyes
```

### Windows 安装

```powershell
# 在官网 https://www.python.org 安装 Python 3，安装时勾选 "Add to PATH"
git clone https://github.com/Akxan/SpyEyes.git
cd SpyEyes
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m spyeyes
```

### 可选：注册 `spyeyes` 命令 / pipx 安装

```bash
# 源码目录内 editable 安装 —— 之后任意目录可直接敲 spyeyes
# (升级:git pull && pip install -e .)
pip install -e .

# 或不 clone,直接从 GitHub 装到独立环境 —— 之后可用 `spyeyes upgrade` 一键升级
pipx install git+https://github.com/Akxan/SpyEyes.git
```

---

## API key 配置(可选,免费)

SpyEyes 默认 6 个免费源**无需任何 key 也能跑**,但配置 keys 后:
- ⬆️ 命中率提升 30-50%
- ⬆️ 速率限制大幅放宽(免费层 50/天 → 500/天)
- ⬆️ subfinder 解锁更多源

### 推荐方式:`~/.spyeyes/env` 文件

模块加载时自动读,跨平台一致(macOS/Linux/Windows),`shell export` 优先,改完即时生效。

```bash
mkdir -p ~/.spyeyes
cat > ~/.spyeyes/env << 'EOF'
# ~~~~~ AlienVault OTX ~~~~~
# 免费注册:https://otx.alienvault.com/settings
# 用途:子域名 + 邮箱被动 DNS 查询,quota 显著放宽
SPYEYES_OTX_API_KEY=your_otx_key_here

# ~~~~~ SSLMate CertSpotter ~~~~~
# 免费注册:https://sslmate.com/account/api_credentials
# 用途:CT 日志(SSL 证书)子域查询,免费层 100/h → 注册后宽很多
SPYEYES_CERTSPOTTER_API_KEY=your_certspotter_key_here

# ~~~~~ ProjectDiscovery PDCP(免费)~~~~~
# 注册:https://cloud.projectdiscovery.io
# 用途:subfinder 自动读,解锁更多源(virustotal/shodan/censys 等)
PDCP_API_KEY=your_pdcp_key_here

# ~~~~~ GitHub PAT(可选,只读)~~~~~
# 创建:https://github.com/settings/tokens
# 用途:GitHub commit search 提速 rate limit(10/min → 30/min)
SPYEYES_GITHUB_TOKEN=ghp_your_pat_here

# ~~~~~ 实时电话运营商(可选,付费 API)~~~~~
# 提供商:numverify(https://numverify.com,免费 100/月)
# SPYEYES_PHONE_API_KEY=numverify:your_numverify_key

# ~~~~~ 自定义 DNS 字典爆破词典 ~~~~~
# 默认 220 内置;massdns/shuffledns 大字典直接复用
# SPYEYES_DNS_WORDLIST=/path/to/all.txt

# ~~~~~ 固定报告目录(可选)~~~~~
# 默认(v1.8.0+):源码运行 → <项目根>/Downloads/;pip/pipx 安装 → ~/Downloads/spyeyes/
# 服务器场景常用 /var/log/spyeyes
# SPYEYES_REPORTS_DIR=/var/log/spyeyes

# ~~~~~ 其它开关(可选)~~~~~
# subdomain 总是启用 DNS 字典爆破(等价 --bruteforce)
# SPYEYES_BRUTEFORCE=1
# 关闭启动时的 GitHub 版本检查(等价 --no-update-check)
# SPYEYES_NO_UPDATE_CHECK=1
# 不写 ~/.spyeyes/history.jsonl(隐私模式)
# SPYEYES_NO_HISTORY=1
# 没有 --lang 也没有 ~/.spyeyes/config.json 时的默认语言(zh 开头 → 中文,其它 → 英文)
# SPYEYES_LANG=zh
EOF

# 锁权限(只本用户可读)
chmod 600 ~/.spyeyes/env
```

> 格式:每行一个 `KEY=VALUE`,值可加引号;`#` 开头的整行是注释。**不要在值后面写行内注释**(会被当成值的一部分)。

### 替代方式:shell 配置文件

如果你已经有 `~/.zshrc` / `~/.bashrc`,也可以直接 `export`:

```bash
# 写到 ~/.zshrc(zsh)或 ~/.bashrc(bash)
export SPYEYES_OTX_API_KEY=your_key
export SPYEYES_CERTSPOTTER_API_KEY=your_key
export PDCP_API_KEY=your_key

# 立即生效
source ~/.zshrc
```

注意:VS Code 终端需要重启才能读到新加的 env vars。

### 验证 key 已加载

```bash
.venv/bin/python -c "
import os, spyeyes
keys = ['SPYEYES_OTX_API_KEY', 'SPYEYES_CERTSPOTTER_API_KEY', 'PDCP_API_KEY']
for k in keys:
    v = os.environ.get(k, '')
    print(f'{k}: {\"✅ 已加载\" if v else \"❌ 未配置\"}')
"
```

---

## 启动与菜单导航

### 首次启动 —— 选择语言

第一次运行 `python3 -m spyeyes` 时会出现语言选择器：

```
 ╔════════════════════════════════════════════╗
 ║  请选择语言 / Please select language:      ║
 ╚════════════════════════════════════════════╝

  [ 1 ] 中文 (Chinese)
  [ 2 ] English (英文)

 >>>
```

选择后会保存到 `~/.spyeyes/config.json`，下次自动用同一语言。后续可以随时通过菜单 `[ 11 ]` 切换。（启动时带了 `--lang zh|en` 则不弹选择器，也不写配置。）

### 主菜单

```
███████╗██████╗ ██╗   ██╗███████╗██╗   ██╗███████╗███████╗
██╔════╝██╔══██╗╚██╗ ██╔╝██╔════╝╚██╗ ██╔╝██╔════╝██╔════╝
███████╗██████╔╝ ╚████╔╝ █████╗   ╚████╔╝ █████╗  ███████╗
╚════██║██╔═══╝   ╚██╔╝  ██╔══╝    ╚██╔╝  ██╔══╝  ╚════██║
███████║██║        ██║   ███████╗   ██║   ███████╗███████║
╚══════╝╚═╝        ╚═╝   ╚══════╝   ╚═╝   ╚══════╝╚══════╝
       👁  All-in-One OSINT Toolkit  ·  github.com/Akxan/SpyEyes  👁

[ 1 ] IP 追踪
[ 2 ] 查看本机 IP
[ 3 ] 电话号码追踪
[ 4 ] 用户名追踪
[ 5 ] 域名 WHOIS 查询
[ 6 ] 域名 MX 记录
[ 7 ] 邮箱有效性检查
[ 8 ] 子域名枚举                      ← v1.3.0 新增
[ 9 ] 域名邮箱枚举(OSINT 邮箱挖取)    ← v1.4.0 新增
[ 10 ] 综合调查 (多源整合档案)         ← v1.7.0 新增
[ 11 ] 切换语言 / Language
[ 12 ] 检查并升级 SpyEyes              ← v1.8.2 新增
[ 0 ] 退出

  (在任意子功能中输入 0 或直接回车可返回此菜单)

 [ + ] 请选择功能 :
```

**操作要点**：

- 输入对应**数字**后回车
- 每个功能跑完会提示「按回车键继续」—— 按回车回到主菜单
- `[ 11 ]` 随时切换中/英文 UI,立即生效并保存(v1.7.0 加入综合调查后从 [10] 移到 [11])
- `[ 12 ]` 检查并升级:强制查询 GitHub Releases,有新版则问 `[Y/n]` 后升级(详见 [⑫](#-一键升级--版本检查))
- **启动升级提示**(v1.8.2):若后台缓存发现新版且在 TTY 中,进菜单前会问 `现在升级? [Y/n]`;选 N 直接进菜单。源码安装选 Y 只显示 `git pull && pip install -e .` 提示,按回车后照常进入菜单
- **任何子功能输入步骤**输入 `0` 或直接回车都返回主菜单(v1.3.2 新增)
- 任何时候按 `Ctrl + C` 可以强制退出
- 输入非数字（如字母）会提示「请输入数字」并重新让你选

### 命令行强制语言

不进入交互菜单，直接用 CLI 时也可指定语言：

```bash
python3 -m spyeyes --lang en ip 8.8.8.8     # 强制英文输出
python3 -m spyeyes --lang zh user torvalds  # 强制中文输出
```

语言优先级：**`--lang` 标志 > 配置文件 `~/.spyeyes/config.json` > 环境变量 `SPYEYES_LANG` / `LC_ALL` / `LANG`**（值以 `zh` 开头 → 中文，其它或未设置 → 英文）。CLI 模式不会弹语言选择器。

---

## 功能详解

### ① IP 追踪

**作用**：查询一个 IP 地址在哪里、属于哪个网络、是不是机房 IP。

**操作示范**：

```
请选择功能 : 1
请输入目标 IP : 8.8.8.8
```

**输出示例**：

```
 ============= IP 地址信息 =============

 目标 IP      : 8.8.8.8 (IPv4)

 位置
 国家         : 美国 (United States)
 地区         : California
 城市         : San Jose
 邮编         : 95025
 坐标         : 37.3393939, -121.8949553
 谷歌地图     : https://www.google.com/maps?q=37.3393939,-121.8949553
 时区         : America/Los_Angeles (PST, UTC-08:00)
 是否欧盟     : 否

 网络
 组织         : Google LLC
 ASN          : AS15169
 域名         : google.com
 用途         : 机房 / 托管服务商
```

**说明**：
- 位置来自 IP 归属库，通常只准到城市，**不能定位到街道**；不同的库给出的城市也可能不一样
- 「用途」显示机房 / 托管服务商时，说明这是服务器、VPN 或代理的 IP，不是家庭宽带
- 内网、本机、运营商级 NAT 等特殊地址（如 `192.168.1.1`）直接在本地说明用途，不会联网查询
- 国家名会译成中文，地区和城市名沿用数据源的英文

---

### ② 查看本机 IP

**作用**：显示网站看到的是哪个 IP。开着代理或 VPN 时，同时显示你的真实 IP。

**操作示范**：

```
请选择功能 : 2
```

**输出示例**（开着代理，地址为示例）：

```
 ========== 本机 IP ==========

 正在使用代理或 VPN:网站看到的是代理的 IP,不是你的真实 IP。

 网站看到的
 IP           : 198.51.100.24
 位置         : 荷兰 (Netherlands) · Amsterdam
 运营商       : Example VPN B.V. (AS64500)

 你的真实 IP
 IP           : 203.0.113.58
 位置         : 日本 (Japan) · Tokyo
 运营商       : Example Broadband (AS64501)

 这台电脑
 局域网地址   : 192.168.1.20
 网卡         : en0
 代理方式     : VPN / TUN(虚拟网卡)
```

**说明**：
- **真实 IP 是怎么查到的**：程序绕过代理，从电脑的物理网卡直接询问 `ipwho.is` 和一台公共 STUN 服务器（Cloudflare、Google 或小米）。
  不想让真实 IP 接触任何外部服务，就加 `--no-direct`：`spyeyes myip --no-direct`
- **IPv6 泄漏提醒**：如果 IPv6 没有走代理，支持 IPv6 的网站仍然能看到你的真实网络，程序会用黄字提醒
- 没开代理时只显示一个公网 IP，并说明网站看到的就是真实 IP
- **识别不出来的情况**：VPN 装在路由器上时，电脑自己不知道流量走了 VPN；有些代理软件会拦下全部直连，这时会写明「没能查出它是不是你的真实 IP」

---

### ③ 电话号码追踪

**作用**：用 Google 的 `phonenumbers` 库在本地解析电话号码：是否有效、归属地、运营商、号码类型、时区。

**操作示范**：

```
请选择功能 : 3
请输入电话号码 例如 [+8613800138000] : +8613800138000
```

**输出示例**：

```
 ========== 电话号码信息 ==========

 这是一个有效的号码

 号码
 国际格式     : +86 138 0013 8000
 E.164        : +8613800138000
 国内拨打     : 138 0013 8000
 号码类型     : 移动电话

 归属
 国家         : 中国 (China)
 归属地       : 北京市
 运营商       : 中国移动
 时区         : Asia/Shanghai

 运营商按号段最初分配给谁来判断，携号转网之后实际可能是另一家。
 想查当前实际的运营商，设置 SPYEYES_PHONE_API_KEY=numverify:YOUR_KEY
```

**输入格式要点**：

| 输入方式 | 是否可行 | 备注 |
|---|---|---|
| `+8613800138000` | ✅ 推荐 | 国际格式，最不易出错 |
| `13800138000` | ✅ 可行 | 默认区域是 `CN`（中国），可省略 `+86` |
| `138 0013 8000`、`138-0013-8000` | ✅ 可行 | 空格和横线会被忽略 |
| `+12025550100` | ✅ 可行 | 美国号码，`+1` 是国际区号 |
| `2025550100` | ❌ 不行 | 没有 `+1` 会按中国号码解析；命令行可加 `--region US` |

**说明**：
- 默认**完全离线**，不会把号码发给任何服务器；只有配置了 `SPYEYES_PHONE_API_KEY` 时才会联网查当前运营商
- 归属地只到省、直辖市或城市一级
- 「有效」指号码符合当地的编号规则，不代表有人在用

---

### ④ 用户名追踪

**作用**：在 **2795 个网站**上查同一个用户名有没有人用，按类别列出找到的账号。平台清单合并自 [Maigret](https://github.com/soxoj/maigret)、[Sherlock](https://github.com/sherlock-project/sherlock)、[WhatsMyName](https://github.com/WebBreacher/WhatsMyName)，加上手工挑选的中文圈和西语圈平台，并用真实账号和乱码账号实测过。

**操作示范**：

```
请选择功能 : 4
请输入用户名 : octocat

扫描方式：
  [ 1 ] 直接扫描该用户名
  [ 2 ] 先生成变形再批量扫描（适合 "John Doe" / "张 三" 找化名）
  [ 3 ] 仅生成变形列表（不扫描）

扫描模式:
  [ 1 ] 快速   (700 个知名平台, 约 10 秒)  [推荐]
  [ 2 ] 完整   (全部 2795 个平台, 约 30 秒)
  [ 3 ] 只查中文和西语圈 (65 个平台, 约 5 秒)
  [ 4 ] 只查技术和代码类 (327 个平台, 约 7 秒)
```

**输出示例**（`spyeyes user octocat --category code`）：

```
 ========== 用户名扫描结果 ==========

 共扫描 327 个平台，命中 20 个：
 [ 提示 ] 57 个没有回答(反爬拦截、限流或要求登录)  ·  31 个连不上或出了故障
 命中只说明该网站有这个用户名,不代表是同一个人,请点开主页核对。
 （仅显示命中；用 --all 查看未命中）

 ┌─ 代码与开发 (20/327) ─
 [ + ] GitHub                       https://github.com/octocat
 [ + ] DEV.to                       https://dev.to/octocat
 [ + ] LeetCode                     https://leetcode.com/u/octocat/
 ...

 ┌─ 没有回答的知名平台 (6) ─
 这些网站没法自动查出结果，点开链接可以自己看。
 [ ? ] GitLab                       https://gitlab.com/octocat
 [ ? ] CodePen                      https://codepen.io/octocat
 ...
```

**怎么看结果**：

| 结论 | 含义 |
|---|---|
| **命中** `[ + ]` | 这个网站上有这个用户名。每个命中都会再用随机乱码用户名查一次，对乱码也说「存在」的网站不算命中 |
| **没有回答** `[ ? ]` | 网站拦截了请求、限流或要求登录，所以不知道有没有。其中的知名平台会列出来并附上链接 |
| **未找到** | 网站明确表示没有这个用户（加 `--all` 才显示） |
| **连不上或打不开** | 网站超时、关闭或出错 |

- **命中不代表是同一个人**：`john`、`max` 这种常见名字到处都有人用。两成以上的平台都命中时，程序会直接提醒你
- **需要登录才能看的平台**（Instagram、LinkedIn、TikTok 等）没有账号就无法可靠判断，任何同类工具都一样
- 结果与你的网络有关：机房 IP、VPN 出口更容易被网站拦截

**平台分类（13 类，共 2795 个）**：

| 类别 | 数量 | 典型平台 |
|---|---:|---|
| `forum` | 1118 | 各国论坛、问答社区 |
| `other` | 476 | 不属于其它类别的网站 |
| `code` | 327 | GitHub、GitLab、LeetCode、HackerRank |
| `social` | 326 | X、Telegram、Bluesky、Mastodon、VK |
| `art` | 126 | DeviantArt、ArtStation、Behance |
| `gaming` | 120 | Steam、Itch.io、Lichess |
| `writing` | 84 | Medium、Substack、WordPress |
| `video` | 50 | YouTube、Twitch、Vimeo |
| `adult` | 50 | 成人与约会平台，单独分类，方便排除 |
| `music` | 44 | SoundCloud、Bandcamp、Last.fm |
| `spanish` | 34 | Wallapop、MercadoLibre、Menéame、Taringa |
| `chinese` | 31 | 微博、知乎、CSDN、V2EX、Dcard、巴哈姆特 |
| `funding` | 9 | Patreon、Ko-fi、OpenCollective |

**命令行选项**：

| 选项 | 作用 |
|---|---|
| `--quick` | 只扫 700 个知名平台，约 10 秒 |
| `--category code,social` | 只扫指定类别，用逗号分隔 |
| `--all` | 连未命中的平台也列出来 |
| `--recursive`、`--depth N` | 从命中页面里提取关联用户名继续扫（最多 2 层） |
| `--workers N` | 并发线程数，默认 150，最大 200 |
| `--timeout T` | 单个平台的超时秒数，默认 5 |

**用户名变形**（菜单选 2 或 3，命令行用 `permute`）见[下文](#用户名变形permute-子命令--菜单-423)。

---

### ⑤ 域名 WHOIS 查询

**作用**：查询域名的注册信息（注册商、负责人、注册/到期日期、状态等），并识别网站服务器、DNS、邮箱各由哪家提供。

**操作示范**：

```
请选择功能 : 5
请输入域名 : python.org
```

**输出示例**：

```
========== WHOIS 查询 ==========

 域名               : python.org
 注册商             : Gandi SAS
 注册商编号         : 81
 注册组织           : Python Software Foundation
 国家               : 美国 (US)
 地址               : Oregon
 创建日期           : 1995-03-27 05:00:00
 到期日期           : 2033-03-28 05:00:00
 更新日期           : 2026-08-12 05:01:11
 状态               : clientTransferProhibited
 DNSSEC             : 未启用
 投诉邮箱           : abuse@support.gandi.net
 数据来源           : RDAP

 服务器与供应商
 DNS 服务器         : ns-1134.awsdns-13.org, ns-2046.awsdns-63.co.uk, ...
 DNS 供应商         : Amazon Route 53
 邮件供应商         : 自建（python.org）
 邮件服务器         : mail.python.org
 服务器             : Fastly, Inc. (AS54113) · 美国 (United States) — 151.101.0.223, ...
 CDN / 平台         : Fastly（上面的服务器是它的节点，真实源站被隐藏）
```

**说明**：
- **先查 RDAP，再用 WHOIS 补**：RDAP 是 WHOIS 的官方继任者，走 HTTPS。公司网络或代理软件常常拦掉 WHOIS 用的 43 端口，RDAP 不受影响
- **`.cn`、`.de`、`.io`、`.jp`、`.ru` 等后缀还没有提供 RDAP**，只能走 WHOIS；43 端口又不通时，注册信息查不到，但「服务器与供应商」照样会给出
- **负责人多半是隐藏的**：隐私法规实施后，大多数注册局和注册商不再公开个人信息，显示为「已隐藏：隐私保护」；登记的是隐私代理公司时会注明「不是真正的所有人」
- **套了 CDN 的网站看不到真实服务器**：查到的 IP 属于 CDN 节点，程序会提醒
- 输入 `www.example.com` 这样的子域名时，注册信息查的是主域名 `example.com`，服务器查的是你输入的那个主机
- 服务器归属由 `ipwho.is` 提供；RDAP 服务器名单来自 IANA，本地缓存 7 天（`~/.spyeyes/.rdap_servers.json`）

---

### ⑥ 域名 MX 记录

**作用**：查一个域名的邮件由哪些服务器接收，用的是哪家邮件服务。

**操作示范**：

```
请选择功能 : 6
请输入域名 : gmail.com
```

**输出示例**：

```
 ========== MX 记录 ==========

 域名         : gmail.com
 邮件供应商   : Google Workspace

  优先级    5  →  gmail-smtp-in.l.google.com
  优先级   10  →  alt1.gmail-smtp-in.l.google.com
  优先级   20  →  alt2.gmail-smtp-in.l.google.com
  优先级   30  →  alt3.gmail-smtp-in.l.google.com
  优先级   40  →  alt4.gmail-smtp-in.l.google.com
```

**说明**：
- 优先级数字**越小越优先**
- 域名明确声明不收邮件时（空 MX 记录，如 `example.com`）会直接说明
- 命令行可以一次查多个：`spyeyes mx gmail.com qq.com`

---

### ⑦ 邮箱有效性检查

**作用**：检查邮箱格式对不对、它的域名能不能收邮件，以及是公用邮箱、免费邮箱还是一次性邮箱。

**操作示范**：

```
请选择功能 : 7
请输入邮箱 : someone@gmail.com
```

**输出示例**：

```
 ========== 邮箱有效性 ==========

 格式正确，域名可以收邮件。这个邮箱本身是否存在没有核实。

 邮箱         : someone@gmail.com
 域名         : gmail.com
 类型         : 免费邮箱
 邮件供应商   : Google Workspace
  优先级    5  →  gmail-smtp-in.l.google.com
  ...
```

**说明**：
- **不会发送邮件**，也不会联系对方的邮件服务器，所以不能确定这个邮箱是否存在
- 「类型」分四种：公用邮箱（`info@`、`support@` 这类，不是个人）、免费邮箱（Gmail、QQ 等）、一次性邮箱、单位或自有域名

---

### ⑧ 子域名枚举

**作用**：枚举目标域名下所有公开可见的子域名(`api.example.com`、`mail.example.com` 等),并对每个候选做 DNS 解析与 HTTP 探测,识别哪些子域真实存在、运行什么服务。

**操作示范**：

```
请选择功能 : 8
请输入目标域名（如 example.com）：example.com

是否抓 HTTP <title> 信息？
   [ 1 ] 是（默认）  [ 2 ] 否
  请选择 [1/2，默认 1] : 1

是否启用 DNS 字典爆破？(~220 个前缀，+5-15 秒)
   [ 1 ] 否（默认，仅被动源）  [ 2 ] 是（更全面）
  请选择 [1/2，默认 1] : 1
```

扫描结束后、保存报告前还会问一次「保存报告时是否隐藏不可达子域？」（默认是，效果同 `--alive-only`）。

**输出示例**(中文 UI):

```
========== 子域名枚举 ==========

 子域名枚举：example.com
 共发现 8 个 · 活跃 1 个 · 来自 2 个数据源
 数据源：✓ crt.sh: 6 · ✓ HackerTarget: 2 · ○ Cert Spotter: 0 · ○ AlienVault OTX: 0 · ✗ Wayback Machine (连不上或超时) · – subfinder (未安装)

 ┌─ 活跃子域 (1) ─
 [ + ] example.com  104.20.23.154 (+3)  HTTP 200  Example Domain

 ┌─ 不可达 / 未解析子域 (7) ─
  dev.example.com
  m.example.com
  products.example.com
  ...
```

`104.20.23.154 (+3)` 表示还有 3 个地址,报告和 JSON 里有完整列表。数据源前面的记号:`✓` 有结果,`○` 查过但没有,`✗` 没查成(写明原因),`–` 没安装。

**工作流程**：

1. **被动汇总(5 个公开数据源 + 1 个可选,共 6 源)**:
   - [crt.sh](https://crt.sh) —— Certificate Transparency 日志(免费、无 API key、覆盖率最高)
   - [CertSpotter](https://sslmate.com/certspotter/api/) —— SSLMate CT 监控(免费匿名 100/h;`SPYEYES_CERTSPOTTER_API_KEY` 解锁高 quota)
   - [HackerTarget hostsearch](https://api.hackertarget.com/hostsearch/) —— 匿名每日 quota ~50,触发限速优雅降级
   - [AlienVault OTX](https://otx.alienvault.com) —— passive_dns 端点(`SPYEYES_OTX_API_KEY` 解锁高 quota)
   - **[Wayback Machine](https://web.archive.org)(v1.4.9 新增)** —— Internet Archive 的 CDX API,挖出**已下线但曾出现过**的子域(被动 DNS / CT 不会留)
   - **[subfinder](https://github.com/projectdiscovery/subfinder)(可选,推荐)** —— v1.4.8 新增,自动检测 `subfinder` 二进制,接力 ProjectDiscovery 的 30+ 数据源(virustotal、shodan、censys、binaryedge、chaos、bevigil、bufferover、dnsdumpster、fofa、fullhunt、leakix、netlas、quake、redhuntlabs、securitytrails、whoisxmlapi、zoomeye 等)
     - 没装则零开销跳过,装了立即接力使用,无需任何配置代码改动
     - 安装:`brew install subfinder`(macOS)/ `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`(Linux)
     - 配置 `~/.config/subfinder/provider-config.yaml` 解锁更多源
   - 任何一源挂掉 / 限速,其它源继续工作;终端和报告里会写明原因(`✗ Wayback Machine (HTTP 503)`、`✗ HackerTarget (被限流或配额用完)`),
     和「查过了、确实没有」(`○ AlienVault OTX: 0`)区分开。JSON 里对应 `_stats.errors`,没装的可选工具记在 `_stats.skipped`
   - 候选超过 5000 个时先验证重要的(主域、`www` / `mail` / `vpn` 等常见前缀、层级浅的),其余跳过并提示数量;
     用 `--max-hosts` 调整(最大 50000)

1.5. **DNS 字典爆破(v1.4.9,opt-in)**:
   - `--bruteforce` 启用 / `SPYEYES_BRUTEFORCE=1` 等价
   - 内置 ~220 个高命中前缀字典(`www / mail / api / admin / dev / staging / test / vpn / git / jenkins / db / redis ...`)
   - 自定义大字典:`SPYEYES_DNS_WORDLIST=/path/to/all.txt`(支持 `#` 注释 + 空行,massdns/shuffledns 字典直接复用)
   - 字典 prefix 拼成 `<prefix>.<domain>` 加入 candidates,通过 stage 3 DNS 验证自动过滤死的

2. **DNS 主动验证(默认 30 worker 并发)**:对每个候选跑 A / AAAA / CNAME 三种查询,确认活性
3. **HTTP probe(默认开,`--no-probe` 关闭)**:对 alive 子域抓 HTTP 状态码 + `<title>`(https 失败回退 http;只读 16KB body 早停)
3.5. **JS/HTML host 提取(v1.4.9,默认开,`--no-js-extract` 关闭)**:在 probe 抓 `<title>` 已读的 16KB body 上,正则扫 `*.<domain>` 引用(内联 script 中的 `fetch('https://api.example.com/...')`、`<script src="//cdn.example.com/...">` 等),提取后跑第二轮 DNS+probe(单轮即止,不递归)

**Wildcard DNS 检测**:用 32 字符密码学随机前缀做 DNS 查询(如 `f3a1b2c..d.example.com`)。命中即标记 `wildcard_suspect=true`,提示用户结果不可信(常见于 `*.blogspot.com`、`*.github.io` 等通配域)。

**JSON 输出结构**:

```json
{
  "domain": "example.com",
  "sources": {"crtsh": 6, "certspotter": 0, "hackertarget": 2, "otx": 0, "wayback": 0, "subfinder": 0},
  "wildcard_suspect": false,
  "subdomains": [
    {"host": "example.com", "alive": true,
     "a": ["104.20.23.154"], "aaaa": ["2606:4700:..."], "cname": null,
     "http_status": 200, "title": "Example Domain", "scheme": "https"}
  ],
  "_stats": {"total": 8, "alive": 1, "probed": 1, "bruteforce_added": 0, "js_extracted": 0,
             "errors": {}, "skipped": {}, "truncated": 0, "max_hosts": 5000}
}
```

**CLI 选项**:

| 选项 | 作用 |
|---|---|
| `DOMAIN` / `--batch FILE` | 单个目标域名,或每行一个域名的文件(批量模式见 [⑩](#-diff-模式--批量)) |
| `--batch-save-dir DIR` | 批量模式下逐域写报告的目录 |
| `--no-probe` | 仅跑 DNS,不发 HTTP(更快,匿名场景) |
| `--workers N` | DNS 并发数(默认 30,最大 200);HTTP probe 并发取 `max(N, 80)` |
| `--timeout T` | 单 host HTTP probe 超时秒数(默认 4.0) |
| `--alive-only` | 只保留活跃子域 —— **终端、JSON 和所有导出报告**都过滤;检测到通配符 DNS 时自动切严格模式(必须有 HTTP 响应或真实 CNAME 才算活) |
| `--bruteforce` | 启用 DNS 字典爆破(opt-in;内置 ~220 前缀,`SPYEYES_DNS_WORDLIST=/path` 自定义,`SPYEYES_BRUTEFORCE=1` 等价) |
| `--no-js-extract` | 关闭 JS/HTML body host 提取(默认开) |
| `--max-hosts N` | 最多验证多少个候选(默认 5000,最大 50000) |

**示例**:

```bash
python3 -m spyeyes subdomain example.com                  # 默认:被动 + DNS + probe
python3 -m spyeyes subdomain example.com --no-probe       # 仅 DNS,~3s
python3 -m spyeyes subdomain github.io                    # 通配域 → wildcard_suspect=true
python3 -m spyeyes subdomain example.com --workers 50     # 调高并发
python3 -m spyeyes subdomain example.com --alive-only     # 只保留活跃的(终端 / JSON / 报告都过滤)
python3 -m spyeyes subdomain example.com --bruteforce     # 加 ~220 词字典爆破

# JSON 管道:筛 alive
python3 -m spyeyes subdomain example.com --json | jq '.subdomains[] | select(.alive)'

# 8 种报告全支持
python3 -m spyeyes subdomain example.com --save report.html         # HTML(alive 子域可点击)
python3 -m spyeyes subdomain example.com --save report.csv          # 7 列:主机名、活跃、IPv4、IPv6、CNAME、HTTP、标题(英文界面为英文)
python3 -m spyeyes subdomain example.com --save report.xmind        # 思维导图(alive/dead 两支)
python3 -m spyeyes subdomain example.com --save report.graph.html   # 关系图(域名 → 主机 → IP)
```

**已知限制**:
- 默认只能找到**曾经申请过 TLS 证书**或被三方平台索引过的子域(被动源的本质);`--bruteforce` 可额外猜常见前缀
- 内网 / 测试环境 / 未公开的子域抓不到(这是设计取舍,符合 SpyEyes 公开信息原则)
- HackerTarget 匿名每日 quota 约 50,大量调用会触发限速(其它源仍工作)

**安全声明**:本功能**默认纯被动** —— 只汇总**已经公开**的子域信息(CT 日志 / 被动 DNS / 网页归档),再对候选做常规 DNS 解析与 HTTP 探测,符合 SpyEyes "不绕过任何访问控制" 原则。**DNS 字典爆破是 opt-in**(`--bruteforce` / `SPYEYES_BRUTEFORCE=1`),开启后会额外发出数百次 DNS 查询(自定义大字典时更多)。HTTP probe 与正常浏览器访问无差。但 **仍建议** 仅对**自己拥有的资产** 或 **书面授权范围内** 的目标使用,开启字典爆破时尤其如此。

---

### ⑨ 域名邮箱枚举

**作用**:从一个域名挖出**所有公开可见的邮箱地址**(管理员、support、销售、技术联系人等),类 [theHarvester](https://github.com/laramies/theHarvester) + [Hunter.io](https://hunter.io) 的混合方案。

**操作示范**:

```
请选择功能 : 9
请输入要挖邮箱的目标域名(如 example.com): example.com

是否包含活跃子域名一起爬取?
   [ 1 ] 是(默认,更全面)  [ 2 ] 否(仅主域,更快)
  请选择 [1/2,默认 1] : 1

爬取深度?
   [ 1 ] 标准 200 页(默认,约 1 分钟)  [ 2 ] 深度 500 页(约 3-4 分钟)  [ 3 ] 极速 50 页(约 20 秒)
  请选择 [1/2/3,默认 1] : 1

从姓名生成模式邮箱?用逗号分隔多人(留空跳过): John Doe, Jane Smith

是否做 SMTP 验证(高调 — 仅对自己拥有的域使用)?
   [ 1 ] 是  [ 2 ] 否(默认)
  请选择 [1/2,默认 2] : 2
```

**输出示例**:

```
 ========== 域名邮箱枚举 ==========

 域名邮箱:python.org
 共找到 48 个邮箱 · 爬取 175 页
 网页爬取 42 · GitHub 7 · crt.sh 1 · Wayback Machine 1
 没查成的数据源:DuckDuckGo (被反爬验证拦截)
 页数预算已用完:另有 47 个子域未爬(调大 --max-pages 可纳入)

 ┌─ 在网页上找到 (42) ─
 [ + ] docs@python.org                 (网页爬取)  https://devguide.python.org/documentation/help-documenting/
 [ + ] webmaster@python.org            (网页爬取, Wayback Machine)  https://python.org/about/help/
 ...

 ┌─ 在公开数据源里找到 (6) ─
 [ + ] security-announce@python.org    (GitHub)
 ...
```

**过程**:查公开数据源、爬主站、找子域名三件事同时进行。子域名找到之后,挑最可能有邮箱的接着爬(先是 `lists`、`support`、`contact` 这类名字)。

**页数预算**:`--max-pages` 是**总**页数,默认 200。主站至少拿一半;其余分给子域名,每个至少 10 页,不够分的就不爬,并提示还剩多少个。调大 `--max-pages` 可以爬更多子域名。

**数据来源(6 个被动源并发 + 深度爬虫 + 可选项)**:

| 来源 | 提取的内容 | 默认开关 |
|---|---|---|
| **crt.sh CT 日志** | 证书 SAN/email 字段(管理员邮箱常出现) | ✓ |
| **WHOIS 联系人** | 注册联系人邮箱(`registrant.email` / `admin.email`) | ✓ |
| **Bing 搜索** | 搜索结果页中的邮箱(免费、无需 key) | ✓ |
| **DuckDuckGo 搜索** | 搜索结果页中的邮箱(免费、无需 key;经常弹出人机验证,这时会注明被拦截) | ✓ |
| **Wayback Machine** | 历史归档快照里的邮箱(能找到已下线的页面;大网站的存档太多,经常超时) | ✓ |
| **GitHub commits** | commit 作者邮箱(`SPYEYES_GITHUB_TOKEN` 可放宽限速) | ✓ |
| **深度爬取主域** | robots.txt + sitemap.xml + BFS 内部链接(默认总预算 200 页 / 深度 5) | ✓ `--no-crawl` 关 |
| **含 alive 子域** | 复用子域名枚举,只爬有 HTTP 响应的活跃子域 | ✓ `--no-include-subdomains` 关 |
| **模式生成** | 用户给姓名 → `firstname.lastname` / `f.lastname` / `fl` 等 ~10 变体 | opt-in `--guess` |
| **SMTP 验证** | HELO+MAIL+RCPT 探测候选邮箱真实性 | opt-in `--verify-smtp` |

**CLI 选项**:

| 选项 | 作用 |
|---|---|
| `--no-crawl` | 跳过深度爬取,仅 6 个被动源(最快) |
| `--no-include-subdomains` | 仅爬主域,不含 alive 子域(更快) |
| `--max-pages N` | 爬取**总**页数预算(默认 200,最大 2000),按爬取目标均分 |
| `--crawl-depth N` | BFS 深度(默认 5) |
| `--ignore-robots` | 忽略 robots.txt(用慎重) |
| `--guess "John Doe,Jane Smith"` | 用姓名生成 ~10 个模式邮箱 |
| `--verify-smtp` | SMTP 验证(**高调** — 仅对自己拥有/授权的域) |

**示例**:

```bash
python3 -m spyeyes domain-emails example.com               # 默认:被动 + 爬虫 + alive 子域
python3 -m spyeyes domain-emails example.com --no-crawl    # 仅 6 个被动源(最快)
python3 -m spyeyes domain-emails example.com --max-pages 500 --no-include-subdomains   # 主域深爬
python3 -m spyeyes domain-emails example.com --guess "John Doe,Jane Smith"
python3 -m spyeyes domain-emails example.com --verify-smtp # 高调,自己的域才用
python3 -m spyeyes domain-emails example.com --json | jq '.emails[]'

# 8 种报告全支持
python3 -m spyeyes domain-emails example.com --save report.html      # mailto: 链接可点
python3 -m spyeyes domain-emails example.com --save report.csv       # 4 列:邮箱地址、来源、首次出现页面、已验证
python3 -m spyeyes domain-emails example.com --save report.graph.html # 关系图
```

**已知限制**:

- 只能找到**已经公开出现**在网页/CT 日志/WHOIS 中的邮箱;深藏在登录页、PDF、内网的找不到
- 找到的是公开出现过的邮箱,**不是这个域名的全部邮箱**;没有公开过的邮箱任何工具都查不到
- 模式生成需要姓名输入(无人提供 = 跳过此阶段)
- SMTP 验证经常被大厂(Gmail/Outlook)拒绝 RCPT,准确率不稳定

**安全声明**:

- **默认行为合规**:被动 OSINT 源 + 礼貌爬虫(遵守 robots.txt,500ms 单域速率限制)
- **爬虫不出圈**:只抓目标域及其子域下的 URL(robots.txt 里声明的 sitemap 也一样),不会跟随外链去爬第三方站点
- **`--ignore-robots` / `--verify-smtp` 高风险**:仅对自己拥有或获得授权的域使用
- 爬虫与正常浏览器无异,但**仍建议**有授权
- SMTP 验证连接目标 MX 服务器,**强烈建议**仅自己域使用(否则可能被对方反爬墙记录)

---

### ⑩ Diff 模式 + 批量

#### Diff 模式 — OSINT 持续监控

**作用**:对比两次子域名扫描,找出**新增、消失、有变化**的子域名。适合定期看一个域名又上线了什么、换了哪台服务器。

**用法**:

```bash
# 第 1 次扫描,保存 JSON 快照
python3 -m spyeyes subdomain example.com --json > ~/snapshots/2026-05-09.json

# 几天后再扫,保存新快照
python3 -m spyeyes subdomain example.com --json > ~/snapshots/2026-05-13.json

# 对比
python3 -m spyeyes diff ~/snapshots/2026-05-09.json ~/snapshots/2026-05-13.json

# 导出 8 种格式之一
python3 -m spyeyes diff old.json new.json --save diff_report.html
python3 -m spyeyes diff old.json new.json --save diff_report.pdf
python3 -m spyeyes diff old.json new.json --json | jq '.added'
```

**输出示例**:

```
 子域名变化：python.org
 新增 3 个 · 消失 1 个 · 有变化 4 个 · 没变 218 个
 ⚠ 晚一次扫描时 HackerTarget 没有回答，有些「消失」的可能还在

 消失的子域名 (1)
   - old.python.org  192.0.2.7  HTTP 200

 有变化的子域名 (4)
   ~ api.wiki.python.org
       IPv4: 18.116.190.219 → 18.116.190.219, 3.12.64.200, 3.18.141.235
       HTTP 状态: 503 → 404
```

- 某次扫描有数据源没回答时会提醒:「消失」的子域名可能只是那次没查到
- 只接受子域名扫描的 JSON,拿别的报告来对比会报错(退出码 `2`)

**JSON 结构**:

```json
{
  "domain": "example.com",
  "added": [{...}, ...],          // 新增的 host 列表
  "removed": [{...}, ...],         // 消失的 host 列表
  "changed": [{                     // 同一 host 但属性变了
    "host": "api.example.com",
    "changes": {
      "a": {"before": ["1.2.3.4"], "after": ["5.6.7.8"]},
      "http_status": {"before": 200, "after": 401}
    },
    ...
  }],
  "_stats": {"added": 3, "removed": 1, "changed": 2, "unchanged": 156,
             "unanswered_old": [], "unanswered_new": ["hackertarget"]}
}
```

**对比字段**:`alive / a / aaaa / cname / http_status / title`,**列表顺序无关**(`['1.1.1.1', '2.2.2.2']` 与 `['2.2.2.2', '1.1.1.1']` 视为同一)。

#### 批量域名扫描

**作用**:一次扫描多个域,每个域写独立报告。运维 / 红队批量审计常用。

```bash
# 准备域名列表
cat > targets.txt <<EOF
# 注释行被忽略
example.com
example.org

akxan.com
EOF

# 跑批量
python3 -m spyeyes subdomain --batch targets.txt --batch-save-dir reports/ --alive-only

# 输出
# == 批量扫描 3 个域名 ==
# [1/3] 扫描 example.com  ...
# [2/3] 扫描 example.org  ...
# [3/3] 扫描 akxan.com  ...
# == 批量扫描完成 ==
#   ✓ example.com   total= 2000  alive=    0
#   ✓ example.org      total=   84  alive=   33
#   ✓ akxan.com     total=  XX   alive=    Y

# 每个域单独 HTML 报告
ls reports/
# subdomain_example.com.html  subdomain_example.org.html  subdomain_akxan.com.html
```

**特点**:
- 每行一个域名,`#` 注释 + 空行自动跳过
- `--batch-save-dir` 自动创建目录,每个域写 `subdomain_<domain>.<ext>`;扩展名取 `--save`(默认 `.html`)
- 批量模式下 `--save r.pdf` **只决定报告格式**,必须配合 `--batch-save-dir` 才会写文件(只给 `--save` 会打印警告)
- 任一域扫描失败,整体退出码为 `1`(全部成功才是 `0`)
- `--alive-only` 在 batch 下对每个域独立生效
- Ctrl+C 中断时显示"已完成 N/M",已跑的不丢
- `--workers` / `--timeout` / `--bruteforce` 等所有 flag 都对每个 domain 生效

**典型场景**:

```bash
# 监控公司全部子公司域名
spyeyes subdomain --batch company_domains.txt --batch-save-dir weekly/ \
                   --alive-only --bruteforce

# 红队批量审计客户授权范围
spyeyes subdomain --batch authorized_scope.txt --batch-save-dir audit/ \
                   --alive-only --no-js-extract

# 注:批量 + diff 可组合 — 用 `--save x.json --batch-save-dir snap_0509/` 跑批得到每域 JSON 快照,
#     几天后换个目录再跑一次,然后对每个域执行
#     `spyeyes diff snap_0509/subdomain_a.com.json snap_0513/subdomain_a.com.json`
```

---

### ⑪ 综合调查

**作用**:只输入一个域名,同时查注册信息、邮件服务器、子域名和域名邮箱,再顺着结果往下查:服务器的 IP 属于谁、邮箱用户名在哪些网站有账号。最后汇成一份报告。目前只支持**域名**。

**操作示范**(菜单 `[10]`):

```
请选择功能 : 10
请输入目标域名 : example.com

查到的 IP 和邮箱要不要继续往下查？
   [ 1 ] 要：IP 属于谁、邮箱用户名在哪些网站有账号（默认）
   [ 2 ] 不要，只查域名本身（更快）
  请选择 [1/2，默认 1] : 1
```

**过程**:

1. **第 1 步**:同时查注册信息、邮件服务器、子域名、域名邮箱(邮箱只爬主站,约 80 页)
2. **第 2 步**:查这些服务器的 IP 属于谁。最多查 20 个(`--max-pivot-ips`),承载子域名最多的优先
3. **第 3 步**:用邮箱 `@` 前面的名字到各网站找账号。最多查 15 个(`--max-pivot-emails`),只查像真人名字的:
   `info`、`support` 这类公用邮箱和 `python-dev`、`psf-donations` 这类邮件列表会跳过

- 名字太常见(两成以上的网站都有人用)时,只说明「太常见,看不出是不是同一个人」,不列出账号
- 某一项失败只影响它自己,其它照常进行;报告里会写明哪一项没查成
- 查询方向是单向的:查到的 IP 和用户名不会再反查域名,所以不会没完没了

**CLI 选项**:

| 选项 | 作用 |
|---|---|
| `--depth {0,1}` | `1` = 三步都做(默认),`0` = 只做第 1 步 |
| `--budget 秒` | 时间预算(默认 300);超出后第 2、3 步剩下的不再查(第 1 步总会跑完);`0` = 不限 |
| `--max-pivot-ips N` | 第 2 步最多查几个 IP(默认 20) |
| `--max-pivot-emails N` | 第 3 步最多查几个邮箱用户名(默认 15) |
| `--no-quick` | 第 3 步扫全部 2795 个平台,而不是 700 个知名平台(更全,更慢) |
| `--no-probe` | 不访问子域名的网页(更快) |

**示例**:

```bash
python3 -m spyeyes investigate example.com                            # 默认:三步都做
python3 -m spyeyes investigate example.com --depth 0                  # 只查域名本身
python3 -m spyeyes investigate example.com --budget 120 --max-pivot-emails 5
python3 -m spyeyes investigate example.com --json | jq '._stats'      # tasks / pivots / graph / _stats
python3 -m spyeyes investigate example.com --save dossier.html        # HTML 报告
python3 -m spyeyes investigate example.com --save dossier.graph.html  # 关系图
```

**报告**:每种格式内容都完整;`.graph.html` 画出关系图(域名 → 子域名 / 邮件服务器 / 邮箱 → IP / 账号);JSON 含全部原始数据(`tasks` / `pivots` / `graph` / `_stats`)。

**安全声明**:综合调查只是把上面几个功能串起来,默认不做字典爆破(除非设置了 `SPYEYES_BRUTEFORCE=1`)、不做 SMTP 验证;但它会访问目标域名的网页,并用邮箱用户名到各网站查账号 —— **请仅对自己拥有或获得书面授权的目标使用**。

---

### ⑫ 一键升级 + 版本检查

#### 启动版本检查

- 每次运行时在**后台线程**查询 GitHub Releases 最新版本,结果缓存 24 小时(`~/.spyeyes/.update_check.json`),不拖慢启动
- 有新版时在 **stderr** 打一行提示(不会污染 `--json` 管道输出);离线 / API 失败完全静默
- 关闭:加 `--no-update-check`,或设置 `SPYEYES_NO_UPDATE_CHECK=1`

#### 三个升级入口

| 入口 | 行为 |
|---|---|
| **菜单启动提示** | 进交互菜单时,若缓存发现新版且在 TTY 中,先问 `🆕 新版本 vX 可用 (当前 vY)。现在升级? [Y/n]`;选 N 直接进菜单(下次启动仍会提示) |
| **菜单 `[12]`** | 强制刷新(绕过 24h 缓存)→ 显示版本对比 + 更新说明链接 → 问 `[Y/n]` → 升级 |
| **CLI `spyeyes upgrade`** | 同上;`--yes` / `-y` 跳过确认,`--check` 只查不升 |

#### 按安装方式自适应

| 安装方式 | 升级动作 |
|---|---|
| `pip install git+https://…` | 自动执行 `python -m pip install --upgrade --no-input git+https://github.com/Akxan/SpyEyes.git@<release-tag>`(钉到提示里宣布的那个 tag) |
| `pipx install …` | 自动执行 `pipx upgrade spyeyes`;PATH 里找不到 `pipx` 时改为显示等价的 pip 命令并以退出码 1 结束 |
| 源码(git clone / `pip install -e .`) | **不自动执行**,只提示 `git pull && pip install -e .`(避免和本地改动冲突) |
| 装在 Homebrew / 系统 Python 里(PEP 668「外部管理环境」) | pip 默认拒绝安装。SpyEyes 会说明情况、推荐改用 pipx,并**单独问一次** `[y/N]`(默认否);同意后才带 `--break-system-packages` 原地升级。脚本里用 `spyeyes upgrade --yes --break-system-packages` |
| `pip install --user` 装在用户目录 | 自动加 `--user`,保证新版不会被用户目录里的旧副本遮住 |

> 💡 **推荐用 pipx 安装**(独立虚拟环境,不碰系统 Python,升级最省心)。从 Homebrew / 系统 Python 迁移:
> ```bash
> python3 -m pip uninstall -y --break-system-packages spyeyes   # 用当初安装 spyeyes 的那个 python
> brew install pipx && pipx ensurepath                           # Debian/Ubuntu: sudo apt install pipx
> pipx install git+https://github.com/Akxan/SpyEyes.git
> ```

- 升级成功后进程以退出码 0 结束,并提示**重新启动 spyeyes**(当前进程里加载的还是旧代码)
- 用户数据 `~/.spyeyes/`(语言、历史、API key)保持不动
- `spyeyes upgrade` 是显式请求,即使设置了 `SPYEYES_NO_UPDATE_CHECK=1` 也会去查

**用法**:

```bash
spyeyes upgrade --check            # 只查版本,不安装
spyeyes upgrade                    # 查 → 问 [Y/n] → 升级
spyeyes upgrade --yes              # 不问,直接升级(脚本 / 无 TTY 场景必须加)
spyeyes upgrade --lang en --no-color   # 通用选项同样可用
spyeyes upgrade --yes --break-system-packages   # Homebrew / 系统 Python 里原地升级(显式同意绕过 PEP 668)
```

**`upgrade` 退出码**:

| 退出码 | 含义 |
|---|---|
| `0` | 升级成功 / 已是最新 / 用户取消 / `--check` / 源码安装(只提示命令) |
| `1` | 网络错误(连不上 GitHub Releases)或 pipx 缺失 |
| `2` | 无 TTY 又没加 `--yes`;或 PEP 668 环境下无 TTY 又没加 `--break-system-packages` |
| `130` | Ctrl-C |
| 其它 | 透传 pip / pipx 的退出码 |

---

## 命令行模式（脚本调用）

除了交互菜单，工具还支持**命令行参数模式**，方便集成到脚本里。

### 基本用法

```bash
# 直接查询（输出彩色文本）
python3 -m spyeyes ip 8.8.8.8
python3 -m spyeyes myip
python3 -m spyeyes phone +8613800138000
python3 -m spyeyes user torvalds
python3 -m spyeyes whois example.com
python3 -m spyeyes mx gmail.com
python3 -m spyeyes email someone@gmail.com
python3 -m spyeyes subdomain example.com
python3 -m spyeyes domain-emails example.com
python3 -m spyeyes investigate example.com
python3 -m spyeyes diff old.json new.json
python3 -m spyeyes history
python3 -m spyeyes upgrade --check
```

全部 14 个子命令：`ip` · `myip` · `phone` · `user` · `permute` · `whois` · `mx` · `email` · `subdomain` · `domain-emails` · `history` · `diff` · `investigate` · `upgrade`。`whois` / `mx` 可一次传多个域名批量查询。

### 通用选项（在 subcommand 前后均可）

| 选项 | 作用 |
|---|---|
| `--json` | 输出 JSON 而非美化文本，方便管道处理 |
| `--save DIR/` | 把结果保存为 `DIR/<功能>_<时间戳>.json`（目录形式固定 JSON） |
| `--save FILE` | 按后缀选报告格式：`.json` `.md` `.html` `.pdf` `.txt` `.csv` `.xmind` `.graph.html`（见下文 8 种报告格式） |
| `--no-color` | 禁用彩色输出（也支持 [`NO_COLOR`](https://no-color.org/) 环境变量；非 TTY 自动关闭颜色） |
| `--lang zh\|en` | 强制语言（覆盖配置文件 + 环境变量，不写入配置）|
| `--no-update-check` | 本次运行跳过 GitHub 版本检查（等价 `SPYEYES_NO_UPDATE_CHECK=1`） |
| `--version` | 显示版本号 |

### user 子命令专属选项

| 选项 | 作用 |
|---|---|
| `--workers N` | 并发线程数，默认 150，范围 1-200 |
| `--timeout T` | 单平台 HTTP 超时秒数，默认 5 |
| `--all` | 显示所有平台（含未命中），默认仅显示命中 |
| `--quick` | 只扫 700 个知名平台，约 10 秒 |
| `--category CAT,CAT,...` | 只扫指定类别：`code` / `social` / `chinese` / `spanish` / `forum` / 等 |
| `--recursive` | 递归扫描：从命中页面提取关联用户名继续扫 |
| `--depth N` | 递归深度（0-2，默认 2，仅与 `--recursive` 配合） |

> 递归扫描时如果初始用户名本身不合法（空、超过 64 字符等），会直接报错并以退出码 `1` 结束。

```bash
python3 -m spyeyes user torvalds --workers 50 --all
python3 -m spyeyes user torvalds --recursive --depth 2     # 递归找关联账号
python3 -m spyeyes user torvalds --category code,social    # 只扫代码与社交
```

### 用户名变形（permute 子命令 / 菜单 [4]→2/3）

从一个姓名推测可能的用户名，**最可能的排在前面**：

```bash
spyeyes permute "John Doe"                     # 只列出变形
# → johndoe、john.doe、john_doe、jdoe、john-doe …
spyeyes permute "John Doe" --scan --quick      # 扫描最可能的 10 个
spyeyes permute "John Doe" --scan --limit 30   # 多扫一些（1-200）
spyeyes permute "John Doe" --method all        # 另外加上 _johndoe、johndoe_ 这类写法
spyeyes permute "John Doe" --json | jq -r '.permutations[]'
```

**规则**：
- 顺序：完整姓名连写在前，首字母加姓次之，单个词和首字母缩写排最后
- 带重音的名字先给出去掉重音的写法（María → maria），因为多数网站的用户名只收英文字母
- 中文姓名（`"张 三"`）也可以用，片段之间用空格隔开
- 最多 4 个片段、200 个变形

**扫描**：默认只扫最可能的 10 个。三个词的名字有一百多个变形，全部扫完要二十多分钟。扫描后会列出每个变形命中了几个平台；太常见的名字会注明「多半是不同的人」。

菜单 `[4]` 里选 `2`（变形后扫描）或 `3`（只列出变形）也是同样的功能。

---

### 8 种报告格式

按 `--save <文件>` 后缀自动分发，所有格式都跟随当前 UI 语言（中/英）：

| 格式 | 后缀 | 实现 / 依赖 | 适用场景 |
|---|---|---|---|
| **JSON** | `.json` | stdlib | 管道处理、脚本 |
| **Markdown** | `.md` | stdlib（含注入转义） | GitHub Issue / 笔记 |
| **HTML** | `.html` | stdlib,单个独立文件,不联网 | 浏览器里搜索、筛选、排序;邮件附件;手机查看 |
| **PDF** | `.pdf` | reportlab（可选 `[pdf]`），嵌入系统中文字体 | 正式报告、存档 |
| **TXT** | `.txt` | stdlib，100 列宽，中英文对齐 | 复制粘贴到工单 / 聊天 / 邮件 |
| **CSV** | `.csv` | csv stdlib + 公式注入防护（UTF-8 BOM，Excel 直接打开中文不乱码） | Excel / Sheets / pandas |
| **XMind** | `.xmind` | zipfile + xml stdlib | 思维导图（XMind 8 兼容） |
| **Graph** | `.graph.html` | stdlib,静态 SVG(断网可看) | 看谁和谁有关联，可点击跳转 |

**安装可选 PDF 依赖**：

```bash
pip install reportlab       # 仅 PDF 需要；其它 7 种零依赖。没装时 spyeyes 会显示适合你这台机器的安装命令
pip install -e ".[pdf]"     # 源码目录内的等价写法（项目尚未发布到 PyPI，暂不能 pip install "spyeyes[pdf]"）
```

**示例**：

```bash
python3 -m spyeyes user torvalds --save investigation.pdf
python3 -m spyeyes user torvalds --save investigation.html
python3 -m spyeyes user torvalds --save investigation.xmind
python3 -m spyeyes user torvalds --save investigation.graph.html  # 关系图
python3 -m spyeyes ip 8.8.8.8 --save ip_report.html --lang en
python3 -m spyeyes whois example.com --save whois.csv
```

**八种格式的内容是一样的**，只是排版不同。没查成的数据源、被截断的结果、没有回答的平台，每一种都会写明。

**报告文字跟随界面语言**，包括 CSV 的表头。CSV 的行这样安排：

| 命令 | 一行是什么 |
|---|---|
| `user` | 一个平台（用户名、分类、平台、主页地址、状态） |
| `subdomain` | 一个子域名（主机名、活跃、IPv4、IPv6、CNAME、HTTP、标题） |
| `domain-emails` | 一个邮箱（邮箱地址、来源、首次出现页面、已验证） |
| `whois` / `mx` 批量查询 | 一个域名 |
| `history` | 一次查询（时间、命令、查询内容、结果） |
| 其它 | 一个字段（章节、条目、字段、值） |

写脚本请读 JSON：它的字段名不随语言和版式变化。

可以先看看[用英文界面生成的示例文件](https://github.com/Akxan/SpyEyes/tree/main/docs/examples)。

**所有用户输入字段都做 escape 防注入**：
- HTML/Graph：`& < > " '` HTML escape
- CSV：单元格首字符为 `= + - @ \t \r` 时前置 `'` 防 Excel/Sheets 公式执行
- HTML/Graph：内容安全策略(CSP)只允许页面自带的脚本运行；只有 `http(s)` 和 `mailto` 地址会做成链接
- Markdown：`| \r \n` 单行化 + `` ` `` 转义防 backtick 跳出 inline code

**`--save DIR/`（目录形式）固定输出 JSON** —— 自动生成 `<prefix>_<时间戳>.json` 文件名。要选具体格式必须给文件名（含后缀）。

### HTML 报告怎么用

- **搜索**:左侧输入框按名称、IP、状态码、标题过滤,多个词用空格隔开;目录上的数字会变成「符合 / 总数」。
- **按状态筛选**:子域名报告顶部的横条按「可访问 / 跳转 / 拒绝访问 / 服务器错误 / 没有网页」分段,点一段只看这一类,再点一次恢复。
- **排序**:点表头;IP 按数值排。
- **复制**:表格右上角的按钮复制整列(主机名、邮箱或主页地址),只复制当前筛选出来的。
- **关系图**(`.graph.html`):鼠标指向某个节点,高亮它的上下游;输入框可以查找。每列最多画 400 个,超出时会写明数量。

报告是单个文件,不加载任何外部资源,断网可看,可以直接打印。

### 交互式连续保存

进入"保存报告 → 是"后会弹出 1-8 数字格式选择菜单。默认目录按 v1.8.0 智能路由：**源码运行 → `<项目根>/Downloads/`**，**pip / pipx 安装 → `~/Downloads/spyeyes/`**，设置 `SPYEYES_REPORTS_DIR=path` 则始终用它。保存后追问"继续保存其它格式？"，可在一次会话中同时输出 HTML + PDF + XMind 等多种格式：

```
请选择报告格式:
  [ 1 ] JSON               (.json)
  [ 2 ] Markdown           (.md)
  [ 3 ] HTML               (.html)
  [ 4 ] PDF                (.pdf, 需 reportlab)
  [ 5 ] 纯文本             (.txt)
  [ 6 ] CSV                (.csv)
  [ 7 ] XMind 8 思维导图   (.xmind)
  [ 8 ] 关系图             (.graph.html，浏览器打开，看谁和谁有关联)
请选择 [1-8，默认 1] : 3

文件名 [默认 /path/to/SpyEyes/Downloads/username_torvalds_20260502-061500.html]:

继续保存其它格式？
  [ 1 ] 是   [ 2 ] 否（默认）
请选择 [1/2，默认 2] : 1
（再次弹出 1-8 菜单 ...）
```

### 示例：与 jq 联动

```bash
# 查 IP 国家
python3 -m spyeyes ip 8.8.8.8 --json | jq -r '.country'

# 查电话号码归属
python3 -m spyeyes phone +8613800138000 --json | jq -r '.location'

# 批量查 IP
for ip in 8.8.8.8 1.1.1.1 9.9.9.9; do
  python3 -m spyeyes ip "$ip" --json | jq -r '.ip + " -> " + .country'
done
```

### 示例：批量保存

```bash
mkdir results
python3 -m spyeyes user torvalds --save results
python3 -m spyeyes mx gmail.com --save results
ls results/
# username_torvalds_20260429-123456.json
# mx_gmail.com_20260429-123457.json
```

### 帮助命令

```bash
python3 -m spyeyes -h         # 总览
python3 -m spyeyes ip -h      # 查看 ip 子命令的所有参数
python3 -m spyeyes investigate -h
```

### 退出码（脚本编程友好）

| 退出码 | 含义 |
|---|---|
| `0` | 成功 |
| `1` | 查询失败（如 API 报错、域名不存在）；批量 `whois` / `mx`（多个域名）或 `subdomain --batch` 中**任一项失败**也返回 `1` |
| `2` | 参数 / 用法错误（如 `diff` 读不到 JSON 文件） |

`upgrade` 有自己的退出码约定（无 TTY 未加 `--yes` → `2`，Ctrl-C → `130` 等），见 [⑫ 一键升级](#-一键升级--版本检查)。

### 查询历史（history 子命令）

每次查询只记录**时间、命令、查询内容和一句话结果**，不存完整结果，文件是 `~/.spyeyes/history.jsonl`：

```bash
python3 -m spyeyes history                     # 最近 20 条
python3 -m spyeyes history --limit 50          # 最多 200
python3 -m spyeyes history --search torvalds   # 按查询内容过滤
SPYEYES_NO_HISTORY=1 python3 -m spyeyes ...    # 本次不记录（也可写进 ~/.spyeyes/env）
```

---

## 常见问题排查

### Q1: macOS 跑 `pip3 install` 提示 `error: externally-managed-environment`

**原因**：Homebrew 的 Python 启用了 PEP 668 保护。
**解决**：用虚拟环境，参考 [macOS 安装](#macos-安装) 第 3-4 步。

---

### Q2: 提示 `command not found: lcd`

**原因**：你不小心把 `cd` 输成了 `lcd`。
**解决**：复制粘贴时检查首字母，正确命令是 `cd 路径`。

---

### Q3: 提示 `No module named spyeyes`

**原因**：当前目录不在 SpyEyes 项目里，或没装好依赖。
**解决**：先 `cd /path/to/SpyEyes` + `source .venv/bin/activate`，再运行 `python3 -m spyeyes`。
或者 `pip install .` 后任意目录直接 `spyeyes ...`。

---

### Q4: 为什么有些平台显示「没有回答」？

**原因**：网站拦截了自动请求、限制了频率，或者要登录才能看。这时程序不知道有没有这个用户，所以不会说「未找到」。Instagram、LinkedIn、TikTok 一直是这样；用 VPN 或机房 IP 上网时，被拦的网站会更多。
**解决**：
- 知名平台会列出链接，点开自己看一眼
- 换一个网络（例如家庭宽带）再试
- 想看每个平台的结论，加 `--all`

---

### Q5: 终端中文显示成乱码

**原因**：终端字符编码不是 UTF-8。
**解决**：
- macOS / Linux：`export LANG=zh_CN.UTF-8`
- Windows PowerShell：`chcp 65001`
- 或者直接用英文 UI：`python3 -m spyeyes --lang en`

---

### Q6: 想退出工具但 `0` 之后没反应

**原因**：选项 0 的 `exit` 是 Python 的 `exit` 函数，正常情况下会立即退出。
**解决**：直接按 `Ctrl + C` 强制退出。

---

### Q7: 想换语言怎么办？

**菜单方式**：在主菜单选 `[ 11 ] 切换语言 / Language`，立即生效并保存到 `~/.spyeyes/config.json`。

**CLI 方式**：每次加 `--lang en` 或 `--lang zh`（覆盖一次，不写入配置）。

**重置语言选择**：删除 `~/.spyeyes/config.json`，下次启动会重新弹出语言选择器。

---

### Q8: 平台数据库怎么更新？

```bash
python3 tools/build_platforms.py
```

会从 Maigret、Sherlock、WhatsMyName 三个上游仓库拉取最新数据，过滤、去重、分类后覆盖 `spyeyes/data/platforms.json`。之后可以用 `tools/verify_platforms.py` 拿真实账号和乱码账号实测规则。普通用户不需要自己跑：升级 SpyEyes 就会带上新的平台库。

---

### Q9: 怎么升级 SpyEyes？

- 源码安装（git clone）：`git pull && pip install -r requirements.txt`（装过 `pip install -e .` 的话再跑一次 `pip install -e .`）
- pip / pipx 安装：`spyeyes upgrade`，或在菜单选 `[ 12 ]`

详见 [⑫ 一键升级](#-一键升级--版本检查)。

---

### Q10: 颜色看着累 / 不想要颜色 / 想在脚本里用

- **默认配色**(v1.8.5 起):正文用终端自己的文字颜色,编号和标签加粗,颜色只用在标题(青)、警告(黄)、错误(红)等少量地方,且都是普通亮度,深色 / 浅色背景都清晰,不刺眼
- **想要旧版亮绿风格**:设 `SPYEYES_THEME=classic`(可写进 `~/.spyeyes/env`)
- **完全不要颜色**:加 `--no-color`,或设置环境变量 `NO_COLOR=1`

输出不是终端(管道 / 重定向)时会自动关闭颜色,进度信息写 stderr 且只在 TTY 时显示,`--json` 输出可以直接接 `jq`。

---

## 已知限制

1. **用户名扫描**：约四分之一的平台（729 个）规则没能实测出结论，只用来找账号，不用来断言「没有这个用户」；需要登录的平台无法判断
2. **子域名和邮箱**：只能找到公开出现过的，没有工具能找全
3. **Wayback Machine** 对大网站经常超时；**DuckDuckGo** 经常弹出人机验证。没查成时会写明
4. **WHOIS**：没有 RDAP 的后缀（如 `.cn`）要走 43 端口，较慢，有的网络还会拦掉；负责人信息多半被隐私保护隐藏
5. **代理**：没有单独的代理选项，使用系统代理、`HTTP_PROXY` / `HTTPS_PROXY` 环境变量或代理软件的 TUN 模式
6. **真实 IP**：VPN 装在路由器上时识别不出来
7. **地名**：国家名会译成中文，地区和城市名沿用数据源的英文

---

## 法律与道德提醒

SpyEyes 收集的均为**公开信息**，但请牢记：

- ❌ **不要**用本工具骚扰、跟踪或人肉搜索任何人
- ❌ **不要**把查询到的他人个人信息公开发布或商用
- ❌ **不要**对未授权的网络资产进行扫描
- ✅ 仅对**自己拥有**的资产、**自己授权**的目标，或**完全公开**的信息（如自查）使用
- ✅ 在企业/红队场景使用时，**必须**有书面授权

不同司法管辖区的相关法律：
- 中国：《个人信息保护法》《网络安全法》《数据安全法》
- 欧盟：GDPR
- 美国：CFAA（计算机欺诈与滥用法）

**违规使用工具产生的一切法律后果由使用者自行承担**。

---

## 项目地址

- 仓库：https://github.com/Akxan/SpyEyes
- 作者：[Akxan](https://github.com/Akxan)

如需提交问题或贡献代码，请前往上游 GitHub 仓库。
