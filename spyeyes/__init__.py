#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SpyEyes —— All-in-One OSINT Toolkit (Bilingual: zh / en)

  支持: IP / 本机 IP / 电话 / 用户名 (2795 平台) / WHOIS / MX / 邮箱
        + 用户名变形 / 递归扫描 / 8 种报告格式（v1.2.0：HTML / PDF / XMind / Graph 等，全部 i18n）
  Features: IP / MyIP / Phone / Username (2795 platforms) / WHOIS / MX / Email
        + Permutations / Recursive scan / 8 report formats (v1.2.0: HTML / PDF / XMind / Graph, all i18n)

  https://github.com/Akxan/SpyEyes

Copyright 2026 Akxan
Licensed under the Apache License, Version 2.0
"""

import argparse
import base64
import csv as _csv
import datetime
import hashlib
import html as _html
import importlib.util
import io as _io
import ipaddress
import itertools
import json
import os
import re
import secrets
import shutil
import site
import socket
import struct
# subprocess 仅用于调用 subfinder / pip / pipx / 系统自带的路由表命令:参数均为列表 + shell=False
import subprocess
import sys
import sysconfig
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
import uuid as _uuid
import zipfile as _zipfile
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, as_completed, wait
from typing import Any, Callable, NamedTuple, Optional, Union

import phonenumbers
import requests
import urllib3
from phonenumbers.phonenumberutil import NumberParseException

try:
    import dns.message  # type: ignore
    import dns.resolver  # type: ignore
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import whois  # type: ignore
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

# v1.1.0: PDF 输出（可选 extras 依赖 spyeyes[pdf] = reportlab）
# 这里只探测是否安装;真正的 import 推迟到第一次生成 PDF(_import_reportlab)——
# reportlab 导入要 ~40 ms,而绝大多数命令根本不出 PDF
HAS_REPORTLAB = importlib.util.find_spec('reportlab') is not None
_rl_colors: Any = None
_rl_a4: Any = None
_rl_styles: Any = None
_rl_hr: Any = None
_rl_paragraph: Any = None
_rl_doc: Any = None
_rl_spacer: Any = None
_rl_table: Any = None
_rl_table_style: Any = None
_rl_cond_break: Any = None


# 语义化版本号 —— 同步更新 docs/CHANGELOG.md 与 git tag
__version__ = '1.9.0'


# ====================================================================
# CONFIG —— 用户偏好持久化（语言等）
# ====================================================================
CONFIG_DIR = os.path.expanduser('~/.spyeyes')
CONFIG_FILE = os.path.join(CONFIG_DIR, 'config.json')
HISTORY_FILE = os.path.join(CONFIG_DIR, 'history.jsonl')
ENV_FILE = os.path.join(CONFIG_DIR, 'env')   # v1.6.8:KEY=VALUE 格式 API key 配置


def _load_env_file() -> int:
    """v1.6.8:从 ~/.spyeyes/env 读 KEY=VALUE 格式 API key 配置。

    设计原因(替代 LaunchAgent 方案):
    - LaunchAgent 在 macOS Sequoia 显示"未签名开发者"警告 + 污染登录项
    - 跨平台不一致(Windows / Linux 没有 LaunchAgent)
    - 改 key 要重启
    - 现在改成读项目控制的简单文件,跨平台一致 + 不污染系统

    格式:
      KEY=VALUE          # 简单赋值
      KEY="VALUE"        # 带引号(支持空格 / 特殊字符)
      KEY='VALUE'        # 单引号
      # 注释行,空行                  也支持

    优先级:已存在的 os.environ 优先(用户显式 export 的不被覆盖),
    文件里的值仅填补缺失的。

    返回:成功读取的 KEY 数(供测试 / 启动 log)。"""
    if not os.path.isfile(ENV_FILE):
        return 0
    loaded = 0
    try:
        with open(ENV_FILE, encoding='utf-8') as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    continue
                key, _, value = line.partition('=')
                key = key.strip()
                value = value.strip()
                # 剥可选引号
                if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
                    value = value[1:-1]
                if not key:
                    continue
                # 已存在的不覆盖(用户 shell export 优先)
                if key in os.environ:
                    continue
                os.environ[key] = value
                loaded += 1
    except OSError:
        pass
    return loaded


# 模块加载时自动读 env 文件(早于任何 _src_* 调用 os.environ.get)
_load_env_file()


def append_history(command: str, query: str, summary: dict) -> None:
    """追加查询记录到 history.jsonl。仅记录元数据（时间/命令/查询/摘要），
    不存完整结果，保护隐私 + 控制文件大小。
    时间戳含时区（OSINT 跨时区分析需要 TZ 信息才能复现）。

    隐私选项：设 SPYEYES_NO_HISTORY=1 完全禁用历史记录（敏感场景如取证调查）。
    """
    if os.environ.get('SPYEYES_NO_HISTORY', '').strip() in ('1', 'true', 'yes'):
        return
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        entry = {
            'ts': time.strftime('%Y-%m-%dT%H:%M:%S%z') or time.strftime('%Y-%m-%dT%H:%M:%S'),
            'cmd': command,
            'query': query,
            **summary,
        }
        with open(HISTORY_FILE, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry, ensure_ascii=False) + '\n')
    except OSError:
        pass


def read_history(limit: int = 50, search: Optional[str] = None) -> list:
    """读取最近的查询历史。
    - limit: 最近 N 条（必须 >= 1，否则返回空列表 —— 与 CLI argparse 校验一致）
    - search: 按 query 子串过滤
    """
    if not os.path.exists(HISTORY_FILE):
        return []
    entries: list = []
    try:
        # errors='replace' 防外部进程写入了非 UTF-8 字节让整个 read 挂掉
        with open(HISTORY_FILE, encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # 合法 JSON 但不是对象(`123` / `"x"` / `[]`)的行同样丢弃 —— 下游都按 dict 用
                if isinstance(entry, dict):
                    entries.append(entry)
    except (OSError, UnicodeDecodeError):
        return []
    if search:
        s = search.lower()
        # `or ''` 防 entry 字段值为 None（手工编辑 / 第三方写入 / 老版本数据）
        entries = [e for e in entries if s in (e.get('query') or '').lower()
                   or s in (e.get('cmd') or '').lower()]
    # limit <= 0 返回空（与 argparse 校验一致；之前 entries[-0:] 全返回反直觉）
    if limit <= 0:
        return []
    return entries[-limit:]


def load_config() -> dict:
    try:
        with open(CONFIG_FILE, encoding='utf-8') as f:
            cfg = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeDecodeError):
        return {}
    # 合法 JSON 但不是对象(`[]` / `null` / `"zh"`),或 lang 不是字符串:调用方都按
    # `cfg.get('lang') in TRANSLATIONS` 用,不拦住的话每个子命令一启动就崩
    if not isinstance(cfg, dict):
        return {}
    if not isinstance(cfg.get('lang'), str):
        cfg.pop('lang', None)
    return cfg


def save_config(cfg: dict) -> None:
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


# ====================================================================
# UPDATE CHECK —— 启动时静默检查 GitHub Release 新版本
# ====================================================================
# 设计要点(参考 yt-dlp / gh CLI 等成熟实践):
# - 完全异步,不阻塞主流程(后台 daemon 线程)
# - 24h 缓存,避免每次启动都打 GitHub API
# - 完整离线降级(无网/超时/解析错误一律静默)
# - 可禁用:SPYEYES_NO_UPDATE_CHECK=1 / --no-update-check
# - 通知输出到 stderr,不污染 --json 管道(jq 等下游工具不受影响)

UPDATE_CACHE_FILE = os.path.join(CONFIG_DIR, '.update_check.json')
UPDATE_CHECK_URL = 'https://api.github.com/repos/Akxan/SpyEyes/releases/latest'
UPDATE_RELEASES_URL_TEMPLATE = 'https://github.com/Akxan/SpyEyes/releases/tag/{tag}'
UPDATE_CACHE_TTL = 24 * 3600   # 24h
UPDATE_CHECK_TIMEOUT = 3.0     # 3s 网络超时


def _normalize_version(s: str) -> tuple:
    """'v1.7.0' / '1.7.0' / 'v1.7.0-rc1' → (1, 7, 0)。无法解析返回 ()。"""
    raw = (s or '').strip().lstrip('vV').split('-')[0].split('+')[0]
    if not raw:
        return ()
    parts = raw.split('.')
    out: list = []
    for p in parts:
        try:
            out.append(int(p))
        except ValueError:
            return ()
    return tuple(out)


def _is_newer(remote: str, local: str) -> bool:
    """语义化比较:remote > local → True。任一无法解析 → False(保守不打扰)。"""
    r = _normalize_version(remote)
    lo = _normalize_version(local)
    if not r or not lo:
        return False
    return r > lo


def _read_update_cache() -> Optional[dict]:
    """读 ~/.spyeyes/.update_check.json。任何失败返回 None。"""
    try:
        with open(UPDATE_CACHE_FILE, encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _write_json_atomic(path: str, data: Any) -> None:
    """原子写(tmp + os.replace):后台 daemon 线程可能在进程退出时被中途杀掉,
    直接覆盖写会留下半截 JSON(读取侧虽容错,但会丢掉有效缓存)。写不进去就算了 —— 都只是缓存。"""
    tmp = f'{path}.{os.getpid()}.tmp'
    try:
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _write_update_cache(data: dict) -> None:
    _write_json_atomic(UPDATE_CACHE_FILE, data)


def _fetch_latest_version_from_github() -> Optional[str]:
    """同步 HTTP 调用,3s 超时,完全静默(任何错误返回 None)。

    用 requests.get 而不是 safe_get:此函数在模块早期路径(main 启动时)运行,
    不希望依赖 _get_session() 的 thread-local 初始化。"""
    try:
        resp = requests.get(
            UPDATE_CHECK_URL,
            headers={
                'User-Agent': f'spyeyes/{__version__}',
                'Accept': 'application/vnd.github+json',
            },
            timeout=UPDATE_CHECK_TIMEOUT,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        tag = data.get('tag_name') if isinstance(data, dict) else None
        return tag if isinstance(tag, str) and tag.strip() else None
    except (requests.RequestException, ValueError, OSError):
        return None


def _is_update_check_disabled() -> bool:
    return os.environ.get('SPYEYES_NO_UPDATE_CHECK', '').strip().lower() in ('1', 'true', 'yes')


def get_cached_update_info(force: bool = False) -> Optional[dict]:
    """同步读缓存,立即返回。
    返回 {latest, current, url} 表示有新版本; None 表示无更新 / 无缓存 / 已禁用。

    force=True (v1.8.2): 绕过 SPYEYES_NO_UPDATE_CHECK env var。用于 run_upgrade
    这种 explicit user-triggered 场景 — 用户敲了 `spyeyes upgrade`,就是 explicit
    consent 要检查,不能被 env var 静默抑制。
    """
    if not force and _is_update_check_disabled():
        return None
    cache = _read_update_cache()
    if not cache:
        return None
    latest = cache.get('latest')
    if not isinstance(latest, str) or not _is_newer(latest, __version__):
        return None
    return {
        'latest': latest,
        'current': __version__,
        'url': cache.get('url') or UPDATE_RELEASES_URL_TEMPLATE.format(tag=latest),
    }


# v1.8.2 private alias used by run_upgrade (and tests)
_get_cached_update_info = get_cached_update_info


def refresh_update_cache_sync(force: bool = False) -> bool:
    """同步刷新缓存(实查 GitHub)。供后台线程或测试调用。

    返回 True 表示成功 fetch 到 tag,False 表示失败 (env disabled / 网络错 / API 错)。
    v1.8.2 加 force 参数: True 时绕过 SPYEYES_NO_UPDATE_CHECK env var。
    v1.8.2 post-release fix: fetch 失败时**不覆盖旧 cache**,保留之前的 valid
    版本信息(防止一次网络抖动消除掉用户原本能看到的"有新版"提示)。
    """
    if not force and _is_update_check_disabled():
        return False
    tag = _fetch_latest_version_from_github()
    if tag is None:
        # fetch 失败 — 保留旧 cache,不写入 latest=None 覆盖
        return False
    payload = {
        'checked_at': time.time(),
        'latest': tag,
        'url': UPDATE_RELEASES_URL_TEMPLATE.format(tag=tag),
    }
    _write_update_cache(payload)
    return True


def _start_background_update_check() -> None:
    """启动后台 daemon 线程刷新缓存。
    24h 内已查过则跳过(避免每次启动都打 GitHub API)。"""
    if _is_update_check_disabled():
        return
    cache = _read_update_cache()
    if cache:
        ts = cache.get('checked_at', 0)
        if isinstance(ts, (int, float)) and (time.time() - ts) < UPDATE_CACHE_TTL:
            return   # 缓存还新,不查
    th = threading.Thread(target=refresh_update_cache_sync,
                          daemon=True, name='spyeyes-update-check')
    th.start()


def print_update_notice(info: dict) -> None:
    """启动时打印一行升级提示到 stderr(不污染 --json 管道)。
    所有 i18n 调用前 _lang 必须已设定。"""
    try:
        msg_avail = t('update.available', latest=info['latest'], current=info['current'])
        # 打包安装(pip/pipx)用户指向 `spyeyes upgrade`:它会按安装方式 / PEP 668 自动选对命令。
        # 之前直接给裸 `pip install --upgrade`,在 Homebrew 等 PEP 668 环境下照抄必然失败。
        # 源码用户走 git pull。
        msg_howto = t('update.howto_packaged' if _is_packaged_install() else 'update.howto')
        msg_notes = t('update.release_notes', url=info.get('url') or '')
        msg_hint = t('update.disable_hint')
        sys.stderr.write(
            f"\n{Color.Ye}🆕 {msg_avail}{Color.Reset}\n"
            f"   {Color.Cy}{msg_howto}{Color.Reset}\n"
            f"   {Color.Gr}{msg_notes}{Color.Reset}\n"
            f"   {Color.Bl}{msg_hint}{Color.Reset}\n\n"
        )
    except (OSError, UnicodeEncodeError):
        pass


# ====================================================================
# I18N —— 中英文双语翻译系统
# ====================================================================
TRANSLATIONS: dict = {
    'en': {
        # Menu
        'menu.ip_track':        'IP Tracker',
        'menu.my_ip':           'My Public IP',
        'menu.phone':           'Phone Number Tracker',
        'menu.username':        'Username Scanner',
        'menu.whois':           'Domain WHOIS Lookup',
        'menu.mx':              'Domain MX Records',
        'menu.email':           'Email Validator',
        'menu.subdomain':       'Subdomain Enumeration',
        'menu.domain_emails':   'Domain Emails (OSINT email harvest)',
        'menu.upgrade':         'Check & Upgrade SpyEyes',
        'menu.lang':            'Language / 语言',
        'menu.exit':            'Exit',
        'menu.back_hint':       '(In any sub-menu, enter 0 or press Enter to return here)',
        # Prompts
        'prompt.select_option': 'Select option : ',
        'prompt.input_ip':      'Enter target IP : ',
        'prompt.input_phone':   'Enter phone number e.g. [+12025550100] : ',
        'prompt.input_username':'Enter username : ',
        'prompt.input_domain':  'Enter domain : ',
        'prompt.input_email':   'Enter email : ',
        'prompt.press_enter':   'Press Enter to continue',
        'prompt.input_number':  'Please enter a number',
        'prompt.unknown_option':'Unknown option: {n}',
        'prompt.bye':           'Goodbye!',
        'prompt.interrupted':   'Interrupted',
        'prompt.exited':        'Exited',
        # Language picker
        'lang.title':           'Please select language / 请选择语言:',
        'lang.zh':              '中文 (Chinese)',
        'lang.en':              'English (英文)',
        'lang.cancel':          'Back / 返回',
        'lang.changed':         'Language switched to English',
        # Section headers
        'section.ip':           'IP Address Info',
        'section.my_ip':        'My IP',
        'myip.proxied':         'You are using a proxy or VPN. Websites see the proxy\'s IP, not your real one.',
        'myip.leak_v6':         'IPv6 is bypassing your proxy or VPN: websites that support IPv6 can see your real network.',
        'myip.no_proxy':        'No proxy or VPN in use. Websites see your real IP.',
        'myip.proxy_unused':    'A proxy or VPN is running, but this lookup did not go through it. Websites may see your real IP.',
        'myip.unknown':         'This is the IP websites see. Could not check whether it is your real one.',
        'myip.unknown_via':     'A proxy or VPN is on, and this is the IP websites see. Your real IP was not looked up or could not be found.',
        'myip.section_exit':    'What websites see',
        'myip.section_real':    'Your real IP',
        'myip.section_public':  'Public IP',
        'myip.section_v6':      'IPv6',
        'myip.section_local':   'This computer',
        'myip.address':         'IP',
        'myip.isp':             'Network',
        'myip.lan':             'LAN address',
        'myip.interface':       'Interface',
        'myip.via':             'Proxy type',
        'myip.via_tun':         'VPN / TUN (virtual network interface)',
        'myip.via_system':      'System proxy or proxy environment variable',
        'section.phone':        'Phone Number Info',
        'section.username':     'Username Scan Results',
        'section.whois':        'WHOIS Lookup',
        'section.mx':           'MX Records',
        'section.email':        'Email Validity',
        'section.subdomain':    'Subdomain Enumeration',
        'section.history': 'Recent queries',
        'history.time': 'Time',
        'history.command': 'Command',
        'history.query': 'Query',
        'history.result': 'Result',
        'history.entries': '{n} entries',
        'history.ok': 'ok',
        'history.failed': 'failed',
        'history.bad_number': 'invalid number',
        'history.found': '{found} of {scanned} sites',
        'history.variations': '{n} variations',
        'history.mail_ok': 'accepts mail',
        'history.mail_no': 'cannot receive mail',
        'history.alive': '{total} subdomains, {alive} in use',
        'history.wildcard': 'wildcard DNS',
        'history.emails': '{n} addresses',
        # IP fields
        'field.target_ip':      'Target IP',
        'field.country':        'Country',
        'field.city':           'City',
        'field.region':         'Region',
        'field.maps':           'Google Maps',
        'field.is_eu':          'In the EU',
        'field.coordinates':    'Coordinates',
        'field.postal':         'Postal code',
        'field.asn':            'ASN',
        'field.org':            'Organization',
        'field.isp':            'ISP',
        'field.domain':         'Domain',
        # Phone fields
        'ip.section_place':     'Location',
        'ip.section_network':   'Network',
        'field.net_kind':       'Used by',
        'ip.net_hosting':       'Data center / hosting provider',
        'ip.net_isp':           'Internet provider (home or mobile users)',
        'ip.net_business':      'Business',
        'ip.net_education':     'School or university',
        'field.location':       'Area',
        'field.timezone':       'Timezone',
        'field.carrier':        'Carrier',
        'field.carrier_realtime': 'Carrier now',
        'phone.valid':          'This is a valid number',
        'phone.invalid':        'Not a valid number: the length is plausible, but no such number range is in use',
        'phone.section_number': 'Number',
        'phone.section_origin': 'Origin',
        'phone.mnp_note':       'The carrier is the one the number range was first assigned to; a ported number may be with another one now.',
        'phone.realtime_hint':  'To look up the current carrier, set SPYEYES_PHONE_API_KEY=numverify:YOUR_KEY',
        'phone.realtime_failed': 'Realtime carrier lookup failed: {err}',
        'field.intl_format':    'International',
        'field.mobile_dial':    'Dial locally',
        'field.e164_format':    'E.164',
        'field.number_type':    'Type',
        # Phone types
        'phone.mobile':         'Mobile phone',
        'phone.fixed':          'Fixed-line phone',
        'phone.fixed_or_mobile':'Fixed or mobile',
        'phone.toll_free':      'Toll-free',
        'phone.premium':        'Premium-rate',
        'phone.shared_cost':    'Shared-cost',
        'phone.voip':           'VoIP',
        'phone.personal':       'Personal number',
        'phone.pager':          'Pager',
        'phone.uan':            'Universal Access Number',
        'phone.voicemail':      'Voicemail',
        'phone.unknown':        'Unknown',
        'phone.other':          'Other type',
        # WHOIS fields
        'field.whois_domain':   'Domain',
        'field.registrar':      'Registrar',
        'field.creation_date':  'Created',
        'field.expiration_date':'Expires',
        'field.updated_date':   'Updated',
        'field.name_servers':   'Name Servers',
        'field.status':         'Status',
        'field.emails':         'Emails',
        'field.whois_org':      'Organization',
        'field.whois_country':  'Country',
        'field.registrar_url':  'Registrar site',
        'field.registrar_id':   'Registrar IANA ID',
        'field.registrant':     'Registrant',
        'field.registrant_phone': 'Registrant phone',
        'field.address':        'Address',
        'field.dnssec':         'DNSSEC',
        'field.abuse_email':    'Abuse email',
        'field.abuse_phone':    'Abuse phone',
        'field.sources':        'Data source',
        'field.server_host':    'Web host',
        'field.servers':        'Servers',
        'field.cdn':            'CDN / platform',
        'field.dns_provider':   'DNS provider',
        'field.mail_provider':  'Mail provider',
        'field.mail_servers':   'Mail servers',
        # MX / Email
        'field.mx_domain':      'Domain',
        'field.priority':       'Priority',
        'field.email':          'Email',
        'field.syntax_valid':   'Format valid',
        'field.mx_valid':       'MX valid',
        # Misc messages
        'msg.scan_summary':     'Scanned {total} platforms, found {found}:',
        'msg.not_found':        'Not found',
        'msg.unknown':          '(unknown)',
        'msg.none':             '(none)',
        'msg.saved_to':         '[ Saved to {path} ]',
        'msg.network_failed':   'Query failed, please check network',
        # Categories
        'cat.code':             'Code & Dev',
        'cat.social':           'Social',
        'cat.forum':            'Forums',
        'cat.video':            'Video',
        'cat.music':            'Music',
        'cat.writing':          'Writing',
        'cat.art':              'Art & Design',
        'cat.gaming':           'Gaming',
        'cat.funding':          'Creator Economy',
        'cat.chinese':          'Chinese Platforms (CN/TW/HK/SG/MY)',
        'cat.spanish':          'Spanish & Latin America (ES/AR/MX/BR/PE...)',
        'cat.adult':            'Adult / Dating (18+)',
        'cat.other':            'Other',
        'msg.show_all_hint':    '(showing only matches; use --all to see misses)',
        # v1.3.0 — Subdomain enumeration
        'subdomain.title':            'Subdomain enumeration: {domain}',
        'subdomain.summary':          '{total} discovered · {alive} alive · {sources} sources',
        'subdomain.wildcard_warn':    'Wildcard DNS detected — results may be unreliable',
        'subdomain.no_results':       'No subdomains discovered (all sources empty or rate-limited)',
        'subdomain.source_breakdown': 'Sources: {breakdown}',
        'subdomain.alive_section':    'Alive subdomains',
        'subdomain.dead_section':     'Dead / unresolved subdomains',
        'subdomain.col_host':         'Hostname',
        'subdomain.col_ip':           'IP address',
        'subdomain.col_cname':        'CNAME',
        'subdomain.col_status':       'HTTP',
        'subdomain.col_title':        'Title',
        # v1.3.3:阶段进度反馈,告诉用户每一步在做什么(消除"卡顿期")
        # v1.6.1 — Recursive scan progress
        'recursive.stage_scan':       'Depth {depth}/{max}: scanning username \'{name}\' ...',
        'recursive.stage_fetch':      'Fetching {n} profile pages to extract related usernames ...',
        'recursive.found_new':        'found {n} new candidates so far',
        'recursive.candidates_found': 'Extracted {n} new usernames: {names}',
        # v1.5.0 — Subdomain diff
        'diff.title': 'Comparing two scans of {domain}',
        'diff.summary': '{added} new · {removed} gone · {changed} changed · {unchanged} unchanged',
        'diff.section_added': 'New subdomains',
        'diff.section_removed': 'Subdomains that are gone',
        'diff.section_changed': 'Subdomains that changed',
        'diff.no_changes': 'Nothing changed between the two scans',
        'diff.err_load':              'Failed to load JSON: {path}',
        'diff.err_invalid': 'These are not two subdomain reports. Save them with: spyeyes subdomain example.com --save scan.json',
        'subdomain.stage_passive': 'Step 1/4: asking public sources …',
        'subdomain.stage_wildcard': 'Step 2/4: checking whether made-up names resolve too (wildcard DNS) …',
        'subdomain.stage_dns': 'Step 3/4: resolving {n} names …',
        'subdomain.stage_probe': 'Step 4/4: opening {n} subdomains to see which ones answer …',
        'subdomain.stage_js_extract': 'Checking {n} more names found in page source …',
        'subdomain.source_done':      '{name}{n:>6}',
        'subdomain.source_err':       '{name}no answer: {err}',
        'subdomain.wildcard_yes':     'Yes, every name resolves, so names found by guessing prove nothing',
        'subdomain.wildcard_no':      'No, results are reliable',
        'prompt.input_subdomain':     'Enter target domain (e.g. example.com): ',
        'prompt.subdomain_probe':     'Run HTTP probe to fetch <title>?\n   [ 1 ] Yes (default)  [ 2 ] No\n  Choose [1/2, default 1] : ',
        'prompt.subdomain_bruteforce': 'Enable DNS dictionary bruteforce? (~220 prefixes, +5-15s)\n   [ 1 ] No (default, passive only)  [ 2 ] Yes (more thorough)\n  Choose [1/2, default 1] : ',
        'prompt.subdomain_alive_only': 'Hide dead subdomains in the saved report?\n   [ 1 ] Yes (default, cleaner)  [ 2 ] No (include all, full data)\n  Choose [1/2, default 1] : ',
        # v1.4.0 — Domain emails enumeration
        'section.demails':            'Domain Email Enumeration',
        'demails.title':              'Domain emails: {domain}',
        'demails.summary':            '{total} emails found · {pages} pages crawled',
        'demails.no_results':         'No emails found',
        'demails.col_address':        'Email Address',
        'demails.col_sources':        'Sources',
        'demails.col_page':           'First seen at',
        'demails.col_verified':       'Verified',
        'demails.stage_passive':      'Querying public sources ...',
        'demails.stage_collect':      'Querying public sources, crawling the main site and looking for subdomains ...',
        'demails.subdomains_planned': '{n} subdomain(s) that open in a browser will be crawled too',
        'demails.crawled':            'Crawled {target}: {pages} page(s), {emails} email(s)',
        'demails.stage_guess':        'Generating likely addresses from the names you gave ...',
        'demails.stage_smtp':         'Checking {n} address(es) with the mail servers ...',
        'demails.smtp_warn':          'SMTP verification connects to target MX servers — only run on domains you own or have authorization to test',
        'demails.found_emails':       'emails',
        'demails.pattern_emails':     'pattern emails generated',
        'demails.section_passive':    'Found in public sources',
        'demails.section_crawl':      'Found on web pages',
        'demails.section_pattern':    'Guessed from names (not verified)',
        'prompt.input_demails':       'Enter target domain for email harvest (e.g. example.com): ',
        'prompt.demails_subdomains':  'Include alive subdomains in crawl?\n   [ 1 ] Yes (default, more thorough)  [ 2 ] No (main domain only, faster)\n  Choose [1/2, default 1] : ',
        'prompt.demails_max_pages':   'Crawl depth?\n   [ 1 ] Standard 200 pages (default, ~1 min)  [ 2 ] Deep 500 pages (~3-4 min)  [ 3 ] Quick 50 pages (~20s)\n  Choose [1/2/3, default 1] : ',
        'prompt.demails_guess':       'Generate pattern emails from names? Enter comma-separated names (or empty to skip): ',
        'prompt.demails_verify':      'Run SMTP verification (HIGH-PROFILE — only for domains you own)?\n   [ 1 ] Yes  [ 2 ] No (default)\n  Choose [1/2, default 2] : ',
        # Errors
        'err.network':          'Network request failed (timeout or connection error)',
        'err.non_json':         'API returned non-JSON response',
        'err.unknown_api':      'Unknown API error',
        'err.parse_phone':      'Phone parse failed: {e}',
        'err.no_dns':           'Requires dnspython: pip install dnspython',
        'err.no_whois':         'Requires python-whois: pip install python-whois',
        'err.registration_failed': 'Registration lookup failed. WHOIS: {whois}; RDAP: {rdap}',
        'err.not_registered':   'The registry has no record of {domain}; it is most likely not registered',
        'whois.no_data':        'the server returned no data (your network may be blocking port 43)',
        'whois.not_published':  '(not published)',
        'whois.redacted':       '(hidden by privacy protection)',
        'whois.proxy':          '{name} (privacy service, not the real owner)',
        'whois.self_hosted':    'Self-hosted ({domain})',
        'whois.no_mail':        'None (the domain does not receive email)',
        'whois.private_ip':     'Private / reserved address',
        'whois.cdn_note':       '{name} (the servers listed are its nodes; the origin server is hidden)',
        'whois.dnssec_on':      'Enabled',
        'whois.dnssec_off':     'Not enabled',
        'whois.section_infra':  'Servers & providers',
        'err.dns_failed':       'DNS lookup failed: {e}',
        'err.nxdomain':         'Domain does not exist: {domain}',
        'err.no_mx':            '{domain} has no MX records',
        'err.null_mx':          '{domain} declares that it does not accept email (null MX record)',
        'err.email_format':     'Invalid email format',
        'err.query_failed':     'Query failed: {msg}',
        'err.empty_input':      'Input is empty',
        'err.unknown_category': 'Unknown category: {unknown}. Valid: {valid}',
        'err.username_too_long': 'Username too long (max {max} chars) — ReDoS protection',
        'err.username_invalid_chars': 'Username contains invalid characters (URL metachars / dots)',
        'err.invalid_ip':       'Invalid IP address: {ip}',
        'err.ip_not_public':    '{ip} is {kind} — it has no location or owner on the public internet',
        'ip.kind_loopback':     'a loopback address (this computer itself)',
        'ip.kind_private':      'a private address (used inside a local network)',
        'ip.kind_link_local':   'a link-local address (self-assigned when no router answers)',
        'ip.kind_cgnat':        "a carrier-grade NAT address (used inside an ISP's network)",
        'ip.kind_multicast':    'a multicast address',
        'ip.kind_reserved':     'a reserved address',
        'err.invalid_domain':   'Invalid domain: {domain}',
        'err.phone_invalid':    'Phone number is not a possible number',
        'err.save_failed':      'Failed to save to {target}: {err}',
        'msg.found':            'found',
        'msg.no_history':       '(no history yet — run a query first)',
        'mode.title':           'Scan mode:',
        'mode.quick':           'Quick   (700 best-known platforms, ~10s)  [recommended]',
        'mode.full':            'Full    (all 2795 platforms, ~30s)',
        'mode.cn_es':           'Chinese + Spanish only (65 platforms, ~5s)',
        'mode.code':            'Tech and code platforms only (327 platforms, ~7s)',
        'mode.prompt':          'Choose [1/2/3/4, default 1]: ',
        # v1.1.0 — Permutation / Recursive / PDF
        'permute.generated':    '{n} variations of "{name}", most likely first:',
        'permute.scan_top':     'Scanning the {limit} most likely ones. To scan more, add --limit {n}.',
        'permute.overview':     'Accounts found per variation',
        'permute.col_variation': 'Variation',
        'permute.col_found':    'Found / sites',
        'permute.common':       'Common name, probably many different people',
        'prompt.permute_limit': 'How many of the {n} variations to scan, most likely first? [default {default}] : ',
        'err.permute_empty':    'Cannot generate permutations: input is empty',
        'recursive.title':      'Recursive scan summary',
        'msg.recursive_done':   'Recursive scan finished. Total: {total} platforms across {depths} levels.',
        'err.no_pdf':           'PDF reports need reportlab. Install it with: {cmd}',
        'err.pdf_failed':       'PDF generation failed: {e}',
        # Interactive menu prompts (v1.1.0+; numeric 1/2 style for menu consistency)
        'prompt.recursive':     'Recursive scan (extract sub-usernames from hits)?\n   [ 1 ] Yes  [ 2 ] No (default)\n  Choose [1/2, default 2] : ',
        'prompt.recursive_depth':'Recursive depth [1-2, default 2] : ',
        'prompt.save_confirm':  'Save report?\n   [ 1 ] Yes  [ 2 ] No (default)\n  Choose [1/2, default 2] : ',
        'prompt.save_filename': 'Filename [default: {default}]: ',
        # v1.2.0 — 8 种报告格式 + ~/Downloads 默认目录
        'prompt.format_title':  'Choose report format:',
        'prompt.format_select': 'Choose [1-8, default 1]: ',
        'fmt.json':             'JSON               (.json)',
        'fmt.md':               'Markdown           (.md)',
        'fmt.html':             'HTML               (.html)',
        'fmt.pdf':              'PDF                (.pdf, needs reportlab)',
        'fmt.txt':              'Plain text         (.txt)',
        'fmt.csv':              'CSV                (.csv)',
        'fmt.xmind':            'XMind 8 mind-map   (.xmind)',
        'fmt.graph':            'Relationship graph (.graph.html — who is connected to what, opens in any browser)',
        'prompt.save_another':  'Save another format?\n   [ 1 ] Yes  [ 2 ] No (default)\n  Choose [1/2, default 2] : ',
        # v1.2.0 — 用户名菜单合并 permute（菜单从 9 项缩到 8 项）
        'prompt.scan_strategy':       'Scan strategy:',
        'strategy.direct':            'Scan the username as-is',
        'strategy.permute_scan':      'Generate permutations and scan each (good for real names)',
        'strategy.permute_only':      'Generate permutations only (no scan)',
        'prompt.scan_strategy_select':'Choose [1/2/3, default 1] : ',
        'prompt.permute_method':      'Permutation method:',
        'method.strict':              "strict (multi-part perms × ['', '_', '-', '.'], default)",
        'method.all':                 'all    (strict + _prefix / suffix_ variants)',
        'prompt.permute_method_select':'Choose [1/2, default 1] : ',
        # v1.2.1 — Report localization (HTML / PDF / MD / TXT / CSV / XMind / Graph)
        'report.title':           'SpyEyes Report',
        'report.error':           'Error',
        'report.username_scan':   'Username scan',
        'report.scan_summary':    'Scanned {total} platforms · Found {found} accounts',
        'report.other':           'Other',
        'report.field':           'Field',
        'report.value':           'Value',
        'report.platform':        'Platform',
        'report.url':             'Profile URL',
        'report.priority':        'Priority',
        'report.mail_server':     'Mail Server',
        'report.permute':          'Username variations',
        'report.whois':            'Domain registration',
        'report.registration':     'Registration',
        'report.provider':         'Provider',
        'report.place':            'Location',
        'report.before':           'Before',
        'report.after':            'After',
        'report.yes':              'Yes',
        'report.no':               'No',
        'report.related_user':     'Related username: {name}',
        'report.contents':         'Contents',
        'report.filter':           'Filter',
        'report.filter_hint':      'name, IP, status…',
        'report.matches':          '{n} matches',
        'report.no_match':         'Nothing matches',
        'report.copy':             'Copy: {col}',
        'report.copied':           'Copied {n}',
        'report.made_by':          'Generated by SpyEyes {version} on {ts}',
        'whois.batch_overview':    'Overview',
        'subdomain.col_alive':     'Alive',
        'report.username':         'Username',
        'report.note':             'Note',
        'report.item':             'Item',
        'report.section':          'Section',
        'email.kind_org':          'Organization domain',
        'email.kind_free':         'Free mail provider',
        'email.kind_disposable':   'Disposable mailbox',
        'email.kind_role':         'Shared mailbox, not a person',
        'email.kind':              'Type',
        'email.ok':                'The address is well-formed and the domain accepts mail. Whether this mailbox exists was not checked.',
        'source_name.js_extract':  'Page scripts',
        'source_name.bruteforce':  'Brute force',
        'source_name.pattern':     'Guessed from names',
        'source_name.crawl':       'Website crawl',
        'investigate.common_name': '{found} of {total} sites have the username {name}. It is too common to say anything about this person, so the accounts are not listed. To see them: spyeyes user {name} --quick',
        'username.common_name':    '{found} of {total} sites have this username, so it is a common one. Most of these accounts probably belong to different people.',
        'username.reason_found':   'Found',
        'username.reason_unverifiable': 'Says "exists" for any name',
        'username.reason_network_err': 'Unreachable or down',
        'username.reason_waf':     'Blocked, rate limited or login required',
        'username.reason':         'Reason',
        'username.unanswered_hint': 'These could not be checked automatically. Open the link to see for yourself.',
        'username.unanswered':     'Well-known sites that gave no answer',
        'facet.ok':                'Reachable',
        'facet.redir':             'Redirects',
        'facet.warn':              'Refused / not found',
        'facet.err':               'Server error',
        'facet.noweb':             'No website',
        'span.years':              '{n} years',
        'span.months':             '{n} months',
        'span.days':               '{n} days',
        'life.age':                'registered {span} ago',
        'life.left':               '{span} left',
        'life.expired':            'expired {span} ago',
        'graph.title':             'SpyEyes relationship graph',
        'graph.find':              'Find',
        'graph.filter_hint':       'name or IP',
        'graph.dropped':           '{n} more entries are not drawn (at most {limit} per column). The HTML report lists all of them.',
        'graph.unresolved':        '{n} subdomains did not resolve and are not drawn.',
        'graph.empty':             'This result has no relationships to draw. Use the HTML report instead.',
        'graph.kind.group':        'Group',
        'graph.kind.username':     'Username',
        'graph.kind.subdomain':    'Subdomain',
        'graph.kind.ip':           'IP address',
        'graph.kind.server':       'Hosting',
        'graph.kind.mx':           'Mail server',
        'graph.kind.mail':         'Mail',
        'graph.kind.email':        'Email',
        'graph.kind.guess':        'Guessed email',
        'graph.kind.platform':     'Account',
        'graph.kind.registrar':    'Registrar',
        'graph.kind.dns':          'DNS',
        'graph.kind.error':        'Error',
        'report.status':          'Status',
        'report.category':        'Category',
        # v1.7.0 — Investigate (one-shot multi-source dossier)
        'menu.investigate':           'Investigate (multi-source dossier)',
        'section.investigate':        'Comprehensive Investigation',
        'prompt.input_investigate':   'Enter target domain : ',
        'prompt.investigate_depth': 'Also look into the IPs and mailboxes it finds?\n   [ 1 ] Yes: who owns each IP, and which sites have the same username (default)\n   [ 2 ] No, just the domain itself (faster)\n  Choose [1/2, default 1] : ',
        'investigate.stage_start': 'Investigating {target}',
        'investigate.stage_atomic': 'Step 1: registration, mail servers, subdomains and domain emails, all at once …',
        'investigate.stage_ip_pivot': 'Step 2: who owns these {n} IPs …',
        'investigate.stage_user_pivot': 'Step 3: looking for accounts under {n} mailbox usernames …',
        'investigate.task_done':      '[{elapsed}s] {sym} {name}',
        'investigate.ip_pivot_done':  '[{n}/{total}] {sym} {ip}{summary}',
        'investigate.user_pivot_done':'[{n}/{total}] {sym} {local}{summary}',
        'investigate.budget_warn': '⚠  Time is up, skipping the rest',
        'investigate.elapsed_total': 'Finished in {elapsed} s',
        'investigate.title': 'Investigation of {target}',
        'investigate.checked_ips': 'IPs looked up: {n}',
        'investigate.checked_users': 'usernames looked up: {n}',
        'investigate.tasks_failed': 'failed: {n}',
        'investigate.took': '{n} s',
        'investigate.budget_exceeded': 'Time ran out, so some IPs or usernames were not looked up. Use --budget to allow more time.',
        'investigate.more_ips': 'IPs not looked up because of the limit: {n}. Raise --max-pivot-ips to include them.',
        'investigate.more_emails': 'Mailboxes not looked up because of the limit: {n}. Raise --max-pivot-emails to include them.',
        'investigate.subdomain_summary': '{alive} of {total} subdomains are in use',
        'investigate.email_summary': '{total} addresses found, {pages} pages read',
        'investigate.section_whois':  'Domain registration',
        'investigate.section_mx':     'Mail servers',
        'investigate.section_subdomain':'Subdomains',
        'investigate.section_ip_pivot':'Who hosts the servers',
        'investigate.section_emails': 'Domain emails',
        'investigate.section_user_pivot':'Accounts with the same username',
        'investigate.no_data':        'no data',
        'err.investigate_only_domain':'investigate currently supports domain input only (email/ip/username planned for v2)',
        # Update check
        'update.available':           'SpyEyes {latest} available (current {current})',
        'update.howto':               'Update: cd to repo, then `git pull && pip install -e .`',
        'update.howto_packaged':      'Update: run `spyeyes upgrade` or menu [12] (handles pip / pipx / Homebrew installs)',
        'update.release_notes':       'Release notes: {url}',
        'update.disable_hint':        '(disable: SPYEYES_NO_UPDATE_CHECK=1 or --no-update-check)',
        # Upgrade (v1.8.2: 一键升级)
        'upgrade.prompt_menu_start':  '🆕 New version {latest} available (current {current}). Upgrade now? [Y/n]:',
        'upgrade.checking':           'Checking GitHub Releases...',
        'upgrade.already_latest':     '✓ Already on latest version ({current})',
        'upgrade.found_new':          'Current: {current} → Latest: {latest}',
        'upgrade.release_notes':      'Release notes: {url}',
        'upgrade.confirm':            'Upgrade now? [Y/n]:',
        'upgrade.cancelled':          'Cancelled',
        'upgrade.source_install_hint':'Source install detected. Run: `git pull && pip install -e .`',
        'upgrade.running_cmd':        'Running: {cmd}',
        'upgrade.success':            '✓ Upgraded to {latest}. Please re-run spyeyes.',
        'upgrade.failed':             'Upgrade failed (exit {code}). Manual: {cmd}',
        'upgrade.no_tty':             'Cannot prompt without a TTY. Use --yes to skip confirmation.',
        'upgrade.network_error':      'Could not reach GitHub Releases. Try again later.',
        'upgrade.pipx_missing':       'pipx not found in PATH. Upgrade manually with: {pip_cmd}',
        'upgrade.pep668_detected':    ('This Python is an "externally managed" environment (PEP 668, e.g. Homebrew or a'
                                       ' system Python), so pip refuses to install into it by default. SpyEyes was'
                                       ' installed here by bypassing that protection, so upgrading in place needs'
                                       ' --break-system-packages as well.'),
        'upgrade.pep668_confirm':     'Upgrade in place with --break-system-packages? [y/N]:',
        'upgrade.pep668_options':     ('Options:\n'
                                       '   (1) Recommended — move to pipx (isolated, leaves the system Python alone):\n'
                                       '       {py} -m pip uninstall -y --break-system-packages spyeyes\n'
                                       '       brew install pipx && pipx ensurepath   (Debian/Ubuntu: sudo apt install pipx)\n'
                                       '       pipx install git+https://github.com/Akxan/SpyEyes.git\n'
                                       '   (2) Upgrade in place: spyeyes upgrade --break-system-packages'),
        # i18n 补漏(之前硬编码在代码里的中/英文)
        'msg.hits':                   '{n} hits',
        'msg.more':                   '... +{n} more',
        'username.note_label':        'note',
        'username.note_waf':          '{n} gave no answer (bot wall, rate limit or login required)',
        'username.note_skipped':      '{n} skipped (regex)',
        'username.note_neterr':       '{n} unreachable or down',
        'username.tag_waf':           '[ blocked ]',
        'username.note_unverifiable': '{n} unverifiable (site says "exists" for any name)',
        'username.tag_unverifiable':  '[ unverifiable ]',
        'username.tag_skipped':       '[ skipped ]',
        'username.tag_neterr':        '[ unreachable ]',
        'username.same_person':       'A match means the username is taken there, not that it is the same person. Open the page to check.',
        'warn.quick_ignored':         '--quick ignored when --category is set',
        'report.variations_scanned':  '{n} variations scanned',
        'subdomain.source_error_tag': 'error',
        'subdomain.truncated':       '{skipped} more candidate(s) were not checked (limit {limit}; raise it with --max-hosts)',
        'source.network':            'unreachable / timed out',
        'source.rate_limited':       'rate limited / quota used up',
        'source.blocked':            'blocked by a bot check',
        'source.bad_response':       'unreadable response',
        'source.not_installed':      'not installed',
        'source.lookup_failed':      'lookup failed',
        'source.rdap_unsupported': 'not offered for this TLD',
        'source.not_found':     'no record',
        'source.failed':             'Sources that could not be queried: {items}',
        'subdomain.bruteforce_done':  '{name}{n:>6} ({new} new)',
        'err.subdomain_need_domain':  'subdomain: a domain or --batch FILE is required',
        'demails.source_err':         '[{name:>8}] error: {err}',
        'demails.tag_verified':       '✓ verified',
        'demails.targets_capped':     'Page budget reached: {skipped} more subdomain(s) not crawled (raise --max-pages to include them)',
        'demails.robots_blocked':     'robots.txt disallows crawling this site, so no pages were fetched (--ignore-robots overrides)',
        'section.diff': 'Subdomain changes',
        'diff.field_alive': 'In use',
        'diff.field_a': 'IPv4',
        'diff.field_aaaa': 'IPv6',
        'diff.field_cname': 'CNAME',
        'diff.field_http_status': 'HTTP status',
        'diff.field_title': 'Page title',
        'diff.nothing': '(none)',
        'diff.old_incomplete': 'In the earlier scan these sources did not answer: {names}. Some "new" subdomains may have existed already.',
        'diff.new_incomplete': 'In the later scan these sources did not answer: {names}. Some "gone" subdomains may still exist.',
        'batch.header':               '== Batch scanning {n} domains ==',
        'batch.progress':             '[{idx}/{total}] Scanning {domain}',
        'batch.interrupted':          'Interrupted by user — {done}/{total} completed',
        'batch.done':                 '== Batch scan finished ==',
        'batch.read_failed':          '--batch: cannot read file {path}: {err}',
        'batch.empty':                '--batch: no valid domains in {path}',
        'batch.mkdir_failed':         '--batch: cannot create directory {path}: {err}',
        'batch.save_ignored':         '--save only picks the report format in --batch mode; add --batch-save-dir DIR to write per-domain reports',
    },
    'zh': {
        'menu.ip_track':        'IP 追踪',
        'menu.my_ip':           '查看本机 IP',
        'menu.phone':           '电话号码追踪',
        'menu.username':        '用户名追踪',
        'menu.whois':           '域名 WHOIS 查询',
        'menu.mx':              '域名 MX 记录',
        'menu.email':           '邮箱有效性检查',
        'menu.subdomain':       '子域名枚举',
        'menu.domain_emails':   '域名邮箱枚举(OSINT 邮箱挖取)',
        'menu.upgrade':         '检查并升级 SpyEyes',
        'menu.lang':            '切换语言 / Language',
        'menu.exit':            '退出',
        'menu.back_hint':       '(在任意子功能中输入 0 或直接回车可返回此菜单)',
        'prompt.select_option': '请选择功能 : ',
        'prompt.input_ip':      '请输入目标 IP : ',
        'prompt.input_phone':   '请输入电话号码 例如 [+8613800138000] : ',
        'prompt.input_username':'请输入用户名 : ',
        'prompt.input_domain':  '请输入域名 : ',
        'prompt.input_email':   '请输入邮箱 : ',
        'prompt.press_enter':   '按回车键继续',
        'prompt.input_number':  '请输入数字',
        'prompt.unknown_option':'未知选项：{n}',
        'prompt.bye':           '再见！',
        'prompt.interrupted':   '已中断',
        'prompt.exited':        '已退出',
        'lang.title':           '请选择语言 / Please select language:',
        'lang.zh':              '中文 (Chinese)',
        'lang.en':              'English (英文)',
        'lang.cancel':          '返回 / Back',
        'lang.changed':         '已切换为中文',
        'section.ip':           'IP 地址信息',
        'section.my_ip':        '本机 IP',
        'myip.proxied':         '正在使用代理或 VPN:网站看到的是代理的 IP,不是你的真实 IP。',
        'myip.leak_v6':         'IPv6 没有走代理:支持 IPv6 的网站能看到你的真实网络。',
        'myip.no_proxy':        '没有使用代理或 VPN,网站看到的就是你的真实 IP。',
        'myip.proxy_unused':    '代理或 VPN 开着,但这次查询没有走代理,网站可能看到你的真实 IP。',
        'myip.unknown':         '这是网站看到的 IP。没能查出它是不是你的真实 IP。',
        'myip.unknown_via':     '代理或 VPN 开着,这是网站看到的 IP。真实 IP 没有查询或没查到。',
        'myip.section_exit':    '网站看到的',
        'myip.section_real':    '你的真实 IP',
        'myip.section_public':  '公网 IP',
        'myip.section_v6':      'IPv6',
        'myip.section_local':   '这台电脑',
        'myip.address':         'IP',
        'myip.isp':             '运营商',
        'myip.lan':             '局域网地址',
        'myip.interface':       '网卡',
        'myip.via':             '代理方式',
        'myip.via_tun':         'VPN / TUN(虚拟网卡)',
        'myip.via_system':      '系统代理或环境变量',
        'section.phone':        '电话号码信息',
        'section.username':     '用户名扫描结果',
        'section.whois':        'WHOIS 查询',
        'section.mx':           'MX 记录',
        'section.email':        '邮箱有效性',
        'section.subdomain':    '子域名枚举',
        'section.history': '最近查询',
        'history.time': '时间',
        'history.command': '命令',
        'history.query': '查询内容',
        'history.result': '结果',
        'history.entries': '{n} 条记录',
        'history.ok': '成功',
        'history.failed': '失败',
        'history.bad_number': '号码无效',
        'history.found': '{scanned} 个平台命中 {found} 个',
        'history.variations': '{n} 个变形',
        'history.mail_ok': '能收信',
        'history.mail_no': '收不了信',
        'history.alive': '{total} 个子域名，{alive} 个在用',
        'history.wildcard': '通配符 DNS',
        'history.emails': '{n} 个邮箱',
        'field.target_ip':      '目标 IP',
        'field.country':        '国家',
        'field.city':           '城市',
        'field.region':         '地区',
        'field.maps':           '谷歌地图',
        'field.is_eu':          '是否欧盟',
        'field.coordinates':    '坐标',
        'field.postal':         '邮编',
        'field.asn':            'ASN',
        'field.org':            '组织',
        'field.isp':            'ISP',
        'field.domain':         '域名',
        'ip.section_place':     '位置',
        'ip.section_network':   '网络',
        'field.net_kind':       '用途',
        'ip.net_hosting':       '机房 / 托管服务商',
        'ip.net_isp':           '宽带运营商（家庭或手机用户）',
        'ip.net_business':      '企业',
        'ip.net_education':     '学校',
        'field.location':       '归属地',
        'field.timezone':       '时区',
        'field.carrier':        '运营商',
        'field.carrier_realtime': '当前运营商',
        'phone.valid':          '这是一个有效的号码',
        'phone.invalid':        '号码无效：位数说得通，但没有启用过这样的号段',
        'phone.section_number': '号码',
        'phone.section_origin': '归属',
        'phone.mnp_note':       '运营商按号段最初分配给谁来判断，携号转网之后实际可能是另一家。',
        'phone.realtime_hint':  '想查当前实际的运营商，设置 SPYEYES_PHONE_API_KEY=numverify:YOUR_KEY',
        'phone.realtime_failed': '实时运营商查询失败:{err}',
        'field.intl_format':    '国际格式',
        'field.mobile_dial':    '国内拨打',
        'field.e164_format':    'E.164',
        'field.number_type':    '号码类型',
        'phone.mobile':         '移动电话',
        'phone.fixed':          '固定电话',
        'phone.fixed_or_mobile':'固定/移动电话',
        'phone.toll_free':      '免费电话',
        'phone.premium':        '付费电话',
        'phone.shared_cost':    '共享费用电话',
        'phone.voip':           'VoIP',
        'phone.personal':       '个人号码',
        'phone.pager':          '寻呼机',
        'phone.uan':            '通用接入号',
        'phone.voicemail':      '语音信箱',
        'phone.unknown':        '未知',
        'phone.other':          '其他类型',
        'field.whois_domain':   '域名',
        'field.registrar':      '注册商',
        'field.creation_date':  '创建日期',
        'field.expiration_date':'到期日期',
        'field.updated_date':   '更新日期',
        'field.name_servers':   'DNS 服务器',
        'field.status':         '状态',
        'field.emails':         '邮箱',
        'field.whois_org':      '注册组织',
        'field.whois_country':  '国家',
        'field.registrar_url':  '注册商网址',
        'field.registrar_id':   '注册商编号',
        'field.registrant':     '负责人',
        'field.registrant_phone': '注册人电话',
        'field.address':        '地址',
        'field.dnssec':         'DNSSEC',
        'field.abuse_email':    '投诉邮箱',
        'field.abuse_phone':    '投诉电话',
        'field.sources':        '数据来源',
        'field.server_host':    '网站主机',
        'field.servers':        '服务器',
        'field.cdn':            'CDN / 平台',
        'field.dns_provider':   'DNS 供应商',
        'field.mail_provider':  '邮件供应商',
        'field.mail_servers':   '邮件服务器',
        'field.mx_domain':      '域名',
        'field.priority':       '优先级',
        'field.email':          '邮箱',
        'field.syntax_valid':   '格式合法',
        'field.mx_valid':       'MX 有效',
        'msg.scan_summary':     '共扫描 {total} 个平台，命中 {found} 个：',
        'msg.not_found':        '未找到',
        'msg.unknown':          '(未知)',
        'msg.none':             '(无)',
        'msg.saved_to':         '[ 已保存到 {path} ]',
        'msg.network_failed':   '查询失败，请检查网络',
        'cat.code':             '代码与开发',
        'cat.social':           '社交网络',
        'cat.forum':            '论坛社区',
        'cat.video':            '视频平台',
        'cat.music':            '音乐平台',
        'cat.writing':          '写作平台',
        'cat.art':              '艺术与设计',
        'cat.gaming':           '游戏平台',
        'cat.funding':          '创作者经济',
        'cat.chinese':          '中文平台（陆/台/港/星/马）',
        'cat.spanish':          '西语圈（西班牙/拉美）',
        'cat.adult':            '成人 / 约会（18+）',
        'cat.other':            '其他平台',
        'msg.show_all_hint':    '（仅显示命中；用 --all 查看未命中）',
        # v1.3.0 —— 子域名枚举
        'subdomain.title':            '子域名枚举：{domain}',
        'subdomain.summary':          '共发现 {total} 个 · 活跃 {alive} 个 · 来自 {sources} 个数据源',
        'subdomain.wildcard_warn':    '检测到通配符 DNS — 结果可信度降低',
        'subdomain.no_results':       '未发现子域名（所有数据源为空或触发限速）',
        'subdomain.source_breakdown': '数据源：{breakdown}',
        'subdomain.alive_section':    '活跃子域',
        'subdomain.dead_section':     '不可达 / 未解析子域',
        'subdomain.col_host':         '主机名',
        'subdomain.col_ip':           'IP 地址',
        'subdomain.col_cname':        'CNAME',
        'subdomain.col_status':       'HTTP',
        'subdomain.col_title':        '标题',
        # v1.3.3:阶段进度反馈,告诉用户每一步在做什么(消除"卡顿期")
        # v1.6.1 — 递归扫描进度
        'recursive.stage_scan':       '深度 {depth}/{max}：扫描用户名 \'{name}\' ...',
        'recursive.stage_fetch':      '抓取 {n} 个 profile 页面以提取关联用户名 ...',
        'recursive.found_new':        '当前已发现 {n} 个新候选',
        'recursive.candidates_found': '抽出 {n} 个新用户名：{names}',
        # v1.5.0 — 子域名 diff
        'diff.title': '对比 {domain} 的两次扫描',
        'diff.summary': '新增 {added} 个 · 消失 {removed} 个 · 有变化 {changed} 个 · 没变 {unchanged} 个',
        'diff.section_added': '新增的子域名',
        'diff.section_removed': '消失的子域名',
        'diff.section_changed': '有变化的子域名',
        'diff.no_changes': '两次扫描的结果完全一样',
        'diff.err_load':              '加载 JSON 失败:{path}',
        'diff.err_invalid': '这两个文件不是子域名报告。先这样保存：spyeyes subdomain example.com --save scan.json',
        'subdomain.stage_passive': '第 1/4 步：查询公开数据源 …',
        'subdomain.stage_wildcard': '第 2/4 步：检查是不是随便什么名字都能解析（通配符 DNS）…',
        'subdomain.stage_dns': '第 3/4 步：逐个解析 {n} 个名字 …',
        'subdomain.stage_probe': '第 4/4 步：访问 {n} 个子域名，看哪些有响应 …',
        'subdomain.stage_js_extract': '再核实网页源码里出现的 {n} 个新名字 …',
        'subdomain.source_done':      '{name}{n:>6} 个',
        'subdomain.source_err':       '{name}没查到：{err}',
        'subdomain.wildcard_yes':     '是，随便什么名字都能解析，靠猜得到的结果不可信',
        'subdomain.wildcard_no':      '不是，结果可信',
        'prompt.input_subdomain':     '请输入目标域名（如 example.com）：',
        'prompt.subdomain_probe':     '是否抓 HTTP <title> 信息？\n   [ 1 ] 是（默认）  [ 2 ] 否\n  请选择 [1/2，默认 1] : ',
        'prompt.subdomain_bruteforce': '是否启用 DNS 字典爆破？(~220 个前缀，+5-15 秒)\n   [ 1 ] 否（默认，仅被动源）  [ 2 ] 是（更全面）\n  请选择 [1/2，默认 1] : ',
        'prompt.subdomain_alive_only': '保存报告时是否隐藏不可达子域？\n   [ 1 ] 是（默认，报告更简洁）  [ 2 ] 否（保留全部，含未解析）\n  请选择 [1/2，默认 1] : ',
        # v1.4.0 —— 域名邮箱枚举
        'section.demails':            '域名邮箱枚举',
        'demails.title':              '域名邮箱:{domain}',
        'demails.summary':            '共找到 {total} 个邮箱 · 爬取 {pages} 页',
        'demails.no_results':         '未发现邮箱',
        'demails.col_address':        '邮箱地址',
        'demails.col_sources':        '来源',
        'demails.col_page':           '首次出现页面',
        'demails.col_verified':       '已验证',
        'demails.stage_passive':      '正在查公开数据源 ...',
        'demails.stage_collect':      '正在查公开数据源、爬主站、找子域名 ...',
        'demails.subdomains_planned': '另外爬 {n} 个能打开的子域名',
        'demails.crawled':            '已爬 {target}：{pages} 页，{emails} 个邮箱',
        'demails.stage_guess':        '正在按提供的姓名生成常见写法 ...',
        'demails.stage_smtp':         '正在向邮件服务器核实 {n} 个地址 ...',
        'demails.smtp_warn':          'SMTP 验证会连接目标 MX 服务器 — 仅对自己拥有或获得授权的域使用',
        'demails.found_emails':       '个邮箱',
        'demails.pattern_emails':     '个模式邮箱生成',
        'demails.section_passive':    '在公开数据源里找到',
        'demails.section_crawl':      '在网页上找到',
        'demails.section_pattern':    '按姓名猜测（没有验证）',
        'prompt.input_demails':       '请输入要挖邮箱的目标域名(如 example.com):',
        'prompt.demails_subdomains':  '是否包含活跃子域名一起爬取?\n   [ 1 ] 是(默认,更全面)  [ 2 ] 否(仅主域,更快)\n  请选择 [1/2,默认 1] : ',
        'prompt.demails_max_pages':   '爬取深度?\n   [ 1 ] 标准 200 页(默认,约 1 分钟)  [ 2 ] 深度 500 页(约 3-4 分钟)  [ 3 ] 极速 50 页(约 20 秒)\n  请选择 [1/2/3,默认 1] : ',
        'prompt.demails_guess':       '从姓名生成模式邮箱?用逗号分隔多人(留空跳过):',
        'prompt.demails_verify':      '是否做 SMTP 验证(高调 — 仅对自己拥有的域使用)?\n   [ 1 ] 是  [ 2 ] 否(默认)\n  请选择 [1/2,默认 2] : ',
        'err.network':          '网络请求失败（超时或连接错误）',
        'err.non_json':         'API 返回了非 JSON 响应',
        'err.unknown_api':      '未知 API 错误',
        'err.parse_phone':      '号码解析失败：{e}',
        'err.no_dns':           '需要安装 dnspython：pip install dnspython',
        'err.no_whois':         '需要安装 python-whois：pip install python-whois',
        'err.registration_failed': '注册信息查询失败。WHOIS：{whois}；RDAP：{rdap}',
        'err.not_registered':   '注册局没有 {domain} 的记录，很可能还没有人注册',
        'whois.no_data':        '服务器没有返回数据（可能是你的网络拦截了 43 端口）',
        'whois.not_published':  '(未公开)',
        'whois.redacted':       '(已隐藏：隐私保护)',
        'whois.proxy':          '{name}（隐私代理，不是真正的所有人）',
        'whois.self_hosted':    '自建（{domain}）',
        'whois.no_mail':        '未开通邮箱（这个域名不收邮件）',
        'whois.private_ip':     '内网 / 保留地址',
        'whois.cdn_note':       '{name}（上面的服务器是它的节点，真实源站被隐藏）',
        'whois.dnssec_on':      '已启用',
        'whois.dnssec_off':     '未启用',
        'whois.section_infra':  '服务器与供应商',
        'err.dns_failed':       'DNS 查询失败：{e}',
        'err.nxdomain':         '域名不存在：{domain}',
        'err.no_mx':            '{domain} 没有 MX 记录',
        'err.null_mx':          '{domain} 声明了不接收邮件（空 MX 记录）',
        'err.email_format':     '邮箱格式不合法',
        'err.query_failed':     '查询失败：{msg}',
        'err.empty_input':      '输入为空',
        'err.unknown_category': '未知类别：{unknown}。有效类别：{valid}',
        'err.username_too_long': '用户名过长（最多 {max} 字符）— ReDoS 防护',
        'err.username_invalid_chars': '用户名含非法字符（URL 元字符 / 点号）',
        'err.invalid_ip':       'IP 地址不合法：{ip}',
        'err.ip_not_public':    '{ip} 是{kind}，不在公网上使用，没有归属地',
        'ip.kind_loopback':     '本机回环地址',
        'ip.kind_private':      '内网地址（局域网内部用）',
        'ip.kind_link_local':   '链路本地地址（没连上路由器时自动分配的）',
        'ip.kind_cgnat':        '运营商内网地址（CGNAT）',
        'ip.kind_multicast':    '组播地址',
        'ip.kind_reserved':     '保留地址',
        'err.invalid_domain':   '域名格式不合法：{domain}',
        'err.phone_invalid':    '号码格式不可解析',
        'err.save_failed':      '无法保存到 {target}：{err}',
        'msg.found':            '已命中',
        'msg.no_history':       '（暂无历史 —— 先跑一次查询试试）',
        'mode.title':           '扫描模式:',
        'mode.quick':           '快速   (700 个知名平台, 约 10 秒)  [推荐]',
        'mode.full':            '完整   (全部 2795 个平台, 约 30 秒)',
        'mode.cn_es':           '只查中文和西语圈 (65 个平台, 约 5 秒)',
        'mode.code':            '只查技术和代码类 (327 个平台, 约 7 秒)',
        'mode.prompt':          '请选择 [1/2/3/4, 默认 1]: ',
        # v1.1.0 —— 用户名变形 / 递归扫描 / PDF
        'permute.generated':    '从 "{name}" 生成 {n} 个变形，最可能的在前：',
        'permute.scan_top':     '先扫描最可能的 {limit} 个。想全部扫描可以加 --limit {n}。',
        'permute.overview':     '各个变形的命中数',
        'permute.col_variation': '变形',
        'permute.col_found':    '命中 / 平台数',
        'permute.common':       '名字太常见，多半是不同的人',
        'prompt.permute_limit': '一共 {n} 个变形，按可能性从高到低扫描前几个？[默认 {default}] : ',
        'err.permute_empty':    '无法生成变形：输入为空',
        'recursive.title':      '递归扫描总结',
        'msg.recursive_done':   '递归扫描结束。共 {total} 个平台，{depths} 层。',
        'err.no_pdf':           '导出 PDF 需要 reportlab，安装命令：{cmd}',
        'err.pdf_failed':       'PDF 生成失败：{e}',
        # 交互菜单提示 (v1.1.0+；统一用 1/2 数字选项，与主菜单风格一致)
        'prompt.recursive':     '是否递归扫描（从命中页面提取次级用户名）？\n   [ 1 ] 是   [ 2 ] 否（默认）\n  请选择 [1/2，默认 2] : ',
        'prompt.recursive_depth':'递归深度 [1-2，默认 2] : ',
        'prompt.save_confirm':  '是否保存报告？\n   [ 1 ] 是   [ 2 ] 否（默认）\n  请选择 [1/2，默认 2] : ',
        'prompt.save_filename': '文件名 [默认 {default}]: ',
        # v1.2.0 —— 8 种报告格式 + ~/下载 默认目录
        'prompt.format_title':  '请选择报告格式:',
        'prompt.format_select': '请选择 [1-8，默认 1]: ',
        'fmt.json':             'JSON               (.json)',
        'fmt.md':               'Markdown           (.md)',
        'fmt.html':             'HTML               (.html)',
        'fmt.pdf':              'PDF                (.pdf, 需 reportlab)',
        'fmt.txt':              '纯文本             (.txt)',
        'fmt.csv':              'CSV                (.csv)',
        'fmt.xmind':            'XMind 8 思维导图   (.xmind)',
        'fmt.graph':            '关系图             (.graph.html，浏览器打开，看谁和谁有关联)',
        'prompt.save_another':  '继续保存其它格式？\n   [ 1 ] 是   [ 2 ] 否（默认）\n  请选择 [1/2，默认 2] : ',
        # v1.2.0 —— 用户名菜单合并 permute（菜单从 9 项缩到 8 项）
        'prompt.scan_strategy':       '扫描方式：',
        'strategy.direct':            '直接扫描该用户名',
        'strategy.permute_scan':      '先生成变形再批量扫描（适合 "John Doe" / "张 三" 找化名）',
        'strategy.permute_only':      '仅生成变形列表（不扫描）',
        'prompt.scan_strategy_select':'请选择 [1/2/3，默认 1] : ',
        'prompt.permute_method':      '变形方式：',
        'method.strict':              "strict（多片段全排列 × ['', '_', '-', '.']，默认）",
        'method.all':                 'all   （strict 基础上加 _前缀 / 后缀_）',
        'prompt.permute_method_select':'请选择 [1/2，默认 1] : ',
        # v1.2.1 —— 报告本地化（HTML / PDF / MD / TXT / CSV / XMind / Graph）
        'report.title':           'SpyEyes 报告',
        'report.error':           '错误',
        'report.username_scan':   '用户名扫描',
        'report.scan_summary':    '共扫描 {total} 个平台 · 命中 {found} 个账号',
        'report.other':           '其它',
        'report.field':           '字段',
        'report.value':           '值',
        'report.platform':        '平台',
        'report.url':             '主页地址',
        'report.priority':        '优先级',
        'report.mail_server':     '邮件服务器',
        'report.permute':          '用户名变形',
        'report.whois':            '域名注册信息',
        'report.registration':     '注册信息',
        'report.provider':         '服务商',
        'report.place':            '位置',
        'report.before':           '之前',
        'report.after':            '现在',
        'report.yes':              '是',
        'report.no':               '否',
        'report.related_user':     '关联用户名：{name}',
        'report.contents':         '目录',
        'report.filter':           '筛选',
        'report.filter_hint':      '名称、IP、状态…',
        'report.matches':          '{n} 条符合',
        'report.no_match':         '没有符合的内容',
        'report.copy':             '复制{col}',
        'report.copied':           '已复制 {n} 个',
        'report.made_by':          '由 SpyEyes {version} 生成于 {ts}',
        'whois.batch_overview':    '总览',
        'subdomain.col_alive':     '活跃',
        'report.username':         '用户名',
        'report.note':             '说明',
        'report.item':             '条目',
        'report.section':          '章节',
        'email.kind_org':          '单位或自有域名',
        'email.kind_free':         '免费邮箱',
        'email.kind_disposable':   '一次性邮箱',
        'email.kind_role':         '公用邮箱，不是个人',
        'email.kind':              '类型',
        'email.ok':                '格式正确，域名可以收邮件。这个邮箱本身是否存在没有核实。',
        'source_name.js_extract':  '页面脚本',
        'source_name.bruteforce':  '字典爆破',
        'source_name.pattern':     '按姓名猜测',
        'source_name.crawl':       '网页爬取',
        'investigate.common_name': '{total} 个平台里有 {found} 个有人用 {name} 这个名字。太常见了，看不出是不是同一个人，所以不列出。想看可以运行：spyeyes user {name} --quick',
        'username.common_name':    '{total} 个平台里有 {found} 个已经有人用这个名字，说明它很常见，这些账号多半属于不同的人。',
        'username.reason_found':   '找到',
        'username.reason_unverifiable': '对任何名字都显示存在',
        'username.reason_network_err': '连不上或出了故障',
        'username.reason_waf':     '被拦截、限流或要求登录',
        'username.reason':         '原因',
        'username.unanswered_hint': '这些网站没法自动查出结果，点开链接可以自己看。',
        'username.unanswered':     '没有回答的知名平台',
        'facet.ok':                '可访问',
        'facet.redir':             '跳转',
        'facet.warn':              '拒绝访问 / 不存在',
        'facet.err':               '服务器错误',
        'facet.noweb':             '没有网页',
        'span.years':              '{n} 年',
        'span.months':             '{n} 个月',
        'span.days':               '{n} 天',
        'life.age':                '已注册 {span}',
        'life.left':               '还剩 {span}',
        'life.expired':            '已过期 {span}',
        'graph.title':             'SpyEyes 关系图',
        'graph.find':              '查找',
        'graph.filter_hint':       '名称或 IP',
        'graph.dropped':           '还有 {n} 个没有画出来（每列最多 {limit} 个），完整列表见 HTML 报告。',
        'graph.unresolved':        '{n} 个没有解析到 IP 的子域名没有画出来。',
        'graph.empty':             '这个结果没有可以画的关系，请看 HTML 报告。',
        'graph.kind.group':        '分组',
        'graph.kind.username':     '用户名',
        'graph.kind.subdomain':    '子域名',
        'graph.kind.ip':           'IP 地址',
        'graph.kind.server':       '服务器供应商',
        'graph.kind.mx':           '邮件服务器',
        'graph.kind.mail':         '邮件',
        'graph.kind.email':        '邮箱',
        'graph.kind.guess':        '猜测的邮箱',
        'graph.kind.platform':     '账号',
        'graph.kind.registrar':    '注册商',
        'graph.kind.dns':          'DNS',
        'graph.kind.error':        '错误',
        'report.status':          '状态',
        'report.category':        '分类',
        # v1.7.0 — 综合调查(一次输入域名,自动 fan-out + 单向接力,出整合档案)
        'menu.investigate':           '综合调查 (多源整合档案)',
        'section.investigate':        '综合调查',
        'prompt.input_investigate':   '请输入目标域名 : ',
        'prompt.investigate_depth': '查到的 IP 和邮箱要不要继续往下查？\n   [ 1 ] 要：IP 属于谁、邮箱用户名在哪些网站有账号（默认）\n   [ 2 ] 不要，只查域名本身（更快）\n  请选择 [1/2，默认 1] : ',
        'investigate.stage_start': '开始综合调查：{target}',
        'investigate.stage_atomic': '第 1 步：同时查注册信息、邮件服务器、子域名和域名邮箱 …',
        'investigate.stage_ip_pivot': '第 2 步：查 {n} 个 IP 属于谁 …',
        'investigate.stage_user_pivot': '第 3 步：用 {n} 个邮箱用户名到各网站找账号 …',
        'investigate.task_done':      '[{elapsed}s] {sym} {name}',
        'investigate.ip_pivot_done':  '[{n}/{total}] {sym} {ip}{summary}',
        'investigate.user_pivot_done':'[{n}/{total}] {sym} {local}{summary}',
        'investigate.budget_warn': '⚠  时间用完了，剩下的不查了',
        'investigate.elapsed_total': '总共用时 {elapsed} 秒',
        'investigate.title': '综合调查报告：{target}',
        'investigate.checked_ips': '查了 {n} 个 IP',
        'investigate.checked_users': '查了 {n} 个用户名',
        'investigate.tasks_failed': '{n} 项没查成',
        'investigate.took': '用时 {n} 秒',
        'investigate.budget_exceeded': '时间用完了，有些 IP 或用户名没来得及查，可以用 --budget 延长时间',
        'investigate.more_ips': '还有 {n} 个 IP 没有继续查，可以加大 --max-pivot-ips',
        'investigate.more_emails': '还有 {n} 个邮箱没有继续查，可以加大 --max-pivot-emails',
        'investigate.subdomain_summary': '找到 {total} 个子域名，{alive} 个在用',
        'investigate.email_summary': '找到 {total} 个邮箱，读了 {pages} 个网页',
        'investigate.section_whois':  '域名注册信息',
        'investigate.section_mx':     '邮件服务器',
        'investigate.section_subdomain':'子域名',
        'investigate.section_ip_pivot':'服务器归属',
        'investigate.section_emails': '域名邮箱',
        'investigate.section_user_pivot':'邮箱用户名在其它网站的账号',
        'investigate.no_data':        '无数据',
        'err.investigate_only_domain':'综合调查当前仅支持 domain 输入 (email/ip/username 计划 v2 支持)',
        # 版本更新检查
        'update.available':           'SpyEyes {latest} 可用(当前 {current})',
        'update.howto':               '更新: 进入仓库目录,执行 `git pull && pip install -e .`',
        'update.howto_packaged':      '更新: 运行 `spyeyes upgrade` 或菜单 [12](自动适配 pip / pipx / Homebrew 安装)',
        'update.release_notes':       '更新内容: {url}',
        'update.disable_hint':        '(关闭提示: SPYEYES_NO_UPDATE_CHECK=1 或 --no-update-check)',
        # Upgrade (v1.8.2: 一键升级)
        'upgrade.prompt_menu_start':  '🆕 新版本 {latest} 可用 (当前 {current})。现在升级? [Y/n]:',
        'upgrade.checking':           '查询 GitHub Releases...',
        'upgrade.already_latest':     '✓ 已是最新版本 ({current})',
        'upgrade.found_new':          '当前: {current} → 最新: {latest}',
        'upgrade.release_notes':      '更新说明: {url}',
        'upgrade.confirm':            '现在升级? [Y/n]:',
        'upgrade.cancelled':          '已取消',
        'upgrade.source_install_hint':'检测到源码安装。请执行: `git pull && pip install -e .`',
        'upgrade.running_cmd':        '执行: {cmd}',
        'upgrade.success':            '✓ 已升级到 {latest}。请重新启动 spyeyes。',
        'upgrade.failed':             '升级失败 (退出码 {code})。手动: {cmd}',
        'upgrade.no_tty':             '无 TTY 无法交互。请加 --yes 跳过确认。',
        'upgrade.network_error':      '无法连接 GitHub Releases,请稍后重试。',
        'upgrade.pipx_missing':       'PATH 里找不到 pipx。请手动执行: {pip_cmd}',
        'upgrade.pep668_detected':    ('当前 Python 是「外部管理环境」(PEP 668,如 Homebrew / 系统自带 Python),'
                                       'pip 默认拒绝往里装包。SpyEyes 当初是绕过这层保护装进来的,'
                                       '原地升级同样需要 --break-system-packages。'),
        'upgrade.pep668_confirm':     '用 --break-system-packages 原地升级? [y/N]:',
        'upgrade.pep668_options':     ('可选方案:\n'
                                       '   ① 推荐改用 pipx(独立环境,不动系统 Python):\n'
                                       '      {py} -m pip uninstall -y --break-system-packages spyeyes\n'
                                       '      brew install pipx && pipx ensurepath   (Debian/Ubuntu:sudo apt install pipx)\n'
                                       '      pipx install git+https://github.com/Akxan/SpyEyes.git\n'
                                       '   ② 原地升级:spyeyes upgrade --break-system-packages'),
        # i18n 补漏(之前硬编码在代码里的中/英文)
        'msg.hits':                   '命中 {n} 个',
        'msg.more':                   '... 另有 {n} 个',
        'username.note_label':        '提示',
        'username.note_waf':          '{n} 个没有回答(反爬拦截、限流或要求登录)',
        'username.note_skipped':      '{n} 个跳过(格式不符)',
        'username.note_neterr':       '{n} 个连不上或出了故障',
        'username.tag_waf':           '[ 被拦截 ]',
        'username.note_unverifiable': '{n} 个无法确认(该站对任何用户名都显示存在)',
        'username.tag_unverifiable':  '[ 无法确认 ]',
        'username.tag_skipped':       '[ 已跳过 ]',
        'username.tag_neterr':        '[ 连不上 ]',
        'username.same_person':       '命中只说明该网站有这个用户名,不代表是同一个人,请点开主页核对。',
        'warn.quick_ignored':         '已指定 --category,--quick 被忽略',
        'report.variations_scanned':  '共扫描 {n} 个变形',
        'subdomain.source_error_tag': '错误',
        'subdomain.truncated':       '另有 {skipped} 个候选没有验证(上限 {limit},可用 --max-hosts 调大)',
        'source.network':            '连不上或超时',
        'source.rate_limited':       '被限流或配额用完',
        'source.blocked':            '被反爬验证拦截',
        'source.bad_response':       '返回内容无法解析',
        'source.not_installed':      '未安装',
        'source.lookup_failed':      '查询失败',
        'source.rdap_unsupported': '该后缀不提供',
        'source.not_found':     '没有记录',
        'source.failed':             '没查成的数据源:{items}',
        'subdomain.bruteforce_done':  '{name}{n:>6} 个（新增 {new} 个）',
        'err.subdomain_need_domain':  'subdomain:需要提供域名或 --batch 文件',
        'demails.source_err':         '[{name:>8}] 错误:{err}',
        'demails.tag_verified':       '✓ 已验证',
        'demails.targets_capped':     '页数预算已用完:另有 {skipped} 个子域未爬(调大 --max-pages 可纳入)',
        'demails.robots_blocked':     '该站的 robots.txt 禁止爬取,所以一页都没抓(可加 --ignore-robots 忽略)',
        'section.diff': '子域名变化',
        'diff.field_alive': '是否在用',
        'diff.field_a': 'IPv4',
        'diff.field_aaaa': 'IPv6',
        'diff.field_cname': 'CNAME',
        'diff.field_http_status': 'HTTP 状态',
        'diff.field_title': '页面标题',
        'diff.nothing': '（无）',
        'diff.old_incomplete': '早一次扫描时 {names} 没有回答，有些「新增」的可能本来就在',
        'diff.new_incomplete': '晚一次扫描时 {names} 没有回答，有些「消失」的可能还在',
        'batch.header':               '== 批量扫描 {n} 个域名 ==',
        'batch.progress':             '[{idx}/{total}] 扫描 {domain}',
        'batch.interrupted':          '用户中断 — 已完成 {done}/{total}',
        'batch.done':                 '== 批量扫描完成 ==',
        'batch.read_failed':          '--batch: 无法读取文件 {path}: {err}',
        'batch.empty':                '--batch: 文件 {path} 中没有有效域名',
        'batch.mkdir_failed':         '--batch: 无法创建保存目录 {path}: {err}',
        'batch.save_ignored':         '--batch 模式下 --save 只决定报告格式;需加 --batch-save-dir DIR 才会逐域写报告',
    },
}

_lang = 'zh'  # 当前语言，由 set_lang() 修改


def detect_lang() -> str:
    """根据系统环境自动判定默认语言。"""
    val = (os.environ.get('SPYEYES_LANG')
           or os.environ.get('LC_ALL')
           or os.environ.get('LANG')
           or '').lower()
    if val.startswith('zh'):
        return 'zh'
    return 'en'


def set_lang(lang: str) -> None:
    """切换当前语言。"""
    global _lang
    if lang in TRANSLATIONS:
        _lang = lang


def get_lang() -> str:
    return _lang


def t(key: str, **kwargs: Any) -> str:
    """翻译查找。找不到 key 时回退英文，再回退原 key。"""
    table = TRANSLATIONS.get(_lang, TRANSLATIONS['en'])
    s = table.get(key)
    if s is None:
        s = TRANSLATIONS['en'].get(key, key)
    if kwargs:
        try:
            s = s.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            pass
    return s


# ====================================================================
# 颜色配置：自动检测 TTY
# ====================================================================
def _supports_color() -> bool:
    # https://no-color.org/ — NO_COLOR 非空即禁用颜色(跨工具通用约定)
    if os.environ.get('NO_COLOR'):
        return False
    if not sys.stdout.isatty():
        return False
    term = os.environ.get('TERM', '')
    if term in ('', 'dumb'):
        return False
    if os.name == 'nt' and 'WT_SESSION' not in os.environ:
        return False
    return True


# 配色主题。属性名沿用历史命名,但按「语义角色」使用:
#   Wh  标签 / 编号 / 括号等结构      Gr  正文内容(菜单项 / 查询结果 / 链接)
#   Cy  阶段标题 / 提示信息           Bl  次要提示(弱化显示)
#   Ye  警告                          Re  错误 / 未命中
#   Mage 星标 / 来源等点缀
#   Brand  Logo
# 默认主题:正文用终端自己的前景色(任何背景、任何平台都清晰),颜色只做少量点缀,
# 且一律用普通亮度 —— 旧版大面积亮绿(1;32)刺眼、容易看花。
# 每个代码都以 0 开头先复位,防止上一段的加粗"串"进下一段颜色(加粗+颜色在多数终端
# 会被渲染成刺眼的高亮色);Bl 用「弱化」而非黑色(黑色在深色背景上直接看不见)。
_THEMES: dict = {
    'default': {
        'Wh': '\033[0;1m', 'Gr': '\033[0m', 'Cy': '\033[0;36m', 'Bl': '\033[0;2m',
        'Ye': '\033[0;33m', 'Re': '\033[0;31m', 'Mage': '\033[0;35m',
        'Brand': '\033[0;36m', 'Reset': '\033[0m',
    },
    # 旧版高亮配色(亮绿正文),喜欢的可设 SPYEYES_THEME=classic 找回
    'classic': {
        'Wh': '\033[1;37m', 'Gr': '\033[1;32m', 'Cy': '\033[1;36m', 'Bl': '\033[30m',
        'Ye': '\033[1;33m', 'Re': '\033[1;31m', 'Mage': '\033[1;35m',
        'Brand': '\033[1;32m', 'Reset': '\033[0m',
    },
}
_COLOR_ATTRS = ('Bl', 'Re', 'Gr', 'Ye', 'Mage', 'Cy', 'Wh', 'Brand', 'Reset')


def _theme_name() -> str:
    """读 SPYEYES_THEME(可写进 ~/.spyeyes/env);未设置或不认识的值 → 'default'。"""
    name = (os.environ.get('SPYEYES_THEME') or '').strip().lower()
    return name if name in _THEMES else 'default'


class Color:
    enabled = _supports_color()
    Bl = Re = Gr = Ye = Mage = Cy = Wh = Brand = Reset = ''

    @classmethod
    def apply_theme(cls, name: str) -> None:
        """按主题名设置各颜色属性(终端不支持颜色时全部为空串)。"""
        palette = _THEMES.get(name, _THEMES['default'])
        for attr in _COLOR_ATTRS:
            setattr(cls, attr, palette[attr] if cls.enabled else '')

    @classmethod
    def disable(cls) -> None:
        for attr in _COLOR_ATTRS:
            setattr(cls, attr, '')
        cls.enabled = False


Color.apply_theme(_theme_name())


# ====================================================================
# HTTP
# ====================================================================
DEFAULT_TIMEOUT = 10
# Sherlock 风格的连接超时拆分：(connect=3s, read=超时秒数)
# 快速踢死 DNS/TCP 慢的 host，让长尾尾延迟显著降低
DEFAULT_HEADERS = {
    'User-Agent': (
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) '
        'AppleWebKit/537.36 (KHTML, like Gecko) '
        'Chrome/120.0.0.0 Safari/537.36'
    )
}

# 每线程一个 requests.Session，连接池复用 → 大幅减少重复 host
# 的 DNS/TCP/TLS 握手（如 *.tumblr.com / *.shopee.* / mercadolibre.*）
_thread_local = threading.local()
_SESSION_KEPT_HOSTS = 2        # 每个线程的 Session 最多为几个主机保留空闲连接
_FD_TARGET = 4096              # 启动时把「同时打开的文件 / 连接数」软上限提到这个值
_FD_RESERVED = 64              # 估算并发上限时,给 stdio / 日志 / DNS 等留的余量
_FD_PER_WORKER = _SESSION_KEPT_HOSTS + 1   # 每线程最多占用:保留的空闲连接 + 正在用的 1 条


def _fd_soft_limit() -> Optional[int]:
    """当前进程的文件描述符软上限;没有上限或系统不支持查询(Windows)时返回 None。"""
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, OSError, ValueError):
        return None
    return None if soft == resource.RLIM_INFINITY else soft


def _raise_fd_limit(target: int = _FD_TARGET) -> Optional[int]:
    """把文件描述符软上限提到 target(不超过硬上限),返回生效后的软上限。只影响本进程及其子进程。
    已经够高、系统不支持或提不上去时保持原样 —— 后面还有 _cap_workers 兜底。"""
    soft = _fd_soft_limit()
    if soft is None or soft >= target:
        return soft
    import resource
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    want = target if hard == resource.RLIM_INFINITY else min(target, hard)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (OSError, ValueError):
        return soft
    return want


def _cap_workers(max_workers: int) -> int:
    """按文件描述符上限收紧并发线程数:宁可慢一点,也不能让请求因为描述符用完而失败。"""
    limit = _fd_soft_limit()
    if limit is None:
        return max(1, max_workers)
    return max(1, min(max_workers, (limit - _FD_RESERVED) // _FD_PER_WORKER))


def _get_session() -> requests.Session:
    s = getattr(_thread_local, 'session', None)
    if s is None:
        s = requests.Session()
        s.headers.update(DEFAULT_HEADERS)
        # Session 是每线程一个,同一时刻只有一个请求在用它,所以每个主机留 1–2 条连接就够。
        # pool_connections 是「保留多少个不同主机的空闲连接」:扫用户名时每个平台都是不同主机,
        # 之前设成 200 等于 150 个线程把上千条用完的连接一直攥着不放,超过系统的文件描述符上限
        # (macOS 终端默认 256)后新请求全部失败,被误报成「网络错误」。
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=_SESSION_KEPT_HOSTS, pool_maxsize=_SESSION_KEPT_HOSTS, max_retries=0
        )
        s.mount('http://', adapter)
        s.mount('https://', adapter)
        _thread_local.session = s
    return s


def safe_get(url: str, *, timeout: float = DEFAULT_TIMEOUT, method: str = 'GET',
             stream: bool = False,
             connect_timeout: Optional[float] = None,
             **kwargs) -> Optional[requests.Response]:
    """带连接池复用 + 拆分超时的 HTTP 请求。
    method='HEAD' 时跳过 body 下载 —— 仅看 status_code 的平台用得上。
    stream=True 时调用方负责读取/关闭（用于早停 body 读）。

    connect_timeout: 建立 TCP/TLS 连接的上限。
      None(默认)= min(3s, timeout) — username 扫描场景需要快速踢死慢 host
      显式传值 — 给慢 OSINT 源(如 crt.sh 首次握手 5+s)足够时间(v1.4.3)"""
    extra_headers = kwargs.pop('headers', None) or {}
    try:
        session = _get_session()
        # 拆分 timeout:connect 上限可被显式覆盖
        if connect_timeout is None:
            connect_timeout = min(3.0, timeout)
        req_timeout = (connect_timeout, timeout)
        if method.upper() == 'HEAD':
            return session.head(url, timeout=req_timeout, headers=extra_headers, **kwargs)
        return session.get(url, timeout=req_timeout, headers=extra_headers, stream=stream, **kwargs)
    except (requests.exceptions.RequestException, ValueError, UnicodeError, OSError):
        # ValueError: urllib3.LocationParseError 等；UnicodeError: URL 编码失败；
        # OSError: 罕见网络层错误。统一返回 None 让调用方走 STATUS_NETWORK_ERROR
        return None


# ====================================================================
# 国家代码 → 中文名（仅 zh 模式下使用，180+ 国家/地区）
# ====================================================================
COUNTRY_ZH = {
    'AD': '安道尔', 'AE': '阿联酋', 'AF': '阿富汗', 'AG': '安提瓜和巴布达', 'AI': '安圭拉',
    'AL': '阿尔巴尼亚', 'AM': '亚美尼亚', 'AO': '安哥拉', 'AR': '阿根廷', 'AT': '奥地利',
    'AU': '澳大利亚', 'AZ': '阿塞拜疆', 'BA': '波黑', 'BB': '巴巴多斯', 'BD': '孟加拉',
    'BE': '比利时', 'BF': '布基纳法索', 'BG': '保加利亚', 'BH': '巴林', 'BI': '布隆迪',
    'BJ': '贝宁', 'BN': '文莱', 'BO': '玻利维亚', 'BR': '巴西', 'BS': '巴哈马',
    'BT': '不丹', 'BW': '博茨瓦纳', 'BY': '白俄罗斯', 'BZ': '伯利兹', 'CA': '加拿大',
    'CD': '刚果(金)', 'CF': '中非', 'CG': '刚果(布)', 'CH': '瑞士', 'CI': '科特迪瓦',
    'CL': '智利', 'CM': '喀麦隆', 'CN': '中国', 'CO': '哥伦比亚', 'CR': '哥斯达黎加',
    'CU': '古巴', 'CV': '佛得角', 'CY': '塞浦路斯', 'CZ': '捷克', 'DE': '德国',
    'DJ': '吉布提', 'DK': '丹麦', 'DM': '多米尼克', 'DO': '多米尼加', 'DZ': '阿尔及利亚',
    'EC': '厄瓜多尔', 'EE': '爱沙尼亚', 'EG': '埃及', 'ER': '厄立特里亚', 'ES': '西班牙',
    'ET': '埃塞俄比亚', 'FI': '芬兰', 'FJ': '斐济', 'FM': '密克罗尼西亚', 'FR': '法国',
    'GA': '加蓬', 'GB': '英国', 'GD': '格林纳达', 'GE': '格鲁吉亚', 'GH': '加纳',
    'GM': '冈比亚', 'GN': '几内亚', 'GQ': '赤道几内亚', 'GR': '希腊', 'GT': '危地马拉',
    'GW': '几内亚比绍', 'GY': '圭亚那', 'HK': '香港', 'HN': '洪都拉斯', 'HR': '克罗地亚',
    'HT': '海地', 'HU': '匈牙利', 'ID': '印度尼西亚', 'IE': '爱尔兰', 'IL': '以色列',
    'IN': '印度', 'IQ': '伊拉克', 'IR': '伊朗', 'IS': '冰岛', 'IT': '意大利',
    'JM': '牙买加', 'JO': '约旦', 'JP': '日本', 'KE': '肯尼亚', 'KG': '吉尔吉斯斯坦',
    'KH': '柬埔寨', 'KI': '基里巴斯', 'KM': '科摩罗', 'KN': '圣基茨和尼维斯', 'KP': '朝鲜',
    'KR': '韩国', 'KW': '科威特', 'KZ': '哈萨克斯坦', 'LA': '老挝', 'LB': '黎巴嫩',
    'LC': '圣卢西亚', 'LI': '列支敦士登', 'LK': '斯里兰卡', 'LR': '利比里亚', 'LS': '莱索托',
    'LT': '立陶宛', 'LU': '卢森堡', 'LV': '拉脱维亚', 'LY': '利比亚', 'MA': '摩洛哥',
    'MC': '摩纳哥', 'MD': '摩尔多瓦', 'ME': '黑山', 'MG': '马达加斯加', 'MH': '马绍尔群岛',
    'MK': '北马其顿', 'ML': '马里', 'MM': '缅甸', 'MN': '蒙古', 'MO': '澳门',
    'MR': '毛里塔尼亚', 'MT': '马耳他', 'MU': '毛里求斯', 'MV': '马尔代夫', 'MW': '马拉维',
    'MX': '墨西哥', 'MY': '马来西亚', 'MZ': '莫桑比克', 'NA': '纳米比亚', 'NE': '尼日尔',
    'NG': '尼日利亚', 'NI': '尼加拉瓜', 'NL': '荷兰', 'NO': '挪威', 'NP': '尼泊尔',
    'NR': '瑙鲁', 'NZ': '新西兰', 'OM': '阿曼', 'PA': '巴拿马', 'PE': '秘鲁',
    'PG': '巴布亚新几内亚', 'PH': '菲律宾', 'PK': '巴基斯坦', 'PL': '波兰', 'PT': '葡萄牙',
    'PW': '帕劳', 'PY': '巴拉圭', 'QA': '卡塔尔', 'RO': '罗马尼亚', 'RS': '塞尔维亚',
    'RU': '俄罗斯', 'RW': '卢旺达', 'SA': '沙特', 'SB': '所罗门群岛', 'SC': '塞舌尔',
    'SD': '苏丹', 'SE': '瑞典', 'SG': '新加坡', 'SI': '斯洛文尼亚', 'SK': '斯洛伐克',
    'SL': '塞拉利昂', 'SM': '圣马力诺', 'SN': '塞内加尔', 'SO': '索马里', 'SR': '苏里南',
    'SS': '南苏丹', 'ST': '圣多美和普林西比', 'SV': '萨尔瓦多', 'SY': '叙利亚', 'SZ': '斯威士兰',
    'TD': '乍得', 'TG': '多哥', 'TH': '泰国', 'TJ': '塔吉克斯坦', 'TL': '东帝汶',
    'TM': '土库曼斯坦', 'TN': '突尼斯', 'TO': '汤加', 'TR': '土耳其', 'TT': '特立尼达和多巴哥',
    'TV': '图瓦卢', 'TW': '台湾', 'TZ': '坦桑尼亚', 'UA': '乌克兰', 'UG': '乌干达',
    'US': '美国', 'UY': '乌拉圭', 'UZ': '乌兹别克斯坦', 'VC': '圣文森特和格林纳丁斯',
    'VE': '委内瑞拉', 'VN': '越南', 'VU': '瓦努阿图', 'WS': '萨摩亚', 'YE': '也门',
    'ZA': '南非', 'ZM': '赞比亚', 'ZW': '津巴布韦',
}


def country_zh(code: Optional[str], fallback: str = '') -> str:
    """中文国家名查表。en 模式下应直接用 API 的英文。"""
    if not code:
        return fallback
    return COUNTRY_ZH.get(code.upper(), fallback)


def localized_country(code: Optional[str], en_name: str) -> str:
    """根据当前语言返回本地化的国家名。"""
    if _lang == 'zh':
        zh = country_zh(code, '')
        return f"{zh} ({en_name})" if zh else en_name
    return en_name or t('msg.unknown')


# ====================================================================
# 通用打印工具
# ====================================================================
def display_width(s: str) -> int:
    """估算字符串在等宽终端中的显示宽度。
    覆盖：CJK / 全宽符号 / emoji（含 Astral Plane U+1F000+）/ 国旗 RIS 序列。
    国旗 emoji（U+1F1E6-U+1F1FF Regional Indicator Symbol）由两个 RIS 组成，
    多数终端渲染为宽度 2 —— 此实现按每对 RIS 算 width=2。"""
    width = 0
    skip_next = False
    for i, ch in enumerate(s):
        if skip_next:
            skip_next = False
            continue
        cp = ord(ch)
        # 国旗 emoji: 两个连续 RIS (U+1F1E6-U+1F1FF) 算宽 2（占下个字符）
        if 0x1F1E6 <= cp <= 0x1F1FF and i + 1 < len(s):
            next_cp = ord(s[i + 1])
            if 0x1F1E6 <= next_cp <= 0x1F1FF:
                width += 2
                skip_next = True
                continue
        # 标准 emoji 范围（Misc Symbols / Pictographs / Transport / Symbols）
        if (0x1F000 <= cp <= 0x1FFFF or 0x2600 <= cp <= 0x27BF):
            width += 2
            continue
        # CJK / Hangul / 全宽 ASCII / 全宽符号
        if (0x1100 <= cp <= 0x115F or 0x2E80 <= cp <= 0x9FFF or
                0xA000 <= cp <= 0xA4CF or 0xAC00 <= cp <= 0xD7A3 or
                0xF900 <= cp <= 0xFAFF or 0xFE30 <= cp <= 0xFE4F or
                0xFF00 <= cp <= 0xFF60 or 0xFFE0 <= cp <= 0xFFE6):
            width += 2
        else:
            width += 1
    return width


def _wrap_words(text: str, width: int) -> list[str]:
    """按显示宽度折行,只在空格处断开 —— 网址、域名不能从中间拆开,否则没法复制。"""
    lines = ['']
    for word in text.split(' '):
        joined = f'{lines[-1]} {word}' if lines[-1] else word
        if lines[-1] and display_width(joined) > width:
            lines.append(word)
        else:
            lines[-1] = joined
    return [line.replace('\u00a0', ' ') for line in lines]


def _clip(text: str, width: int) -> str:
    """截到指定显示宽度以内,截掉了东西时以「…」结尾。"""
    if display_width(text) <= width:
        return text
    while text and display_width(text) > width - 1:
        text = text[:-1]
    return text.rstrip() + '…'


def print_field(label: str, value: Any, *, width: int = 20, indent: str = ' ') -> None:
    pad = max(0, width - display_width(label))
    display_value = '' if value is None else _report_value(value) if isinstance(value, bool) else str(value)
    if sys.stdout.isatty():         # 一行放不下时续行与值对齐;输出到管道 / 文件时保持一行,方便脚本处理
        start = display_width(indent) + max(width, display_width(label)) + 3
        room = shutil.get_terminal_size().columns - start
        if room >= 20:
            display_value = f"\n{' ' * start}".join(_wrap_words(display_value, room))
    print(f"{indent}{Color.Wh}{label}{' ' * pad} :{Color.Gr} {display_value}{Color.Reset}")


def clear_screen() -> None:
    """v1.5.0:用 ANSI 转义替代 os.system('cls'/'clear') —
    跨平台 + 无子进程开销(Windows 10+ 默认支持 ANSI)。"""
    if sys.stdout.isatty():
        sys.stdout.write('\033[2J\033[H')
        sys.stdout.flush()


# ====================================================================
# 核心查询：IP
# ====================================================================
def _special_ip_kind(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> Optional[str]:
    """不在公网上使用的地址属于哪一类(翻译 key);公网地址返回 None。"""
    if ip.is_loopback:
        return 'ip.kind_loopback'
    if ip.is_multicast:
        return 'ip.kind_multicast'
    if ip.is_link_local:
        return 'ip.kind_link_local'
    if ip.version == 4 and ip in ipaddress.ip_network('100.64.0.0/10'):
        return 'ip.kind_cgnat'
    private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16') if ip.version == 4 else ('fc00::/7',)
    if any(ip in ipaddress.ip_network(net) for net in private):
        return 'ip.kind_private'
    return None if ip.is_global else 'ip.kind_reserved'


def track_ip(ip: str) -> dict:
    # 空输入会让 ipwho.is 返回调用方自己的 IP，这是误导性行为，必须早返回
    ip = (ip or '').strip()
    if not ip:
        return {'_error': t('err.empty_input')}
    # SSRF 防护：拒绝非合法 IPv4/IPv6（防止 "8.8.8.8?key=leak" 污染 query
    # 或 "../admin" 路径穿越，即便 ipwho.is 自身能拒绝，也避免暴露异常信息）
    try:
        parsed_ip = ipaddress.ip_address(ip)
    except ValueError:
        return {'_error': t('err.invalid_ip', ip=ip)}
    # IPv6 scope_id（如 'fe80::1%eth0'）会让 URL 含 % 触发 urllib3 解析错误
    # → safe_get 返回 None → 用户得到「网络错误」误导。直接拒绝。
    if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.scope_id:
        return {'_error': t('err.invalid_ip', ip=ip)}
    if kind := _special_ip_kind(parsed_ip):
        return {'_error': t('err.ip_not_public', ip=ip, kind=t(kind))}
    resp = safe_get(f"https://ipwho.is/{ip}")
    if resp is None:
        return {'_error': t('err.network')}
    try:
        data = resp.json()
    except ValueError:
        return {'_error': t('err.non_json')}
    if not isinstance(data, dict):
        return {'_error': t('err.non_json')}
    if data.get('success') is False:
        return {'_error': str(data.get('message') or t('err.unknown_api'))}
    return data


# ---- 本机 IP:开着代理 / VPN 时,普通请求只能看到代理的出口。要拿到真实 IP,得把连接绑定到物理网卡,
# 绕过虚拟网卡和系统代理(实测:TUN 模式下只是「不用系统代理」仍会被接管)。
_TUNNEL_NAME_RE = re.compile(r'(?:utun|tun|tap|wg|ppp|ipsec|zt|tailscale|nordlynx|proton|mullvad|gpd|cscotun|awdl|llw|lo)\w*', re.I)
_FAKE_IP_NET = ipaddress.ip_network('198.18.0.0/15')    # 代理软件 TUN / fake-ip 模式习惯用的地址段
_STUN_SERVERS = (('stun.cloudflare.com', 3478), ('stun.l.google.com', 19302), ('stun.miwifi.com', 3478))
_DIRECT_TIMEOUT = 5.0


class _Route(NamedTuple):
    """一张能直接上网的物理网卡。options 是让套接字只走这张网卡的设置(Windows 上改为绑定来源地址 source)。"""
    name: str
    options: tuple = ()
    source: str = ''


def _run_quiet(cmd: list) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def _physical_routes() -> list:
    """有默认路由的物理网卡(排除 VPN / 代理的虚拟网卡),按系统给出的顺序。拿不到时返回空列表。"""
    if sys.platform == 'win32':
        # 0.0.0.0  0.0.0.0  网关  本机地址  跃点数;虚拟网卡的网关一栏是 On-link,不是地址
        table = _run_quiet(['route', 'print', '-4'])
        found = re.findall(r'^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+[\d.]+\s+([\d.]+)\s', table, re.M)
        return [_Route(ip, source=ip) for ip in dict.fromkeys(found) if ipaddress.ip_address(ip) not in _FAKE_IP_NET]
    if sys.platform.startswith('linux'):
        try:
            with open('/proc/net/route', encoding='ascii', errors='replace') as f:
                names = [line.split()[0] for line in f.readlines()[1:] if line.split()[1:2] == ['00000000']]
        except OSError:
            names = []
    else:
        lines = [line.split() for line in _run_quiet(['netstat', '-rn', '-f', 'inet']).splitlines()]
        names = [line[3] for line in lines if line[:1] == ['default'] and len(line) > 3]
    routes = []
    for name in dict.fromkeys(names):
        if _TUNNEL_NAME_RE.fullmatch(name):
            continue
        try:
            option = ((socket.SOL_SOCKET, 25, name.encode() + b'\0') if sys.platform.startswith('linux')      # SO_BINDTODEVICE
                      else (socket.IPPROTO_IP, 25, struct.pack('I', socket.if_nametoindex(name))))           # IP_BOUND_IF
        except OSError:
            continue
        routes.append(_Route(name, (option,)))
    return routes


def _direct_udp(route: _Route, host: str, port: int) -> socket.socket:
    """走指定物理网卡的 UDP 套接字,已连接到对方(只收得到对方的回包)。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2.0)
        for option in route.options:
            sock.setsockopt(*option)
        if route.source:
            sock.bind((route.source, 0))
        sock.connect((host, port))
    except OSError:
        sock.close()
        raise
    return sock


def _direct_resolve(route: _Route, host: str) -> str:
    """不经代理解析域名 → IPv4。先问系统;代理软件返回假地址(fake-ip)时,直接向公共 DNS 查询。查不到返回空串。"""
    try:
        ip = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        if ipaddress.ip_address(ip) not in _FAKE_IP_NET:
            return str(ip)
    except (OSError, ValueError):
        pass
    if not HAS_DNS:
        return ''
    for server in ('1.1.1.1', '8.8.8.8', '223.5.5.5'):
        try:
            with _direct_udp(route, server, 53) as sock:
                query = dns.message.make_query(host, 'A')
                sock.send(query.to_wire())
                answer = dns.message.from_wire(sock.recv(4096))
            if answer.id == query.id:
                for rrset in answer.answer:
                    for item in rrset:
                        if item.rdtype == dns.rdatatype.A:
                            return str(item.address)
        except (OSError, dns.exception.DNSException):
            continue
    return ''


def _stun_ip(route: _Route) -> str:
    """向 STUN 服务器(网络电话用来查自己公网地址的标准服务)问本机的公网 IPv4。查不到返回空串。"""
    for host, port in _STUN_SERVERS:
        ip = _direct_resolve(route, host)
        if not ip:
            continue
        try:
            with _direct_udp(route, ip, port) as sock:
                ticket = os.urandom(12)
                sock.send(struct.pack('!HHI', 0x0001, 0, 0x2112A442) + ticket)
                reply = sock.recv(1024)
        except OSError:
            continue
        found = _parse_stun(reply, ticket)
        if found:
            return found
    return ''


def _parse_stun(reply: bytes, ticket: bytes) -> str:
    """STUN 回包 → 公网 IPv4。不是对这次请求的回答、或没有地址时返回空串。"""
    if len(reply) < 20 or reply[:2] != b'\x01\x01' or reply[8:20] != ticket:
        return ''
    at = 20
    while at + 4 <= len(reply):
        kind, size = struct.unpack('!HH', reply[at:at + 4])
        value = reply[at + 4:at + 4 + size]
        if kind in (0x0001, 0x0020) and len(value) >= 8 and value[1] == 1:      # MAPPED / XOR-MAPPED-ADDRESS,IPv4
            number = struct.unpack('!I', value[4:8])[0] ^ (0x2112A442 if kind == 0x0020 else 0)
            return str(ipaddress.IPv4Address(number))
        at += 4 + size + (-size % 4)
    return ''


def _direct_ip_info(route: _Route) -> dict:
    """不经代理访问 ipwho.is,得到真实 IP 及归属地。查不到返回空字典。
    不能改成「通过代理去查真实 IP 的归属地」:那样等于告诉对方这两个 IP 是同一个人。"""
    host = 'ipwho.is'
    ip = _direct_resolve(route, host)
    if not ip:
        return {}
    try:
        with urllib3.HTTPSConnectionPool(
                ip, 443, server_hostname=host, assert_hostname=host, cert_reqs='CERT_REQUIRED', ca_certs=requests.utils.DEFAULT_CA_BUNDLE_PATH,
                socket_options=list(route.options), source_address=(route.source, 0) if route.source else None,
                timeout=urllib3.Timeout(connect=3.0, read=_DIRECT_TIMEOUT), retries=False) as pool:
            data = json.loads(pool.request('GET', '/', headers={**DEFAULT_HEADERS, 'Host': host}).data)
    except (OSError, ValueError, urllib3.exceptions.HTTPError):
        return {}
    return data if isinstance(data, dict) and data.get('success') is not False else {}


def _exit_ip(url: str) -> str:
    """从只返回一个 IP 的服务取本机出口 IP(走当前的网络设置,包括代理)。取不到返回空串。"""
    resp = safe_get(url, timeout=6)
    if resp is None or resp.status_code != 200:
        return ''
    try:
        return str(ipaddress.ip_address(resp.text.strip()))
    except ValueError:
        return ''


def _ip_brief(ip: str, info: dict) -> dict:
    """归属地查询结果 → 本机 IP 报告用的几项。"""
    raw = info.get('connection')
    conn: dict = raw if isinstance(raw, dict) else {}
    brief = {'ip': ip, 'country': info.get('country'), 'country_code': info.get('country_code'), 'region': info.get('region'),
             'city': info.get('city'), 'isp': conn.get('isp') or conn.get('org'), 'asn': conn.get('asn')}
    return {k: v for k, v in brief.items() if v not in (None, '')}


def _proxy_hint(routes: list) -> str:
    """看得出来的代理方式:'tun'(虚拟网卡)/ 'system'(系统代理或环境变量)/ ''。"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(('8.8.8.8', 53))       # UDP connect 不发包,只是让系统选出网卡
            used = sock.getsockname()[0]
        if ipaddress.ip_address(used) in _FAKE_IP_NET or (routes and used not in {_lan_ip(r) for r in routes}):
            return 'tun'
    except (OSError, ValueError):
        pass
    return 'system' if any(k in urllib.request.getproxies() for k in ('http', 'https', 'all', 'socks')) else ''


def _lan_ip(route: _Route) -> str:
    """这张网卡在局域网里的地址。"""
    try:
        with _direct_udp(route, '8.8.8.8', 53) as sock:
            return str(sock.getsockname()[0])
    except OSError:
        return ''


def lookup_my_ip(direct: bool = True) -> dict:
    """本机 IP。开着代理 / VPN 时分开给出「网站看到的」和「真实的」。

    返回 {'ip': 出口 IP, 'proxied': True/False/None(看不出来), 'via': 'tun'/'system'/'',
          'exit': {...归属}, 'real': {...归属}, 'ipv6': {...}, 'ipv6_leak': bool, 'lan_ip': …, 'interface': …}
    direct=False 时不做绕过代理的直连查询(不想让真实 IP 碰到任何外部服务时用)。"""
    routes = _physical_routes()[:3] if direct else []
    with ThreadPoolExecutor(max_workers=4 + 2 * len(routes)) as ex:
        v4 = ex.submit(lambda: _exit_ip('https://api.ipify.org/') or _exit_ip('https://checkip.amazonaws.com/'))
        v6 = ex.submit(_exit_ip, 'https://api6.ipify.org/')
        infos = [(r, ex.submit(_direct_ip_info, r), ex.submit(_stun_ip, r)) for r in routes]
        exit_ip, ipv6 = v4.result(), v6.result()
        exit_info = ex.submit(track_ip, exit_ip) if exit_ip else None
        v6_info = ex.submit(track_ip, ipv6) if ipv6 else None
        real: dict = {}
        lan: tuple = ('', '')
        for route, info, stun in infos:
            found = info.result()
            ip = str(found.get('ip') or '') or stun.result()
            if ip and ':' not in ip:
                real, lan = _ip_brief(ip, found), (route.name, _lan_ip(route))
                break
        out: dict = {'ip': exit_ip or ipv6 or None}
        if not out['ip']:
            out['_error'] = t('err.network')
        out['proxied'] = None if not (real and exit_ip) else real['ip'] != exit_ip
        out['via'] = _proxy_hint(routes)
        out['exit'] = _ip_brief(exit_ip, exit_info.result()) if exit_info else {}
        out['real'] = real
        out['ipv6'] = _ip_brief(ipv6, v6_info.result()) if v6_info and v6.result() != exit_ip else {}
    # IPv6 没跟着走代理:归属和真实网络相同,等于把真实位置告诉了支持 IPv6 的网站
    out['ipv6_leak'] = bool(out['proxied'] and real.get('asn') and out['ipv6'].get('asn') == real['asn'])
    if lan[1]:
        out['interface'], out['lan_ip'] = lan
    return out


# ====================================================================
# 核心查询：电话号码
# ====================================================================
_PHONE_TYPE_KEY = {
    phonenumbers.PhoneNumberType.MOBILE:               'phone.mobile',
    phonenumbers.PhoneNumberType.FIXED_LINE:           'phone.fixed',
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: 'phone.fixed_or_mobile',
    phonenumbers.PhoneNumberType.TOLL_FREE:            'phone.toll_free',
    phonenumbers.PhoneNumberType.PREMIUM_RATE:         'phone.premium',
    phonenumbers.PhoneNumberType.SHARED_COST:          'phone.shared_cost',
    phonenumbers.PhoneNumberType.VOIP:                 'phone.voip',
    phonenumbers.PhoneNumberType.PERSONAL_NUMBER:      'phone.personal',
    phonenumbers.PhoneNumberType.PAGER:                'phone.pager',
    phonenumbers.PhoneNumberType.UAN:                  'phone.uan',
    phonenumbers.PhoneNumberType.VOICEMAIL:            'phone.voicemail',
    phonenumbers.PhoneNumberType.UNKNOWN:              'phone.unknown',
}


# v1.3.2:实时运营商查询(HLR-aware)
# 解决 phonenumbers 不感知 MNP(号码携带)的根本局限。
# Provider 接口设计:每个 provider 接 (e164_number, api_key) 返回 {'carrier': str, 'mcc_mnc': str|None} 或抛异常。


def _phone_provider_numverify(e164: str, api_key: str) -> dict:
    """numverify.com 实时运营商查询 (free tier 100/月)。返回 {'carrier': str, ...}。
    Numverify 的 carrier 字段对 MNP 携号转网比 phonenumbers 准很多。"""
    # numverify 接受不带 + 的 E.164
    num = e164.lstrip('+')
    url = f'https://apilayer.net/api/validate?access_key={api_key}&number={num}'
    resp = safe_get(url, timeout=10)
    if resp is None or resp.status_code != 200:
        # 必须 `is not None`:requests.Response.__bool__ 返回 resp.ok,
        # 4xx/5xx 响应是 falsy → 旧写法 `if resp` 会把 HTTP 500 报成 "no response"
        raise RuntimeError(f'HTTP {resp.status_code if resp is not None else "no response"}')
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException) as e:
        raise RuntimeError(f'non-JSON response: {e}') from e
    if not isinstance(data, dict):
        raise RuntimeError('unexpected response shape')
    if data.get('success') is False:
        err = data.get('error', {})
        raise RuntimeError(f'API error: {err.get("info", err.get("type", "unknown"))}')
    return {'carrier': (data.get('carrier') or '').strip() or None}


# 可扩展:以后加 numlookupapi / abstractapi 等 provider
_PHONE_PROVIDERS = {
    'numverify': _phone_provider_numverify,
}


def _resolve_phone_realtime(e164: str) -> Optional[dict]:
    """读 SPYEYES_PHONE_API_KEY=provider:key 环境变量并调用对应 provider。
    返回 dict(成功)、None(未配置)、{'_error': str}(失败)。"""
    env = (os.environ.get('SPYEYES_PHONE_API_KEY') or '').strip()
    if not env or ':' not in env:
        return None
    provider, _, key = env.partition(':')
    provider = provider.strip().lower()
    key = key.strip()
    if not provider or not key:
        return None
    fn = _PHONE_PROVIDERS.get(provider)
    if fn is None:
        return {'_error': f'unsupported provider: {provider!r}, valid: {list(_PHONE_PROVIDERS)}'}
    try:
        return fn(e164, key)
    except Exception as e:
        return {'_error': str(e)}


def track_phone(number: str, default_region: str = 'CN', *,
                lookup_realtime: Optional[bool] = None) -> dict:
    """解析电话号码。
    - 默认基于 phonenumbers 静态号段映射(carrier 字段是号段原始分配方,不感知 MNP)
    - 设 SPYEYES_PHONE_API_KEY=provider:key 自动启用实时 HLR 查询
      (carrier_realtime 字段补充准确数据;失败优雅降级,不影响主流程)
    - lookup_realtime=True/False 显式覆盖 env var 决策
    """
    # 归属地 / 运营商 / 时区数据表导入要 ~120 ms(geocoder 占大头),只有查电话才需要,
    # 放在函数内,不拖慢其它命令的启动
    from phonenumbers import carrier, geocoder, timezone
    try:
        parsed = phonenumbers.parse(number, default_region)
    except NumberParseException as e:
        return {'_error': t('err.parse_phone', e=e)}

    # `parse('+1')` 等形似号码会成功但 is_possible_number=False；返回 _error
    # 避免 _record_history 把它记为成功
    if not phonenumbers.is_possible_number(parsed):
        return {'_error': t('err.phone_invalid')}

    lib_lang = 'zh' if _lang == 'zh' else 'en'
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    block_carrier = (carrier.name_for_number(parsed, lib_lang)
                     or carrier.name_for_number(parsed, 'en')
                     or t('msg.unknown'))

    location = geocoder.description_for_number(parsed, lib_lang)
    precise = geocoder.description_for_number(parsed, 'en')
    country = geocoder.country_name_for_number(parsed, 'en')
    if lib_lang == 'zh' and precise not in ('', country, location) and location == geocoder.country_name_for_number(parsed, 'zh'):
        location = precise          # 中文数据只到国家一级(如美国号码),英文的精确到城市
    result: dict = {
        'location':      location or t('msg.unknown'),
        'country':       country,
        'region_code':   phonenumbers.region_code_for_number(parsed) or t('msg.unknown'),
        'timezones':     ', '.join(z for z in timezone.time_zones_for_number(parsed) if z != 'Etc/Unknown') or t('msg.unknown'),
        # carrier 现在明确是「号段所属」(block-allocated),carrier_note 提示用户
        'carrier':       block_carrier,
        'carrier_note':  t('phone.mnp_note'),
        'is_valid':      phonenumbers.is_valid_number(parsed),
        'is_possible':   phonenumbers.is_possible_number(parsed),
        'international': phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        'mobile_dial':   phonenumbers.format_number_for_mobile_dialing(parsed, default_region, with_formatting=True),
        'national':      parsed.national_number,
        'e164':          e164,
        'country_code':  parsed.country_code,
        'number_type':   t(_PHONE_TYPE_KEY.get(phonenumbers.number_type(parsed), 'phone.other')),
    }

    # 实时 HLR 查询(可选;失败优雅降级)
    # lookup_realtime=False 显式禁用;True 强制启用(无 key 也尝试 = 报 None)
    # None(默认)= 看 env var 决定
    if lookup_realtime is False:
        return result
    rt = _resolve_phone_realtime(e164)
    if rt is None:
        # 未配置 API key,不影响主流程;hint 让用户知道可启用
        result['carrier_realtime'] = None
        result['carrier_realtime_hint'] = t('phone.realtime_hint')
    elif '_error' in rt:
        result['carrier_realtime'] = None
        result['carrier_realtime_error'] = t('phone.realtime_failed', err=rt['_error'])
    else:
        result['carrier_realtime'] = rt.get('carrier') or t('msg.unknown')
    return result


# ====================================================================
# 核心查询：用户名扫描
# ====================================================================
class Platform(NamedTuple):
    """单个社交/网站平台定义。

    怎么算「有这个用户」:HTTP 200,并且响应里没有 not_found、有 must_contain(写了才要求)。
    只有 404 / 410(以及 absent 里列的状态码)算「没有」;其它状态码是站点拒绝回答或出了故障,
    不能当成「没有」—— 见 _check_username。
    两种模式里都可以写 `{username}`,判定时换成要查的名字。"""
    name: str
    url: str                  # 给人看的主页地址(结果、报告里的链接)
    category: str             # 用于分组显示，见 CATEGORY_ORDER
    not_found: tuple = ()     # 字节模式列表，命中其中之一即视为「未找到」
    must_contain: tuple = ()  # 字节模式列表，至少命中一个才视为「找到」
    regex_check: str = ''     # Sherlock 风格：username 必须匹配此正则才发请求；不匹配 = invalid
    probe: str = ''           # 实际请求的地址(主页分辨不了真假时改问公开接口);空 = 直接请求 url
    headers: tuple = ()       # 请求时额外带的头:((名, 值), …)
    absent: tuple = ()        # 404 / 410 之外,该站用来表示「没有这个用户」的状态码
    redirect: bool = False    # 用户不存在时会跳到一个不带用户名的地址(首页、列表页)
    hit_only: bool = False    # 只有「有」可信;没查到可能只是没公开(如 Facebook 个人账号)


# 精选平台:主流站点和中文 / 西语站点,手工维护,每一条都用真实账号和乱码名实测过。
# 排在前面的先显示。主页分辨不了真假(登录墙、单页应用)的站点用 probe 改问它自己的公开接口。
# 不收「地址里要的是数字编号而不是用户名」的站点(虎扑、牛客、简书……):按用户名永远查不到,
# 报「未找到」就是误导。
_CONSENT_COOKIE = (('Cookie', 'SOCS=CAI; CONSENT=YES+1'),)   # 跳过 YouTube 在欧盟的 Cookie 同意页

PLATFORMS = [
    # ---- 代码与开发 / Code & Dev ----
    Platform('GitHub',           'https://github.com/{}',                      'code'),
    Platform('GitLab',           'https://gitlab.com/{}',                      'code', (b'[]',),
             probe='https://gitlab.com/api/v4/users?username={}'),
    Platform('Bitbucket',        'https://bitbucket.org/{}/',                  'code'),
    Platform('Codeberg',         'https://codeberg.org/{}',                    'code', probe='https://codeberg.org/{}.rss'),
    Platform('Sourcehut',        'https://sr.ht/~{}',                          'code'),
    Platform('DEV.to',           'https://dev.to/{}',                          'code'),
    Platform('Hashnode',         'https://hashnode.com/@{}',                   'code', (b'user not found',)),
    Platform('HackerNews',       'https://news.ycombinator.com/user?id={}',    'code', (b'no such user',)),
    Platform('Lobsters',         'https://lobste.rs/u/{}',                     'code'),
    Platform('LeetCode',         'https://leetcode.com/u/{}/',                 'code', must_contain=(b'"matcheduser":{',),
             probe='https://leetcode.com/graphql?query=query%7BmatchedUser(username:%22{}%22)%7Busername%7D%7D',
             headers=(('Referer', 'https://leetcode.com/'),)),
    Platform('Codeforces',       'https://codeforces.com/profile/{}',          'code',
             probe='https://codeforces.com/api/user.info?handles={}', absent=(400,)),
    Platform('AtCoder',          'https://atcoder.jp/users/{}',                'code'),
    Platform('HackerRank',       'https://www.hackerrank.com/{}',              'code', (b'something went wrong',)),
    Platform('CodePen',          'https://codepen.io/{}',                      'code'),
    Platform('Replit',           'https://replit.com/@{}',                     'code'),
    Platform('CodeSandbox',      'https://codesandbox.io/u/{}',                'code'),
    Platform('Codewars',         'https://www.codewars.com/users/{}',          'code'),
    Platform('NPM',              'https://www.npmjs.com/~{}',                  'code', (b'"total":0',),
             probe='https://registry.npmjs.org/-/v1/search?text=maintainer:{}&size=1'),
    Platform('PyPI',             'https://pypi.org/user/{}/',                  'code', must_contain=(b'profile of',)),
    Platform('RubyGems',         'https://rubygems.org/profiles/{}',           'code'),
    Platform('Crates.io',        'https://crates.io/users/{}',                 'code', probe='https://crates.io/api/v1/users/{}'),
    Platform('Docker Hub',       'https://hub.docker.com/u/{}',                'code', probe='https://hub.docker.com/v2/users/{}/'),
    Platform('HuggingFace',      'https://huggingface.co/{}',                  'code'),
    Platform('Kaggle',           'https://www.kaggle.com/{}',                  'code', must_contain=(b'property="og:username"',)),
    Platform('Gitee',            'https://gitee.com/{}',                       'code'),

    # ---- 社交网络 / Social ----
    Platform('Facebook',         'https://www.facebook.com/{}',                'social',
             must_contain=(b'facebook.com/{username}?ref=embed_page',), hit_only=True,
             probe='https://www.facebook.com/plugins/page.php?href=https%3A%2F%2Fwww.facebook.com%2F{}'),
    Platform('Instagram',        'https://www.instagram.com/{}/',              'social',
             probe='https://www.instagram.com/api/v1/users/web_profile_info/?username={}',
             headers=(('x-ig-app-id', '936619743392459'),)),
    Platform('X (Twitter)',      'https://x.com/{}',                           'social', regex_check=r'[A-Za-z0-9_]{1,15}',
             probe='https://publish.twitter.com/oembed?url=https://twitter.com/{}'),
    Platform('Threads',          'https://www.threads.net/@{}',                'social', (b'<title>threads \xe2\x80\xa2 log in</title>',),
             headers=(('Sec-Fetch-Mode', 'navigate'),)),
    Platform('LinkedIn',         'https://www.linkedin.com/in/{}',             'social'),
    Platform('Telegram',         'https://t.me/{}',                            'social', regex_check=r'[A-Za-z0-9_]{4,32}',
             not_found=(b'<meta name="robots" content="noindex, nofollow">',)),
    Platform('Snapchat',         'https://www.snapchat.com/@{}',               'social'),
    Platform('Bluesky',          'https://bsky.app/profile/{}.bsky.social',    'social', regex_check=r'[A-Za-z0-9-]{3,63}',
             probe='https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social', absent=(400,)),
    Platform('Mastodon',         'https://mastodon.social/@{}',                'social'),
    Platform('Pinterest',        'https://www.pinterest.com/{}/',              'social',
             probe='https://www.pinterest.com/oembed.json?url=https://www.pinterest.com/{}/', absent=(400,)),
    Platform('Tumblr',           'https://{}.tumblr.com',                      'social',
             probe='https://{}.tumblr.com/api/read/json?num=0'),
    Platform('VK',               'https://vk.com/{}',                          'social'),
    Platform('OK.ru',            'https://ok.ru/{}',                           'social'),
    Platform('Plurk',            'https://www.plurk.com/{}',                   'social', (b'user not found!',)),
    Platform('Keybase',          'https://keybase.io/{}',                      'social'),
    Platform('Gravatar',         'https://gravatar.com/{}',                    'social'),

    # ---- 论坛 / Forums ----
    Platform('Reddit',           'https://www.reddit.com/user/{}',             'forum', must_contain=(b'"name":',),
             probe='https://www.reddit.com/user/{}/about.json'),
    Platform('Quora',            'https://www.quora.com/profile/{}',           'forum', (b'page not found',)),
    Platform('Disqus',           'https://disqus.com/by/{}/',                  'forum'),
    Platform('Habr',             'https://habr.com/ru/users/{}/',              'forum'),

    # ---- 视频 / Video ----
    Platform('YouTube',          'https://www.youtube.com/@{}',                'video', headers=_CONSENT_COOKIE),
    Platform('TikTok',           'https://www.tiktok.com/@{}',                 'video', regex_check=r'[A-Za-z0-9_.]{2,24}',
             probe='https://www.tiktok.com/oembed?url=https://www.tiktok.com/@{}', absent=(400,)),
    Platform('Twitch',           'https://www.twitch.tv/{}',                   'video',
             (b'twitch is the world&#39;s leading video platform and community for gamers.',)),
    Platform('Kick',             'https://kick.com/{}',                        'video', probe='https://kick.com/api/v2/channels/{}'),
    Platform('Vimeo',            'https://vimeo.com/{}',                       'video'),
    Platform('DailyMotion',      'https://www.dailymotion.com/{}',             'video', probe='https://api.dailymotion.com/user/{}'),
    Platform('Rumble',           'https://rumble.com/user/{}',                 'video'),
    Platform('Odysee',           'https://odysee.com/@{}',                     'video',
             must_contain=(b'<link rel="canonical" href="https://odysee.com/@',)),

    # ---- 音乐 / Music ----
    Platform('SoundCloud',       'https://soundcloud.com/{}',                  'music'),
    Platform('Last.fm',          'https://www.last.fm/user/{}',                'music'),
    Platform('Bandcamp',         'https://bandcamp.com/{}',                    'music'),
    Platform('Mixcloud',         'https://www.mixcloud.com/{}/',               'music', probe='https://api.mixcloud.com/{}/'),
    Platform('ReverbNation',     'https://www.reverbnation.com/{}',            'music'),
    Platform('AudioMack',        'https://audiomack.com/{}',                   'music', must_contain=(b'artistinfo-name-wrapper',)),
    Platform('BandLab',          'https://www.bandlab.com/{}',                 'music', probe='https://www.bandlab.com/api/v1.3/users/{}'),

    # ---- 写作 / Writing ----
    Platform('Medium',           'https://medium.com/@{}',                     'writing', probe='https://medium.com/feed/@{}'),
    Platform('Substack',         'https://{}.substack.com',                    'writing'),
    Platform('WordPress',        'https://{}.wordpress.com',                   'writing'),
    Platform('Wattpad',          'https://www.wattpad.com/user/{}',            'writing', probe='https://www.wattpad.com/api/v3/users/{}', absent=(400,)),
    Platform('AO3',              'https://archiveofourown.org/users/{}',       'writing'),
    Platform('about.me',         'https://about.me/{}',                        'writing'),

    # ---- 艺术与设计 / Art & Design ----
    Platform('DeviantArt',       'https://www.deviantart.com/{}',              'art'),
    Platform('ArtStation',       'https://www.artstation.com/{}',              'art', probe='https://www.artstation.com/api/v2/user_profiles/{}.json'),
    Platform('Behance',          'https://www.behance.net/{}',                 'art'),
    Platform('Dribbble',         'https://dribbble.com/{}',                    'art'),
    Platform('Unsplash',         'https://unsplash.com/@{}',                   'art'),
    Platform('Flickr',           'https://www.flickr.com/people/{}',           'art'),
    Platform('Newgrounds',       'https://{}.newgrounds.com',                  'art'),
    Platform('Etsy',             'https://www.etsy.com/people/{}',             'art'),
    Platform('Goodreads',        'https://www.goodreads.com/{}',               'art'),
    Platform('Letterboxd',       'https://letterboxd.com/{}',                  'art', probe='https://letterboxd.com/{}/rss/'),

    # ---- 游戏 / Gaming ----
    Platform('Steam',            'https://steamcommunity.com/id/{}',           'gaming', (b'the specified profile could not be found',)),
    Platform('Itch.io',          'https://{}.itch.io',                         'gaming'),
    Platform('Roblox',           'https://www.roblox.com/search/users?keyword={}', 'gaming', regex_check=r'[A-Za-z0-9_]{3,20}',
             must_contain=(b'username is already in use',),
             probe='https://auth.roblox.com/v1/usernames/validate?username={}&birthday=2000-01-01&context=Signup'),
    Platform('Speedrun.com',     'https://www.speedrun.com/users/{}',          'gaming', (b'"data":[]',),
             probe='https://www.speedrun.com/api/v1/users?lookup={}'),
    Platform('Chess.com',        'https://www.chess.com/member/{}',            'gaming', (b'username is valid',),
             probe='https://www.chess.com/callback/user/valid?username={}'),
    Platform('Lichess',          'https://lichess.org/@/{}',                   'gaming', probe='https://lichess.org/api/user/{}'),
    Platform('MyAnimeList',      'https://myanimelist.net/profile/{}',         'gaming'),
    Platform('BoardGameGeek',    'https://boardgamegeek.com/user/{}',          'gaming', (b'"isvalid":true',),
             probe='https://api.geekdo.com/api/accounts/validate/username?username={}'),

    # ---- 创作者经济 / Creator ----
    Platform('Patreon',          'https://www.patreon.com/{}',                 'funding'),
    Platform('Buy Me A Coffee',  'https://www.buymeacoffee.com/{}',            'funding'),
    Platform('Ko-fi',            'https://ko-fi.com/{}',                       'funding'),
    Platform('OpenCollective',   'https://opencollective.com/{}',              'funding'),
    Platform('Liberapay',        'https://liberapay.com/{}/',                  'funding', probe='https://liberapay.com/{}/public.json'),
    Platform('Wellfound',        'https://wellfound.com/u/{}',                 'funding'),
    Platform('Indie Hackers',    'https://www.indiehackers.com/{}',            'funding'),
    Platform('Product Hunt',     'https://www.producthunt.com/@{}',            'funding'),

    # ---- 中文平台 / Chinese ----
    Platform('哔哩哔哩 Bilibili', 'https://search.bilibili.com/upuser?keyword={}', 'chinese',
             must_contain=(b'"uname":"{username}"',), hit_only=True,
             probe='https://api.bilibili.com/x/web-interface/search/type?search_type=bili_user&keyword={}',
             headers=(('Cookie', 'buvid3=1'), ('Referer', 'https://search.bilibili.com/'))),
    Platform('微博 Weibo',        'https://weibo.com/n/{}',                     'chinese'),
    Platform('知乎 Zhihu',        'https://www.zhihu.com/people/{}',            'chinese',
             probe='https://api.zhihu.com/books/people/{}/publications?offset=0&limit=5'),
    Platform('豆瓣 Douban',       'https://www.douban.com/people/{}/',          'chinese',
             probe='https://m.douban.com/rexxar/api/v2/user/{}', headers=(('Referer', 'https://m.douban.com/'),)),
    Platform('百度贴吧 Tieba',    'https://tieba.baidu.com/home/main?un={}',    'chinese', must_contain=(b'"no":0,',),
             probe='https://tieba.baidu.com/home/get/panel?ie=utf-8&un={}'),
    Platform('CSDN',              'https://blog.csdn.net/{}',                   'chinese', probe='https://blog.csdn.net/{}/article/list/1'),
    Platform('V2EX',              'https://v2ex.com/member/{}',                 'chinese', probe='https://www.v2ex.com/api/members/show.json?username={}'),
    Platform('力扣 LeetCode-CN',  'https://leetcode.cn/u/{}/',                  'chinese', must_contain=(b'"useravatar"',)),
    Platform('博客园 Cnblogs',    'https://www.cnblogs.com/{}/',                'chinese'),
    Platform('SegmentFault 思否', 'https://segmentfault.com/u/{}',              'chinese'),
    Platform('51CTO 博客',        'https://blog.51cto.com/{}',                  'chinese'),
    Platform('Dcard 狄卡',        'https://www.dcard.tw/@{}',                   'chinese'),
    Platform('巴哈姆特 Bahamut',  'https://home.gamer.com.tw/homeindex.php?owner={}', 'chinese',
             must_contain=(b'.gamer.com.tw/{username}"',)),
    Platform('PIXNET 痞客邦',     'https://{}.pixnet.net',                      'chinese', must_contain=(b'content="https://{username}.pixnet.net/',)),
    Platform('iCook 愛料理',      'https://icook.tw/users/{}',                  'chinese'),
    Platform('Carousell',         'https://www.carousell.com/u/{}/',            'chinese'),

    # ---- 西班牙 + 拉美 / Spanish (Spain + Latin America) ----
    Platform('MercadoLibre AR',   'https://perfil.mercadolibre.com.ar/{}',      'spanish', ('parece que esta página no existe'.encode(),)),
    Platform('MercadoLibre MX',   'https://perfil.mercadolibre.com.mx/{}',      'spanish', ('parece que esta página no existe'.encode(),)),
    Platform('MercadoLibre CO',   'https://perfil.mercadolibre.com.co/{}',      'spanish', ('parece que esta página no existe'.encode(),)),
    Platform('MercadoLibre CL',   'https://perfil.mercadolibre.cl/{}',          'spanish', ('parece que esta página no existe'.encode(),)),
    Platform('MercadoLibre BR',   'https://perfil.mercadolivre.com.br/{}',      'spanish', ('parece que esta página não existe'.encode(),)),
    Platform('Menéame',           'https://www.meneame.net/user/{}',            'spanish', must_contain=(b'section-profile',)),
    Platform('Duolingo',          'https://www.duolingo.com/profile/{}',        'spanish', (b'{"users":[]}',),
             probe='https://www.duolingo.com/2017-06-30/users?username={}'),
    Platform('Forocoches',        'https://forocoches.com/foro/member.php?username={}', 'spanish'),

    # ---- 成人 / 约会 / 性内容（18+）/ Adult & Dating ----
    Platform('Fansly',             'https://fansly.com/{}',                      'adult', (b'"response":[]',),
             probe='https://apiv3.fansly.com/api/v1/account?usernames={}'),
    Platform('Chaturbate',         'https://chaturbate.com/{}/',                 'adult'),
    Platform('Stripchat',          'https://stripchat.com/{}',                   'adult'),
    Platform('JustForFans',        'https://justfor.fans/{}',                    'adult', must_contain=(b'@ justfor.fans',)),
    Platform('AdmireMe',           'https://admireme.vip/{}',                    'adult'),
    Platform('FanCentro',          'https://fancentro.com/{}',                   'adult'),
    Platform('LiveJasmin',         'https://www.livejasmin.com/en/chat/{}',      'adult', (b'"success":false',),
             probe='https://www.livejasmin.com/en/flash/get-performer-details/{}'),
    Platform('Cam4',               'https://www.cam4.com/{}',                    'adult'),
    Platform('CamSoda',            'https://www.camsoda.com/{}',                 'adult'),
    Platform('SkyPrivate',         'https://skyprivate.com/{}',                  'adult'),
    Platform('PornHub Community',  'https://www.pornhub.com/users/{}',           'adult'),
    Platform('xHamster',           'https://xhamster.com/users/{}',              'adult'),
    Platform('SpankBang',          'https://spankbang.com/profile/{}',           'adult'),
    Platform('YouPorn',            'https://www.youporn.com/uservids/{}/',       'adult'),
    Platform('RedTube',            'https://www.redtube.com/users/{}',           'adult'),
    Platform('XVideos',            'https://www.xvideos.com/profiles/{}',        'adult'),
    Platform('Rule34',             'https://rule34.xxx/index.php?page=account&s=profile&uname={}', 'adult'),
    Platform('Tagged',             'https://www.tagged.com/{}',                  'adult'),
    Platform('Adam4Adam',          'https://www.adam4adam.com/{}',               'adult'),
]

# 类别在输出中的显示顺序
CATEGORY_ORDER = ['code', 'social', 'forum', 'video', 'music', 'writing', 'art', 'gaming', 'funding', 'chinese', 'spanish', 'adult', 'other']

# 加载从 Maigret 拉取的扩展平台库
# 用 realpath 而非 abspath：通过符号链接安装（brew/pipx）时 abspath 不解析 symlink，
# 会指向链接目录而非真实目录 → 找不到 data/ → 静默丢失 ~2000 个平台只剩 curated
_PLATFORMS_JSON = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data', 'platforms.json')


def _clean_patterns(items) -> tuple:
    """过滤空 / 全空白 字符串模式。空 bytes pattern (`b''`) 在 `if pat in body`
    永远为 True，会导致每次都报「找到」—— 必须剔除。

    先编码再转小写:响应体是 bytes,它的 lower() 只管 A-Z。按 Unicode 转小写的话,
    「Пользователь не найден」变成「пользователь…」,在页面里永远找不到。"""
    if not items:
        return ()
    cleaned = []
    for s in items:
        if not isinstance(s, (str, bytes)):
            continue
        if isinstance(s, bytes):
            if s.strip():
                cleaned.append(s.lower())
        else:
            ss = s.strip()
            if ss:
                cleaned.append(ss.encode('utf-8').lower())
    return tuple(cleaned)


def _clean_headers(headers) -> tuple:
    """平台定义里的请求头 → ((名, 值), …);含换行的丢弃(防请求头注入)。"""
    if not isinstance(headers, dict):
        return ()
    return tuple((k, v) for k, v in headers.items()
                 if isinstance(k, str) and isinstance(v, str) and not re.search(r'[\r\n]', k + v))


def _platform_from_item(item: Any) -> Optional[Platform]:
    """platforms.json 里的一条 → Platform;缺名字、缺地址或不是字典的返回 None。"""
    if not isinstance(item, dict):
        return None
    name, url, probe = item.get('name'), item.get('url'), item.get('probe')
    # 严格校验：name 必须非空 str，url 必须含 {} 占位符
    if not isinstance(name, str) or not name.strip() or not isinstance(url, str) or '{' not in url:
        return None
    category = item.get('category')
    regex = item.get('regex_check')
    absent = item.get('absent')
    return Platform(
        name=name,
        url=url,
        # 未知类别归 'other':所有分组展示都按 CATEGORY_ORDER 遍历,
        # 不在表里的类别会被计入总数但永远不显示(数据被"吃掉")
        category=category if category in CATEGORY_ORDER else 'other',
        not_found=_clean_patterns(item.get('not_found')),
        must_contain=_clean_patterns(item.get('must_contain')),
        regex_check=regex if isinstance(regex, str) else '',
        probe=probe if isinstance(probe, str) and '{' in probe else '',
        headers=_clean_headers(item.get('headers')),
        absent=tuple(c for c in absent if isinstance(c, int)) if isinstance(absent, list) else (),
        redirect=item.get('redirect') is True,
        # 构建时被站点拦住、没能实测的规则:命中还有乱码名复查把关,「没有」则不能当真
        hit_only=item.get('hit_only') is True or item.get('unverified') is True,
    )


def _load_platforms_json(path: str) -> list:
    """从 JSON 文件加载平台定义，转换为 Platform NamedTuple。
    过滤掉空 not_found / must_contain 模式，避免假阳性。
    防御性输入处理（文件被损坏 / 恶意改写时不让整个 _get_platforms 永久失败）：
    - 文件不存在 / 解析错 / 编码错 → 返回 []
    - 顶层不是 list（如 null / int / dict）→ 返回 []
    - 单条 item 不是 dict / 缺 name / 缺 url / name 为 None → 跳过该条
    """
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return []
    if not isinstance(data, list):
        return []
    # JSON 内部去重（_merge_platforms 只去掉与 curated 重复的，不去 JSON 自身重复）
    return _dedup_platforms([p for p in map(_platform_from_item, data) if p is not None])


def _platform_url_key(url: str) -> str:
    """地址模板的归一化形式,用来判断两个条目查的是不是同一个地址:
    忽略 http / https、`www.`、结尾的 `/` 和大小写。"""
    key = url.strip().lower()
    for scheme in ('https://', 'http://'):
        if key.startswith(scheme):
            key = key[len(scheme):]
            break
    if key.startswith('www.'):
        key = key[4:]
    return key.rstrip('/')


def _dedup_platforms(platforms: list) -> list:
    """去掉重复的平台,保留先出现的。两种重复都算:
    - 名字相同(不区分大小写)—— 防 curated 列表里的笔误(Cam4 / CAM4);
    - 地址模板相同 —— 同一个网址换个名字再收录一遍(`YouTube` / `YouTube User`)。
      这种重复会让同一个账号在结果里出现两次,同一个地址被请求两次。"""
    seen_names = set()
    seen_urls = set()
    out = []
    for p in platforms:
        name_key = p.name.lower().strip()
        url_key = _platform_url_key(p.url)
        if not name_key or name_key in seen_names or url_key in seen_urls:
            continue
        seen_names.add(name_key)
        seen_urls.add(url_key)
        out.append(p)
    return out


def _merge_platforms(curated: list, extended: list) -> list:
    """以 curated 为优先（保留我们的中文/分类），追加 extended 中名字和地址都不重复的项。
    地址也要比:扩展库里有不少条目和精选平台是同一个网址、只是名字不同(`Chess` 与 `Chess.com`)。"""
    seen_names = {p.name.lower().strip() for p in curated}
    seen_urls = {_platform_url_key(p.url) for p in curated}
    merged = list(curated)
    for p in extended:
        name_key = p.name.lower().strip()
        url_key = _platform_url_key(p.url)
        if name_key in seen_names or url_key in seen_urls:
            continue
        seen_names.add(name_key)
        seen_urls.add(url_key)
        merged.append(p)
    return merged


# 懒加载：保留 curated 列表名，但 PLATFORMS 通过 __getattr__ 按需合并 JSON
# 收益：myip/--help/history 等不扫平台的子命令不再吃 600KB JSON 加载（~100ms）
_CURATED_PLATFORMS = _dedup_platforms(PLATFORMS)
del PLATFORMS  # 强制走 __getattr__ —— 防止意外捕获 curated-only 的旧引用
_PLATFORMS_CACHE: Optional[list] = None


def _get_platforms() -> list:
    """合并 curated + data/platforms.json，结果缓存到模块级。"""
    global _PLATFORMS_CACHE
    if _PLATFORMS_CACHE is None:
        _PLATFORMS_CACHE = _merge_platforms(_CURATED_PLATFORMS, _load_platforms_json(_PLATFORMS_JSON))
    return _PLATFORMS_CACHE


# 快速扫描:精选平台 + 平台库里排名靠前、实测可靠的,凑满这个数。平台库按名气排序(见 tools/build_platforms.py)
QUICK_PLATFORM_COUNT = 700
QUICK_CATEGORY = 'popular'          # 虚拟类别:--quick 和 --category popular 都是它


def _popular_platforms() -> list:
    platforms = _get_platforms()
    curated = len(_CURATED_PLATFORMS)
    return [p for i, p in enumerate(platforms) if i < curated or not p.hit_only][:QUICK_PLATFORM_COUNT]


def __getattr__(name: str):
    """PEP 562 模块级 __getattr__：让 spyeyes.PLATFORMS 触发懒加载。
    保持向后兼容（测试和外部代码继续 import spyeyes; spyeyes.PLATFORMS）。"""
    if name == 'PLATFORMS':
        return _get_platforms()
    raise AttributeError(f"module 'spyeyes' has no attribute {name!r}")


def __dir__() -> list:
    """让 dir(spyeyes) / inspect.getmembers() 仍能看到懒加载的 PLATFORMS。
    没这个会导致 IDE 自动补全、PyInstaller hook、IDE introspection 看不到 PLATFORMS。"""
    return sorted(set(globals().keys()) | {'PLATFORMS'})


# WAF / CDN 拦截指纹（Sherlock-inspired，高精度优先）
# 命中 = 该平台被反爬墙拦了，结果不可信；标记 'waf' 而非「找到/未找到」
# 仅使用各 WAF 自有的特定标志（URL/cookie/品牌名），避免 'access denied' / 'cloudflare'
# 这种太泛的模式触发误报（普通页面提到 cloudflare/access denied 时会被误判）
WAF_FINGERPRINTS = (
    # Cloudflare —— 唯一标志（challenge / error pages）
    b'cdn-cgi/challenge-platform',
    b'cf-browser-verification',
    b'cf-challenge',
    b'enable javascript and cookies to continue',
    b'/.within.website/x/',         # Anubis
    b'error code: 1020',           # CF 1020 (Access denied)
    b'cloudflare ray id',           # CF error page footer
    b'cf-mitigated',                # CF 标头泄露到 body
    # AWS WAF
    b'aws-waf-token',
    b'awswafcaptcha',
    b'aws_waf',
    # PerimeterX (HUMAN)
    b'/_pxhc/',
    b'_px3',
    b'px-captcha',
    # DataDome
    b'dd-jwt',
    b'datadome.co',
    # Imperva / Incapsula
    b'/_incapsula_resource',
    b'visid_incap_',
    # Sucuri
    b'sucuri/cloudproxy',
    b'sucuri website firewall',
    # Akamai Bot Manager / Reference IDs
    b'akam/13/pixel',
    b'akamaighost',
    b'reference&#32;&#35;',         # "Reference #" HTML-encoded (Akamai/F5)
)


WAF_SNIFF_BYTES = 8192  # WAF 指纹只看响应体开头这么多字节

# 「先验证浏览器」中间页的标题(Cloudflare、reCAPTCHA、微博访客系统……)
_WAF_TITLE_RE = re.compile(rb'<title[^>]*>\s*(?:just a moment|attention required! \| cloudflare|checking your browser'
                           rb'|verifying your browser|validating browser|sina visitor system|vimeo / captcha)')
# 被带到验证 / 访客页:最终地址里有这些就说明没看到真正的主页
_WAF_URL_MARKS = ('/account-verification', '//passport.weibo.', '//visitor.passport.weibo.', '/account/unhuman')


def _detect_waf(body) -> bool:
    """检查响应体前 8KB 是否含已知 WAF 指纹。
    contract: body 应是 bytes（_check_username 总是传 bytes），但防御性接受 str。"""
    if isinstance(body, str):
        body = body.encode('utf-8', errors='replace')
    if not isinstance(body, (bytes, bytearray)):
        return False
    sample = body[:WAF_SNIFF_BYTES].lower()
    return any(fp in sample for fp in WAF_FINGERPRINTS) or _WAF_TITLE_RE.search(body[:65536].lower()) is not None


# 非 200 响应里,哪些能说明「没有这个用户」。全库实测(2595 个有已知账号的平台):乱码名返回 403 的站点里,
# 真实账号也返回 403 的有 112 个,返回 200 的只有 3 个 —— 403 / 401 / 5xx 说的是「不让你看」或「站点出错」,
# 和用户存不存在无关。以前非 200 一律算「未找到」,Reddit、Snapchat 这些站点上真实存在的账号因此被说成不存在。
_ABSENT_STATUSES = frozenset({404, 410})
#   硬拦截：状态码本身就说明对方拒绝回答（429 限流；999 是 LinkedIn 对自动化请求的专用码）
_HARD_BLOCK_STATUSES = frozenset({429, 999})

# 拦截页的响应头标志（HEAD 请求没有响应体，只能看头）：
#   cf-mitigated: challenge             Cloudflare 质询页
#   x-amzn-waf-action: challenge|captcha AWS WAF
_WAF_HEADER_VALUES = {
    'cf-mitigated': ('challenge',),
    'x-amzn-waf-action': ('challenge', 'captcha'),
}


def _has_waf_headers(resp) -> bool:
    """响应头里有没有 WAF 质询标志。"""
    headers = getattr(resp, 'headers', None)
    if headers is None:
        return False
    for name, values in _WAF_HEADER_VALUES.items():
        value = headers.get(name)
        if isinstance(value, str) and value.strip().lower() in values:
            return True
    return False


def _read_body_prefix(resp, limit: int) -> bytes:
    """从 stream=True 的响应里读前 limit 字节。
    循环读保证拿满（chunked encoding 下单次 read 可能短读取）；HEAD 响应没有响应体，返回 b''。
    读取出错向上抛，由调用方决定怎么归类。"""
    chunks = []
    remaining = limit
    while remaining > 0:
        try:
            chunk = resp.raw.read(remaining, decode_content=True)
        except urllib3.exceptions.HTTPError as e:
            # 直接读 raw 时,读超时 / 连接中断抛的是 urllib3 的异常,不在 requests 的异常体系里
            raise requests.exceptions.ConnectionError(e) from e
        # 非 bytes（如测试替身）也当作读完，避免 len() 为 0 时死循环
        if not chunk or not isinstance(chunk, (bytes, bytearray)):
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _status_from_code(platform: 'Platform', resp) -> Optional[str]:
    """从状态码和最终地址能得出的结论;得不出(正常的 200)返回 None,交给内容规则判断。"""
    code = resp.status_code
    if code == 200:
        return STATUS_WAF if any(mark in str(resp.url) for mark in _WAF_URL_MARKS) else None
    if code in platform.absent or code in _ABSENT_STATUSES:
        return STATUS_NOT_FOUND
    # 5xx 里既有拦截页,也有站点自己的故障。52x 是 Cloudflare 连不上源站;别家(CSDN 521、51CTO 567)用来拦爬虫
    if 500 <= code <= 511 or (520 <= code <= 530 and 'cloudflare' in str(resp.headers.get('server', '')).lower()):
        try:
            blocked = _has_waf_headers(resp) or _detect_waf(_read_body_prefix(resp, WAF_SNIFF_BYTES))
        except (OSError, ValueError, requests.exceptions.RequestException):
            blocked = False
        return STATUS_WAF if blocked else STATUS_NETWORK_ERROR
    return STATUS_WAF


# _check_username 返回 status 取值
STATUS_FOUND = 'found'
STATUS_NOT_FOUND = 'not_found'
STATUS_WAF = 'waf'                    # 站点拒绝回答(反爬墙、限流、要求登录),不知道有没有
STATUS_INVALID_USERNAME = 'invalid'   # 用户名不符合该平台 regex 规则
STATUS_NETWORK_ERROR = 'network_err'  # 超时 / 连接失败 / 站点故障(5xx)
COMMON_NAME_HIT_RATE = 0.2             # 扫过的平台里超过这个比例都有人用 → 算常见名字
STATUS_UNVERIFIABLE = 'unverifiable'  # 该平台对随机乱码用户名也报「找到」→ 这次命中说明不了任何问题

# username 长度上限（ReDoS 实际防护）：
# data/platforms.json 是 contributor-controlled，无法静态识别所有恶意 regex
# (a+)+ 类灾难性回溯在长输入上指数爆炸 → 把输入限制在 64 字符内可保证
# worst case 落在毫秒级，足以保护 150 线程池（v1.2.0 默认）不被消耗。
# 之前用 _REDOS_RE 启发式检测嵌套量词，在合法 regex（如 [a-z]+(-[a-z]+)*）上
# 误报严重；改用长度限制后既简单又有效。
MAX_USERNAME_LENGTH = 64

# username 字符白名单 —— 拒绝 URL 元字符（/?#@:）、空白、% (URL encoding)，
# 防止 platform.url.format() 拼出非预期 URL：
# - 'foo?x=1' 拼到 github.com/{} → 实际访问 /foo?x=1 → 假命中
# - 'a@b' 拼到 'https://{}.tumblr.com' → 主机变 b.tumblr.com
# - '%2e%2e' URL-encoded 路径穿越
# - `<` `>` `"`:任何平台 username 都不合法,且会被 PDF 内联标签解析器 /
#   HTML 属性当成标记,拒收比到处转义更稳
_USERNAME_INVALID_CHARS = frozenset('/?#@:&= \t\n\r\\%<>"')


def _is_invalid_username(username: str) -> bool:
    """检查 username 是否有非法字符或形态。
    拒绝条件：
    - 含 _USERNAME_INVALID_CHARS 中任一字符
    - 含 C0/C1/DEL 控制字符（U+0000-001F / U+007F-009F）—— 防日志注入 /
      终端 escape 注入（C1 含 NEL=0x85 / CSI=0x9B 等）
    - 含 Unicode line/paragraph separator（U+2028/U+2029）—— Markdown 报告
      str.splitlines() 视其为换行 → 注入伪标题
    - 是 '.' / '..'（拼到任意 URL 模板都触发路径穿越式假命中：
      `https://github.com/.` 返回 GitHub 首页 → 不含 not_found 模式 → 假报「找到」）
    - 包含 '..' 子串（同上）
    - 以 '.' 开头或结尾（隐式路径片段）
    """
    if not username or any(c in _USERNAME_INVALID_CHARS for c in username):
        return True
    # 控制字符检测：覆盖 C0 (0x00-0x1F)、DEL (0x7F)、C1 (0x80-0x9F)
    # 攻击场景：
    #   - 'admin\x00garbage' 在日志聚合器中被截断显示为 'admin'
    #   - C1 CSI (0x9B) 是 ANSI escape 起始字节，xterm 系终端会解释为 escape
    if any(ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f for c in username):
        return True
    # Unicode line/paragraph separator —— markdown 渲染按换行处理 → 注入伪标题
    if any(c in '\u2028\u2029' for c in username):  # 用转义写法:字面量不可见,编辑器规范化成空格后校验会悄悄失效
        return True
    if username in ('.', '..') or '..' in username:
        return True
    if username.startswith('.') or username.endswith('.'):
        return True
    return False


# 内容规则最多看响应体的前多少字节。64 KB 不够:不少站点把用户数据放在页面靠后的脚本里
USERNAME_BODY_LIMIT = 262144


def _judge_body(platform: 'Platform', username: str, resp) -> str:
    """200 响应:边读边找平台规则里的特征,能下结论就停,不必读完整个页面。
    站点自己的规则优先于拦截指纹 —— 开了防护的站点,正常页面里也会带防护脚本的地址。"""
    name = username.encode('utf-8').lower()         # 与响应体的 bytes.lower() 同一口径:只转 A-Z
    absent = [p.replace(b'{username}', name) for p in platform.not_found]
    present = [p.replace(b'{username}', name) for p in platform.must_contain]
    if not absent and not present:
        return STATUS_WAF if _detect_waf(_read_body_prefix(resp, WAF_SNIFF_BYTES)) else STATUS_FOUND
    body = b''
    while len(body) < USERNAME_BODY_LIMIT:
        chunk = _read_body_prefix(resp, 65536)
        if not chunk:
            break
        body += chunk.lower()
        if any(p in body for p in absent):
            return STATUS_NOT_FOUND
        if not absent and any(p in body for p in present):
            return STATUS_FOUND
    if present and any(p in body for p in present):
        return STATUS_FOUND
    if _detect_waf(body):
        return STATUS_WAF
    if present:
        return STATUS_WAF if platform.hit_only else STATUS_NOT_FOUND
    return STATUS_FOUND


def _check_username(platform: 'Platform', username: str, timeout: float):
    """检查单个平台是否存在该用户名。返回 (Platform, URL or None, status)。

    1. 用户名不符合平台规则(regex_check,或当不了子域名)→ 不发请求
    2. 404 / 410 / 平台声明的状态码 = 没有;200 再看内容规则;其它状态码 = 站点没有回答,
       分别归为「被拦截」或「网络 / 站点故障」,不说成「没有」
    """
    # 深度防御：track_username 入口已限制长度 + 已 strip，但 _check_username
    # 是公开的私有 API（_前缀），测试或未来扩展可能直接调用 → 这里再做一次防护
    username = (username or '').strip()
    if len(username) > MAX_USERNAME_LENGTH or _is_invalid_username(username):
        return platform, None, STATUS_INVALID_USERNAME

    template = platform.probe or platform.url
    try:
        full_url = platform.url.format(username)
        probe_url = template.format(username)
    except (IndexError, KeyError, ValueError):
        return platform, None, STATUS_INVALID_USERNAME
    # {} 在主机名里(xxx.tumblr.com):带点号或非 ASCII 的名字不可能是这种站点的账号
    if '{' in template.split('//', 1)[-1].split('/', 1)[0] and not re.fullmatch(r'[A-Za-z0-9_-]+', username):
        return platform, None, STATUS_INVALID_USERNAME
    if platform.regex_check:
        try:
            # 用 re.fullmatch 而非 re.search 与 Sherlock 保持一致
            # （re.search 对未锚定的 regex 会匹配子串，导致注入风险）
            if not re.fullmatch(platform.regex_check, username):
                return platform, None, STATUS_INVALID_USERNAME
        except re.error:
            pass  # 模式本身坏了，忽略 regex 检查继续

    # 一律用 GET:不少站点对 HEAD 的回答和 GET 不一样(OK.ru、CamSoda 对不存在的用户也回 200,Kaggle 反过来),
    # 省那点流量换来的是误报和漏报。响应体按需读取,得出结论就断开。
    resp = safe_get(probe_url, timeout=timeout, stream=True, headers=dict(platform.headers), allow_redirects=True)
    if resp is None:
        return platform, None, STATUS_NETWORK_ERROR
    try:
        status = _status_from_code(platform, resp)
        if status is None and platform.redirect and username.lower() not in urllib.parse.unquote(str(resp.url)).lower():
            status = STATUS_NOT_FOUND
        if status is None:
            status = _judge_body(platform, username, resp)
    except (OSError, ValueError, requests.exceptions.RequestException):
        status = STATUS_NETWORK_ERROR
    finally:
        resp.close()  # 不关的话,150 线程 × 几千个平台的连接要等 GC 才回收
    return platform, full_url if status == STATUS_FOUND else None, status


def _make_control_username() -> str:
    """生成复查用的乱码用户名:12 位小写字母,实际存在的概率可忽略。
    只用字母 —— 带数字的名字在一些站点会因为格式不合直接被判「没有」,复查就失去意义。"""
    return 'zq' + ''.join(secrets.choice('bcdfghjklmnpqrstvwxz') for _ in range(10))


def _check_username_verified(platform: 'Platform', username: str, control: str, timeout: float):
    """_check_username + 命中复查：命中后用乱码用户名对同一平台再查一次，乱码也「找到」
    就说明这个平台分辨不了用户存不存在（登录墙 / 软 404 / 任意路径都回 200 / 规则过时 /
    DNS 劫持），这次命中不作数 → STATUS_UNVERIFIABLE。

    近半数平台没有内容规则、只看 HTTP 200；实测扫一个不存在的用户名，全库有数百个平台
    报「找到」。逐站维护规则跟不上站点改版，用同一套判定去问一个必然不存在的名字，
    是不依赖规则质量的校准办法。代价是每个命中多一次请求。
    复查本身被拦 / 网络出错 / 乱码名不合该站格式时无法下结论，保留原命中。"""
    result = _check_username(platform, username, timeout)
    if result[2] != STATUS_FOUND or not control:
        return result
    if _check_username(platform, control, timeout)[2] == STATUS_FOUND:
        return platform, None, STATUS_UNVERIFIABLE
    return result


def _print_scan_progress(done: int, total: int, found_count: int) -> None:
    """在 stderr 上原地刷新扫描进度条。仅当 stderr 是 TTY 时输出，避免污染日志/管道。"""
    if not sys.stderr.isatty():
        return
    bar_width = 30
    pct = done / total if total else 1.0
    filled = int(bar_width * pct)
    bar = '█' * filled + '░' * (bar_width - filled)
    msg = f"\r {Color.Wh}[{Color.Gr}{bar}{Color.Wh}] {done}/{total} ({pct*100:5.1f}%) {t('msg.found')}: {Color.Gr}{found_count}{Color.Reset}  "
    sys.stderr.write(msg)
    sys.stderr.flush()


def _clear_progress_line() -> None:
    """清掉进度条所在那行（仅 TTY）。"""
    if sys.stderr.isatty():
        sys.stderr.write('\r' + ' ' * 80 + '\r')
        sys.stderr.flush()


def _ask_scan_mode() -> Optional[list]:
    """交互式选择扫描模式。返回 categories 列表（None 表示全部）。"""
    print()
    print(f" {Color.Wh}{t('mode.title')}{Color.Reset}")
    print(f"  {Color.Wh}[ 1 ] {Color.Gr}{t('mode.quick')}{Color.Reset}")
    print(f"  {Color.Wh}[ 2 ] {Color.Gr}{t('mode.full')}{Color.Reset}")
    print(f"  {Color.Wh}[ 3 ] {Color.Gr}{t('mode.cn_es')}{Color.Reset}")
    print(f"  {Color.Wh}[ 4 ] {Color.Gr}{t('mode.code')}{Color.Reset}")
    print()
    try:
        choice = input(f" {Color.Wh}{t('mode.prompt')}{Color.Gr}").strip() or '1'
    except (EOFError, KeyboardInterrupt):
        choice = '1'
    if choice == '2':
        return None  # 完整：全扫
    if choice == '3':
        return ['chinese', 'spanish']
    if choice == '4':
        return ['code']
    return [QUICK_CATEGORY]


def track_username(username: str, *, max_workers: int = 150, timeout: float = 5,
                   show_progress: bool = True, categories: Optional[list] = None,
                   verify_hits: bool = True) -> dict:
    """并发扫描平台，返回 {platform_name: url_or_None}（按 PLATFORMS 顺序）。
    - 空 username 返回 {'_error': ...}（与 track_ip 行为一致）。
    - 单 worker 抛任何异常不影响其它平台 —— 该平台标记 None 跳过。
    - show_progress=True 且 stderr 是 TTY 时显示进度条。
    - categories=['code', 'chinese', ...] 只扫指定类别；未知类别会触发 _error。
    - verify_hits=True（默认）：每个命中用乱码用户名复查，分辨不了的平台不计入命中
      （见 _check_username_verified）；False 则保留原始判定。"""
    username = (username or '').strip()
    if not username:
        return {'_error': t('err.empty_input')}
    # ReDoS 防护：长输入触发 (a+)+ 类指数回溯 → 截断保证 worst case 毫秒级
    if len(username) > MAX_USERNAME_LENGTH:
        return {'_error': t('err.username_too_long', max=MAX_USERNAME_LENGTH)}
    # URL 注入 / 路径穿越早返：之前会扫 2067 平台都返 STATUS_INVALID_USERNAME
    # 输出 2067 个 null 看起来像「全没命中」而不是「输入被拒」（误导）
    if _is_invalid_username(username):
        return {'_error': t('err.username_invalid_chars')}
    max_workers = _cap_workers(max_workers)
    # 校验 categories：未知类别返回 error 而非静默扫 0 个
    if categories:
        unknown = [c for c in categories if c not in CATEGORY_ORDER and c != QUICK_CATEGORY]
        if unknown:
            return {'_error': t('err.unknown_category', unknown=', '.join(unknown),
                                valid=', '.join([QUICK_CATEGORY, *CATEGORY_ORDER]))}
        popular = {p.name for p in _popular_platforms()} if QUICK_CATEGORY in categories else set()
        platforms_to_scan = [p for p in _get_platforms() if p.category in categories or p.name in popular]
    else:
        platforms_to_scan = _get_platforms()
    found: dict = {}
    statuses: dict = {}  # name → STATUS_*
    total = len(platforms_to_scan)
    found_count = 0
    done = 0
    control = _make_control_username() if verify_hits else ''
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_check_username_verified, p, username, control, timeout): p
                   for p in platforms_to_scan}
        try:
            for fut in as_completed(futures):
                try:
                    platform, url, status = fut.result()
                except Exception:
                    platform = futures[fut]
                    url = None
                    status = STATUS_NETWORK_ERROR
                found[platform.name] = url
                statuses[platform.name] = status
                done += 1
                if url:
                    found_count += 1
                if show_progress:
                    _print_scan_progress(done, total, found_count)
        except KeyboardInterrupt:
            # Ctrl+C: 立即取消未启动 worker，已运行的最多等 timeout 秒
            ex.shutdown(wait=False, cancel_futures=True)
            if show_progress:
                _clear_progress_line()
            raise
    if show_progress:
        _clear_progress_line()
    # 保持 PLATFORMS 内部顺序；未扫描的平台不出现在结果里
    results = {p.name: found[p.name] for p in platforms_to_scan if p.name in found}
    # 统计信息存到私有 key（_ 开头），打印/保存函数会跳过
    results['_statuses'] = {p.name: statuses[p.name] for p in platforms_to_scan if p.name in statuses}
    results['_username'] = username
    return results


# ====================================================================
# v1.1.0: 用户名变形生成器 —— 灵感来自 Maigret --permute
# ====================================================================
# 防 DoS：限制输入片段数和最终变形数（笛卡尔积可能爆炸）
PERMUTE_MAX_INPUT_PARTS = 4   # 最多接受 4 个片段（"first middle last extra"）
PERMUTE_MAX_OUTPUT = 200      # 单次最多生成 200 个变形
PERMUTE_SCAN_LIMIT = 10       # 变形扫描默认只扫最可能的几个:三个词的名字有 120 多个变形,全扫要二十多分钟


PERMUTE_SEPARATORS = ('', '.', '_', '-')  # 按常用程度排列

# NFD 拆不开的拉丁字母
_ASCII_LETTERS = {'ß': 'ss', 'ø': 'o', 'ł': 'l', 'đ': 'd', 'ð': 'd', 'þ': 'th', 'æ': 'ae', 'œ': 'oe', 'ı': 'i'}


def _to_ascii_letters(text: str) -> str:
    """去掉拉丁字母上的重音:maría → maria。中文、日文、韩文、西里尔字母原样保留。"""
    out = []
    for ch in text:
        base = unicodedata.normalize('NFD', ch)[0]
        out.append(_ASCII_LETTERS.get(ch, base if base.isascii() else ch))
    return ''.join(out)


def _ranked_variations(parts: list[str]) -> dict[str, float]:
    """一组名字片段的所有变形 → {变形: 分数},分数越小越可能是真人在用的用户名。
    完整姓名(johndoe、john.doe)最前,然后是 jdoe、johnd,单个词和首字母缩写(john、jd)人人在用,排最后。"""
    found: dict[str, float] = {}

    def add(candidate: str, rank: float) -> None:
        found[candidate] = min(rank, found.get(candidate, rank))

    last = len(parts) - 1
    for r in range(2, len(parts) + 1):
        for order in itertools.permutations(range(len(parts)), r):
            if order == tuple(sorted(order)):
                rank = 0.0                       # 名在前、姓在后
            elif order[1:] == tuple(sorted(order[1:])) and order[0] == last:
                rank = 3.0                       # 姓在前(doejohn)
            else:
                rank = 8.0                       # 打乱顺序的基本没人用
            if r < len(parts) and {order[0], order[-1]} != {0, last}:
                rank += 2.5                      # 少了名或姓
            words = [parts[i] for i in order]
            for i, sep in enumerate(PERMUTE_SEPARATORS):
                add(sep.join(words), rank + i * 0.4)
                if r == 2:
                    a, b = words
                    add(f'{a[0]}{sep}{b}', rank + 1.0 + i * 0.8)       # jdoe / j.doe
                    add(f'{a}{sep}{b[0]}', rank + 2.2 + i * 0.8)       # johnd / john.d
                    add(f'{a[0]}{sep}{b[0]}', rank + 14 + i * 0.4)     # jd / j.d
    for i, part in enumerate(parts):
        add(part, 0.0 if len(parts) == 1 else 12.0 + i * 0.1)
    return found


def permute_username(name: str, method: str = 'strict') -> list[str]:
    """从 "John Doe" / "first.last" / "John;Doe;42" 生成用户名变形,最可能的排在最前面。

    method:
      - 'strict' (默认): 多片段全排列 × 4 种分隔符 + 首字母变形 + 单个词
      - 'all':           另外加入 `_前缀` / `后缀_` 变种(排在同一批的后面)

    带重音的名字以去掉重音的写法为主(绝大多数网站的用户名只收英文字母),原写法也保留,排在后面。
    片段数超过 PERMUTE_MAX_INPUT_PARTS 时只取前几个,结果截断到 PERMUTE_MAX_OUTPUT。
    """
    # 先合成一个字符:从 macOS 文件名里粘来的 é 是「e + 重音符」两个字符,重音符会被 \w 规则丢掉
    name = unicodedata.normalize('NFC', name or '').strip()
    # 同时支持空白 / 标点 作为分隔符（"john doe" / "John,Doe" / "first.last"）
    parts = [re.sub(r"[^\w]", "", p).lower() for p in re.split(r"[\s,;._\-]+", name)]
    parts = [p for p in parts if p][:PERMUTE_MAX_INPUT_PARTS]
    if not parts:
        return []
    plain = [_to_ascii_letters(p) for p in parts]
    ranked = _ranked_variations(plain)
    if plain != parts:
        for candidate, rank in _ranked_variations(parts).items():
            ranked.setdefault(candidate, rank + 20)
    if method == 'all':
        for candidate, rank in list(ranked.items()):
            ranked.setdefault(f'_{candidate}', rank + 5)
            ranked.setdefault(f'{candidate}_', rank + 5)
    return sorted(ranked, key=lambda c: (ranked[c], c))[:PERMUTE_MAX_OUTPUT]


def scan_variations(names: list[str], quiet: bool = False, **scan_options: Any) -> dict:
    """逐个扫描变形 → {变形: track_username 的结果}。quiet=True 时不往标准输出写任何东西(--json)。"""
    results: dict = {}
    for name in names:
        if not quiet:
            print(f"\n {Color.Bl}━━━ {name} ━━━{Color.Reset}")
        results[name] = track_username(name, **scan_options)
        if not quiet:
            print_username_results(results[name], show_all=False)
    if not quiet and len(results) > 1:
        _print_variation_summary(results)
    return results


# ====================================================================
# v1.1.0: 递归扫描 —— 灵感来自 Maigret 的 recursive search
# ====================================================================
# 从命中页面提取的"次级用户名"模式（保守、低误报）
# 只匹配明显的 @handle 与已知社交平台 URL 中的用户名
_USERNAME_EXTRACT_RE = re.compile(
    r"(?:"
    # @handle 形式（前后必须是非字母数字边界）
    r"(?<![\w])@([a-zA-Z][\w]{2,30})(?![\w])"
    r"|"
    # twitter/instagram/github/youtube 等 URL 中的用户名
    # 注:.com 站点与自带 TLD 的站点(t.me / mastodon.social / threads.net)分开写 ——
    # 旧版统一追加 `\.com/`,导致 `t\.me\.com/` 这类分支永远匹配不到。
    # 左边界 lookbehind 防 `dropbox.com/foo` 被子串误匹配成 `x.com/foo`
    r"(?<![\w.\-])(?:https?://)?(?:www\.)?"
    r"(?:(?:twitter|x|instagram|facebook|github|gitlab|youtube|"
    r"linkedin|reddit|tiktok|twitch|medium|patreon|behance|dribbble|"
    r"deviantart|soundcloud|bandcamp)\.com"
    r"|t\.me|telegram\.me|mastodon\.social|threads\.net)"
    r"/(?:@)?([\w][\w.\-]{2,30})"
    r")",
    re.IGNORECASE,
)
RECURSIVE_MAX_DEPTH = 2          # 防止指数爆炸
RECURSIVE_MAX_NEW_PER_DEPTH = 5  # 每层最多扩展 5 个新用户名（避免被海量误识别坑死）
RECURSIVE_FETCH_LIMIT = 8        # 每层最多抓取 8 个命中页面提取用户名（速度 + 礼貌）


def _extract_usernames_from_text(text: str, exclude: set[str]) -> list[str]:
    """从一段文本（profile 页面）提取潜在的次级用户名。
    - exclude: 已知扫过的，避免循环
    - 长度过滤：3 ≤ len ≤ 30
    - 全部小写比较，避免 "Foo" 与 "foo" 重复
    """
    found: list[str] = []
    seen: set[str] = set()
    for m in _USERNAME_EXTRACT_RE.finditer(text or ''):
        # 两个捕获组择一非空
        candidate = (m.group(1) or m.group(2) or '').strip().lower()
        if not candidate or len(candidate) < 3 or len(candidate) > 30:
            continue
        if candidate in seen or candidate in exclude:
            continue
        # 拒绝纯数字（avoid "support" → "1234567890" 之类）
        if candidate.isdigit():
            continue
        # ReDoS / URL 注入防护
        if _is_invalid_username(candidate):
            continue
        seen.add(candidate)
        found.append(candidate)
    return found


def recursive_track_username(username: str, *, max_depth: int = 2,
                             max_workers: int = 150, timeout: float = 5,
                             show_progress: bool = True,
                             categories: Optional[list] = None) -> dict:
    """递归扫描：先扫初始 username → 抓取部分命中页面 → 提取次级用户名 → 再扫。

    返回结构：
      {
        '_recursive': {
          'levels': [
            {'depth': 0, 'username': 'torvalds', 'found': N, 'platforms': {...}},
            {'depth': 1, 'username': 'linus', 'found': M, 'platforms': {...}},
            ...
          ],
          'total_found': 总命中数,
        },
        // 顶层 platforms 仍是 depth=0 的结果（向后兼容）
        ...depth0_results...
      }
    """
    max_depth = max(0, min(max_depth, RECURSIVE_MAX_DEPTH))
    visited: set[str] = set()
    levels: list[dict] = []
    queue: list[tuple[int, str]] = [(0, username)]

    while queue:
        depth, name = queue.pop(0)
        if depth > max_depth:
            break
        key = name.lower().strip()
        if not key or key in visited:
            continue
        visited.add(key)
        # v1.6.1:递归层级反馈(用户开多深度时知道现在在哪一层)
        if show_progress:
            _stage_log(f"\n {Color.Cy}{t('recursive.stage_scan', depth=depth, max=max_depth, name=name)}{Color.Reset}")
        result = track_username(name, max_workers=max_workers, timeout=timeout,
                                show_progress=show_progress, categories=categories)
        if '_error' in result:
            levels.append({'depth': depth, 'username': name, 'error': result['_error'], 'platforms': {}})
            continue
        plat = _platform_only(result)
        found_urls = [u for u in plat.values() if u]
        levels.append({
            'depth': depth, 'username': name, 'found': len(found_urls),
            'platforms': result,
        })
        # 仅在还没到最大深度时抓取页面继续展开
        if depth >= max_depth:
            continue
        # v1.6.1:profile 抓取阶段加进度反馈(之前 silent 40s,用户以为卡了)
        fetch_count = min(len(found_urls), RECURSIVE_FETCH_LIMIT)
        if fetch_count > 0 and show_progress:
            _stage_log(f"   {Color.Bl}{t('recursive.stage_fetch', n=fetch_count)}{Color.Reset}")
        new_candidates: list[str] = []
        fetched_done = 0
        for url in found_urls[:RECURSIVE_FETCH_LIMIT]:
            try:
                resp = safe_get(url, timeout=timeout, method='GET')
                # 仅抓 first 64KB 防大页面拖慢
                body = (resp.text or '')[:65536] if resp is not None else ''
            except Exception:
                body = ''
            extracted = _extract_usernames_from_text(body, visited)
            for u in extracted:
                if u not in new_candidates:
                    new_candidates.append(u)
                if len(new_candidates) >= RECURSIVE_MAX_NEW_PER_DEPTH:
                    break
            fetched_done += 1
            # v1.6.1:每抓一页打一行,用户知道在第几页
            if show_progress and sys.stderr.isatty():
                sys.stderr.write(
                    f"\r   [fetch] {fetched_done}/{fetch_count} "
                    f"({t('recursive.found_new', n=len(new_candidates))})       "
                )
                sys.stderr.flush()
            if len(new_candidates) >= RECURSIVE_MAX_NEW_PER_DEPTH:
                break
        if show_progress and sys.stderr.isatty():
            sys.stderr.write('\r' + ' ' * 80 + '\r')
            sys.stderr.flush()
        if show_progress and new_candidates:
            _stage_log(f"   {Color.Gr}{t('recursive.candidates_found', n=len(new_candidates), names=', '.join(new_candidates))}{Color.Reset}")
        for u in new_candidates:
            queue.append((depth + 1, u))

    total_found = sum(level.get('found', 0) for level in levels)
    summary: dict = {
        '_recursive': {
            'levels': levels,
            'total_found': total_found,
            'depth_reached': max((level['depth'] for level in levels), default=0),
        }
    }
    # 向后兼容：把 depth=0 的扁平结果也合并到顶层（让 _platform_only/print_username 直接可用）
    if levels and levels[0].get('platforms'):
        summary.update(levels[0]['platforms'])
    # 初始用户名本身就非法(空 / 过长 / URL 元字符) → 顶层也要有 _error,
    # 否则 CLI 打出「扫描 0 个平台」并以 exit 0 退出,把「输入被拒」伪装成「全没命中」
    if not levels:
        summary['_error'] = t('err.empty_input')
    elif 'error' in levels[0]:
        summary['_error'] = levels[0]['error']
    return summary


# ====================================================================
# 核心查询：WHOIS / RDAP / MX / 邮箱
# ====================================================================
# 注册信息有两个来源:
#   RDAP  —— WHOIS 的官方继任者,走 HTTPS、返回 JSON,43 端口被防火墙 / 代理拦掉时也能用;
#            但 .cn / .de / .io 等不少国别后缀还没有提供。先查它
#   WHOIS —— 43 端口的纯文本协议,后缀覆盖更全。RDAP 没查到或缺关键字段时才查,用来补缺
#            (被拦掉的 43 端口要等 5 秒以上才会放弃,不值得每次都查)
RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json'     # IANA 维护的「后缀 → RDAP 服务器」对照表
RDAP_FALLBACK_SERVER = 'https://rdap.org/'                     # 拿不到对照表时的公共跳转服务(限流很紧)
RDAP_CACHE_FILE = os.path.join(CONFIG_DIR, '.rdap_servers.json')
RDAP_CACHE_TTL = 7 * 24 * 3600
RDAP_TIMEOUT = 10.0
WHOIS_MAX_SERVER_IPS = 6                                       # 一个域名最多查几个 IP 的归属

_RDAP_SERVERS: Optional[dict[str, str]] = None                 # 进程内缓存
_RDAP_LOCK = threading.Lock()

# 注册信息里「隐藏了」的两种写法:占位文字(不是真实值),和隐私代理公司(值是真的,但不是所有人)
_REDACTED_RE = re.compile(
    r'redacted|not disclosed|data protected|statutory masking|gdpr mask|non-public|hidden upon'
    r'|not available from registry|^(?:withheld|private|none|n/?a|[-.*\s]+)$', re.I)
_PRIVACY_PROXY_RE = re.compile(
    r'domains by proxy|withheld for privacy|whois ?guard|contact privacy|whois ?privacy|privacy ?protect'
    r'|privacyguardian|perfect privacy|domain privacy|identity protect|registration private'
    r'|domain protection services|privacydotlink|proxy protection|whois ?proxy', re.I)

# 供应商识别:(主机名正则, 英文名, 中文名 / None=同英文)。主机名匹配前会在开头补一个点
_DNS_PROVIDERS: tuple[tuple[str, str, Optional[str]], ...] = (
    (r'\.cloudflare\.com$', 'Cloudflare', None),
    (r'\.awsdns-', 'Amazon Route 53', None),
    (r'\.azure-dns\.', 'Azure DNS', None),
    (r'\.googledomains\.com$', 'Google Cloud DNS', None),
    (r'\.nsone\.net$', 'NS1 (IBM)', None),
    (r'\.domaincontrol\.com$', 'GoDaddy', None),
    (r'\.registrar-servers\.com$', 'Namecheap', None),
    (r'\.dnspod\.(?:net|com)$|\.dnsv\d\.com$', 'DNSPod (Tencent Cloud)', '腾讯云 DNSPod'),
    (r'\.hichina\.com$|\.alidns\.com$', 'Alibaba Cloud DNS', '阿里云 DNS'),
    (r'\.hwclouds-dns\.', 'Huawei Cloud DNS', '华为云 DNS'),
    (r'\.bdydns\.', 'Baidu Cloud DNS', '百度智能云 DNS'),
    (r'\.volcengine-dns\.|\.volces-dns\.', 'Volcengine DNS', '火山引擎 DNS'),
    (r'\.xincache\.com$|\.xinnet\.cn$', 'Xinnet', '新网'),
    (r'\.myhostadmin\.net$', 'West.cn', '西部数码'),
    (r'\.cndns\.com$', 'CNDNS', '美橙互联'),
    (r'\.ename\.(?:net|com|cn)$', 'eName', '易名'),
    (r'\.gandi\.net$', 'Gandi', None),
    (r'\.akam\.net$', 'Akamai Edge DNS', None),
    (r'\.ultradns\.', 'UltraDNS', None),
    (r'\.dynect\.net$', 'Oracle Dyn', None),
    (r'\.dnsimple(?:-edge)?\.', 'DNSimple', None),
    (r'\.digitalocean\.com$', 'DigitalOcean', None),
    (r'\.linode\.com$', 'Linode (Akamai)', None),
    (r'\.vercel-dns(?:-\d+)?\.com$', 'Vercel', None),
    (r'\.squarespacedns\.com$', 'Squarespace', None),
    (r'\.wixdns\.net$', 'Wix', None),
    (r'\.dns-parking\.com$', 'Hostinger', None),
    (r'\.hetzner\.(?:com|de)$|\.first-ns\.de$', 'Hetzner', None),
    (r'\.ui-dns\.', 'IONOS', None),
    (r'\.ovh\.(?:net|ca)$', 'OVHcloud', None),
    (r'\.porkbun\.com$', 'Porkbun', None),
    (r'\.worldnic\.com$', 'Network Solutions', None),
    (r'\.cscdns\.net$', 'CSC', None),
    (r'\.he\.net$', 'Hurricane Electric', None),
    (r'\.cloudns\.net$', 'ClouDNS', None),
)
_MAIL_PROVIDERS: tuple[tuple[str, str, Optional[str]], ...] = (
    (r'\.google(?:mail)?\.com$|\.smtp\.goog$', 'Google Workspace', None),
    (r'\.outlook\.(?:com|cn)$|\.mx\.microsoft$|\.partner\.outlook\.cn$', 'Microsoft 365', None),
    (r'\.qq\.com$', 'Tencent Exmail', '腾讯企业邮'),
    (r'\.mxhichina\.com$|\.aliyun\.com$', 'Alibaba Mail', '阿里企业邮箱'),
    (r'\.(?:163|126|netease)\.com$|\.qiye163\.', 'NetEase Mail', '网易企业邮箱'),
    (r'\.feishu\.cn$|\.larksuite\.com$', 'Feishu / Lark Mail', '飞书邮箱'),
    (r'\.263\.net$', '263 Mail', '263 企业邮箱'),
    (r'\.icoremail\.net$', 'Coremail', None),
    (r'\.zoho(?:mail)?\.', 'Zoho Mail', None),
    (r'\.protonmail\.ch$', 'Proton Mail', None),
    (r'\.messagingengine\.com$', 'Fastmail', None),
    (r'\.icloud\.com$', 'iCloud Mail', None),
    (r'\.yandex\.(?:net|ru|com)$', 'Yandex Mail', None),
    (r'\.pphosted\.com$|\.ppe-hosted\.com$', 'Proofpoint (mail gateway)', 'Proofpoint（邮件安全网关）'),
    (r'\.mimecast\.', 'Mimecast (mail gateway)', 'Mimecast（邮件安全网关）'),
    (r'\.barracudanetworks\.com$', 'Barracuda (mail gateway)', 'Barracuda（邮件安全网关）'),
    (r'\.messagelabs\.com$', 'Symantec (mail gateway)', 'Symantec（邮件安全网关）'),
    (r'\.iphmx\.com$', 'Cisco Secure Email (mail gateway)', 'Cisco（邮件安全网关）'),
    (r'\.trendmicro\.', 'Trend Micro (mail gateway)', '趋势科技（邮件安全网关）'),
    (r'\.mx\.cloudflare\.net$', 'Cloudflare Email Routing', None),
    (r'\.secureserver\.net$', 'GoDaddy', None),
    (r'\.privateemail\.com$|\.registrar-servers\.com$', 'Namecheap', None),
    (r'\.titan\.email$', 'Titan', None),
    (r'\.emailsrvr\.com$', 'Rackspace Email', None),
    (r'\.amazonaws\.com$|\.awsapps\.com$', 'Amazon SES / WorkMail', None),
    (r'\.mailgun\.org$', 'Mailgun', None),
    (r'\.sendgrid\.net$', 'SendGrid', None),
    (r'\.improvmx\.com$', 'ImprovMX', None),
    (r'\.migadu\.com$', 'Migadu', None),
    (r'\.gandi\.net$', 'Gandi', None),
    (r'\.ovh\.(?:net|ca)$', 'OVHcloud', None),
    (r'\.kundenserver\.de$|\.ionos\.', 'IONOS', None),
    (r'\.hostinger\.', 'Hostinger', None),
)
# 网站前面挂的 CDN / 托管平台(按 CNAME 认)。命中说明查到的 IP 是平台节点,不是网站自己的服务器
_CDN_PROVIDERS: tuple[tuple[str, str, Optional[str]], ...] = (
    (r'\.cloudfront\.net$', 'Amazon CloudFront', None),
    (r'\.cdn\.cloudflare\.net$', 'Cloudflare', None),
    (r'\.fastly(?:lb)?\.net$', 'Fastly', None),
    (r'\.akamai(?:edge|zed)?\.net$|\.edgekey\.net$|\.edgesuite\.net$', 'Akamai', None),
    (r'\.azureedge\.net$|\.azurefd\.net$', 'Azure Front Door', None),
    (r'\.(?:ali)?kunlun[a-z]*\.com$|\.alicdn\.com$|\.tbcache\.com$', 'Alibaba Cloud CDN', '阿里云 CDN'),
    (r'\.dnsv1\.com(?:\.cn)?$|\.cdntip\.com$|\.tdnsv\d+\.com$', 'Tencent Cloud CDN', '腾讯云 CDN'),
    (r'\.wscdns\.com$|\.wsdvs\.com$|\.lxdns\.com$|\.wsglb0\.com$', 'Wangsu CDN', '网宿 CDN'),
    (r'\.bsgslb\.(?:cn|com)$|\.trpcdn\.net$', 'Baishan CDN', '白山云 CDN'),
    (r'\.cdnhwc\d*\.(?:com|cn)$', 'Huawei Cloud CDN', '华为云 CDN'),
    (r'\.jiasule\.', 'Jiasule', '加速乐'),
    (r'\.yunjiasu-cdn\.net$', 'Baidu Cloud CDN', '百度云加速'),
    (r'\.qiniudns\.com$|\.qiniucdn\.com$', 'Qiniu CDN', '七牛云 CDN'),
    (r'\.volcgslb\.com$|\.bytedns\d*\.(?:net|com)$', 'Volcengine CDN', '火山引擎 CDN'),
    (r'\.incapdns\.net$', 'Imperva', None),
    (r'\.sucuri\.net$', 'Sucuri', None),
    (r'\.b-cdn\.net$', 'Bunny CDN', None),
    (r'\.cdn77\.(?:org|net)$', 'CDN77', None),
    (r'\.vercel-dns(?:-\d+)?\.com$|\.vercel\.app$', 'Vercel', None),
    (r'\.netlify\.(?:app|com)$', 'Netlify', None),
    (r'\.github\.io$', 'GitHub Pages', None),
)
# 没有 CNAME 可看时按 IP 所属的自治系统认(这些网络只做 CDN,不出租普通服务器)
_CDN_ASNS = {13335: 'Cloudflare', 209242: 'Cloudflare', 54113: 'Fastly', 20940: 'Akamai', 16625: 'Akamai',
             19551: 'Imperva', 30148: 'Sucuri', 200325: 'Bunny CDN'}


def _registrable_domain(host: str) -> str:
    """取可注册的主域名(www.bbc.co.uk → bbc.co.uk)。注册局只认主域名,拿子域名去查会得到「没有记录」。"""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not HAS_WHOIS:
        return host
    try:
        base = whois.extract_domain(host)
    except Exception:
        base = ''
    # 中文等国际化后缀在 python-whois 的表里是原文、这里是 punycode,对不上时它只返回后缀本身
    return base if '.' in base else '.'.join(host.split('.')[-2:])


def _rdap_servers() -> dict[str, str]:
    """「后缀 → RDAP 服务器」对照表:进程内缓存 → 本地缓存(7 天) → IANA。
    下载失败时用过期的本地缓存;都没有则返回空 dict(下次查询会再试)。"""
    global _RDAP_SERVERS
    with _RDAP_LOCK:            # 批量查询时只下载一次
        if _RDAP_SERVERS is not None:
            return _RDAP_SERVERS
        cached: dict[str, str] = {}
        age = float('inf')
        try:
            with open(RDAP_CACHE_FILE, encoding='utf-8') as f:
                stored = json.load(f)
            cached = {k: v for k, v in stored['servers'].items()
                      if isinstance(v, str) and v.startswith('https://') and v.endswith('/')}
            age = time.time() - float(stored['fetched_at'])
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
        if not cached or not 0 <= age < RDAP_CACHE_TTL:
            fresh = _fetch_rdap_servers()
            if fresh:
                _write_json_atomic(RDAP_CACHE_FILE, {'fetched_at': time.time(), 'servers': fresh})
            cached = fresh or cached
        if cached:
            _RDAP_SERVERS = cached
        return cached


def _fetch_rdap_servers() -> dict[str, str]:
    data, _ = _rdap_get(RDAP_BOOTSTRAP_URL)
    servers: dict[str, str] = {}
    try:
        for suffixes, urls in (data or {}).get('services') or []:
            url = next((u for u in urls if isinstance(u, str) and u.startswith('https://')), None)
            if url:
                servers.update({str(s).lower(): url.rstrip('/') + '/' for s in suffixes})
    except (TypeError, ValueError):
        return {}
    return servers


def _rdap_get(url: str) -> tuple[Optional[dict], Optional[str]]:
    """取一个 JSON 对象,返回 (数据, 失败原因代码)。"""
    resp = safe_get(url, timeout=RDAP_TIMEOUT, connect_timeout=5.0,
                    headers={'Accept': 'application/rdap+json, application/json'})
    if resp is None:
        return None, 'network'
    if resp.status_code != 200:
        return None, {404: 'not_found', 429: 'rate_limited'}.get(resp.status_code, f'http_{resp.status_code}')
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return None, 'bad_response'
    return (data, None) if isinstance(data, dict) else (None, 'bad_response')


def _dict_items(value: Any) -> list[dict]:
    """外部 JSON 里「应该是对象数组」的字段 → 只留对象。"""
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _rdap_entities(node: dict) -> list[dict]:
    """响应里的全部联系人,包括嵌套的(投诉联系人挂在注册商下面)。"""
    found: list[dict] = []
    queue = [node]
    while queue and len(found) < 50:
        children = _dict_items(queue.pop(0).get('entities'))
        found += children
        queue += children
    return found


def _rdap_contact(entity: dict) -> dict:
    """联系人的 jCard([[名称, 参数, 类型, 值], …])→ {name, org, email, phone, address, country, url, redacted}。"""
    out: dict = {'redacted': False}

    def _take(key: str, value: Any) -> None:
        if isinstance(value, list):
            value = ', '.join(str(x) for x in value if x)
        text = ' '.join(str(value or '').split())
        if not text:
            return
        if _REDACTED_RE.search(text):
            out['redacted'] = True
        else:
            out.setdefault(key, text)

    card = entity.get('vcardArray')
    props = card[1] if isinstance(card, list) and len(card) > 1 and isinstance(card[1], list) else []
    for prop in props:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        name, params, value = str(prop[0]).lower(), prop[1] if isinstance(prop[1], dict) else {}, prop[3]
        if name == 'fn':
            _take('name', value)
        elif name in ('org', 'url', 'kind'):
            _take(name, value)
        elif name == 'email' and ('@' in str(value) or _REDACTED_RE.search(str(value))):   # 有的填的是联系表单网址
            _take('email', value)
        elif name == 'tel' and 'fax' not in str(params.get('type', '')).lower():
            _take('phone', str(value).removeprefix('tel:'))
        elif name == 'adr':
            parts = value if isinstance(value, list) else []
            flat = [', '.join(str(x) for x in p if x) if isinstance(p, list) else str(p or '') for p in parts]
            shown = [p for p in flat[:6] if p.strip()]
            out['redacted'] = out['redacted'] or any(_REDACTED_RE.search(p) for p in shown)
            _take('address', ', '.join(p for p in shown if not _REDACTED_RE.search(p)) or params.get('label'))
            _take('country', params.get('cc') or (flat[6] if len(flat) > 6 else ''))
    return out


def _rdap_date(value: Any) -> Optional[str]:
    """'1995-03-27T05:00:00.545Z' → '1995-03-27 05:00:00'(UTC,与 WHOIS 的日期写法一致)。"""
    m = re.match(r'(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d:\d\d)(?:\.\d+)?(?:([+-])(\d\d):?(\d\d))?)?', str(value or ''))
    if not m:
        return None
    day, clock, sign, hours, minutes = m.groups()
    if not clock:
        return day
    try:
        when = datetime.datetime.strptime(f'{day} {clock}', '%Y-%m-%d %H:%M:%S')
        if sign:
            offset = datetime.timedelta(hours=int(hours), minutes=int(minutes))
            when = when - offset if sign == '+' else when + offset
    except (ValueError, OverflowError):
        return None
    return str(when)


def _epp_status(value: str) -> str:
    """RDAP 的 'client transfer prohibited' → 大家熟悉的 WHOIS 写法 'clientTransferProhibited'。"""
    words = value.split()
    if words == ['active']:
        return 'ok'
    return words[0] + ''.join(w.capitalize() for w in words[1:]) if words else ''


def _privacy_kind(contact: dict) -> Optional[str]:
    """'proxy' 登记的是隐私代理公司 · 'redacted' 被注册局 / 注册商隐藏 · None 没有隐藏的迹象。"""
    if any(_PRIVACY_PROXY_RE.search(contact.get(k) or '') for k in ('name', 'org')):
        return 'proxy'
    if contact.get('redacted') and not (contact.get('name') or contact.get('org')):
        return 'redacted'
    return None


def _parse_rdap(data: dict) -> dict:
    """RDAP 域名对象 → 与 whois_lookup 同名的字段(没有的字段不出现)。"""
    by_role: dict[str, dict] = {}
    emails: list[str] = []
    for entity in _rdap_entities(data):
        contact = _rdap_contact(entity)
        contact['entity'] = entity
        roles = [str(r).lower() for r in entity.get('roles') or []] if isinstance(entity.get('roles'), list) else []
        for role in roles:
            by_role.setdefault(role, contact)
        if contact.get('email') and {'registrant', 'administrative', 'technical', 'billing'} & set(roles):
            emails.append(contact['email'])
    registrar, registrant = by_role.get('registrar', {}), by_role.get('registrant', {})
    abuse = by_role.get('abuse', {})
    events = {str(e.get('eventAction')).lower(): _rdap_date(e.get('eventDate')) for e in _dict_items(data.get('events'))}
    secure = data.get('secureDNS')
    signed = secure.get('delegationSigned') if isinstance(secure, dict) else None
    name, org = registrant.get('name'), registrant.get('org')
    if registrant.get('kind') == 'org' or name == org:        # 登记人本身就是公司
        name, org = None, org or name
    info = {
        'domain':           str(data.get('ldhName') or '').lower().rstrip('.'),
        'registrar':        registrar.get('org') or registrar.get('name'),
        'registrar_id':     next((str(p['identifier']) for p in _dict_items((registrar.get('entity') or {}).get('publicIds'))
                                  if 'iana' in str(p.get('type')).lower() and p.get('identifier')), None),
        'registrar_url':    registrar.get('url'),
        'registrant':       name,
        'org':              org,
        'country':          registrant.get('country'),
        'address':          registrant.get('address'),
        'registrant_phone': registrant.get('phone'),
        'registrant_privacy': _privacy_kind(registrant),
        'creation_date':    events.get('registration'),
        'expiration_date':  events.get('expiration'),
        'updated_date':     events.get('last changed'),
        'name_servers':     [str(n['ldhName']).lower().rstrip('.') for n in _dict_items(data.get('nameservers'))
                             if n.get('ldhName')],
        'status':           [_epp_status(s) for s in data.get('status') or [] if isinstance(s, str)]
                            if isinstance(data.get('status'), list) else [],
        'dnssec':           signed if isinstance(signed, bool) else None,
        'emails':           list(dict.fromkeys(emails)),
        'abuse_email':      abuse.get('email'),
        'abuse_phone':      abuse.get('phone'),
    }
    return {k: v for k, v in info.items() if v not in (None, '', [])}


def _rdap_registrar_url(data: dict) -> Optional[str]:
    """注册局响应里指向注册商 RDAP 的链接。.com / .net 的注册局不存负责人信息,要到注册商那里取。
    只认 https 加普通域名 —— 这是外部返回的地址,不能被它带去访问内网。"""
    for link in _dict_items(data.get('links')):
        href = link.get('href')
        if link.get('rel') != 'related' or not isinstance(href, str):
            continue
        try:
            parts = urllib.parse.urlsplit(href)
            host = parts.hostname or ''
        except ValueError:
            continue
        if parts.scheme == 'https' and re.search(r'\.[a-z][a-z0-9-]+$', host) \
                and not host.endswith(('.local', '.internal', '.localhost')):
            return href
    return None


def _rdap_query(domain: str) -> tuple[Optional[dict], Optional[str]]:
    """查 RDAP,返回 (字段, 失败原因代码)。"""
    servers = _rdap_servers()
    labels = domain.split('.')
    server: Optional[str] = RDAP_FALLBACK_SERVER
    if servers:
        server = next((servers[s] for i in range(1, len(labels)) if (s := '.'.join(labels[i:])) in servers), None)
    if server is None:
        return None, 'rdap_unsupported'
    data, reason = _rdap_get(f'{server}domain/{domain}')
    if reason == 'not_found' and len(labels) > 2:
        # 公共后缀表里有些「后缀」其实是某家公司的域名(foo.blogspot.com),注册局只认上一级
        data, reason = _rdap_get(f"{server}domain/{'.'.join(labels[1:])}")
    if data is None:
        # 公共跳转服务的 404 也可能是「不认识这个后缀」,不能当成域名没注册
        return None, 'rdap_unsupported' if reason == 'not_found' and not servers else reason
    info = _parse_rdap(data)
    if not (info.get('registrant') or info.get('org')):
        url = _rdap_registrar_url(data)
        more = _rdap_get(url)[0] if url else None
        if more:
            info = {**_parse_rdap(more), **info}      # 注册局的为准,注册商的只用来补缺
    return info, None


def _whois_query(domain: str) -> tuple[Optional[dict], Optional[str]]:
    """查 WHOIS(43 端口),返回 (字段, 失败说明)。"""
    if not HAS_WHOIS:
        return None, t('err.no_whois')
    try:
        w = whois.whois(domain)
    except Exception as e:
        if type(e).__name__ == 'WhoisDomainNotFoundError':
            return None, 'not_found'
        message = ' '.join(str(e).split())[:200] or type(e).__name__
        return None, t('whois.no_data') if 'returned no output' in message else message
    # python-whois 在某些 TLD（如未支持的 TLD）会返回 None 而非抛异常
    if w is None:
        return None, t('whois.no_data')

    def _get(key: str) -> Any:
        return getattr(w, key, None)

    contact: dict = {'redacted': False}
    for key in ('name', 'org', 'address', 'country'):
        value = _get(key)
        text = ' '.join(', '.join(str(x) for x in value).split() if isinstance(value, list) else str(value or '').split())
        if text and _REDACTED_RE.search(text):
            contact['redacted'] = True
        elif text:
            contact[key] = text
    name, org = contact.get('name'), contact.get('org')
    dnssec = str(_get('dnssec') or '').lower()
    info = {
        'domain':          _get('domain_name'),
        'registrar':       _get('registrar'),
        'registrar_url':   _get('registrar_url') if isinstance(_get('registrar_url'), str) else None,
        'registrant':      name if name != org else None,
        'org':             org,
        'country':         contact.get('country'),
        'address':         contact.get('address'),
        'registrant_privacy': _privacy_kind(contact),
        'creation_date':   _whois_date(_get('creation_date')),
        'expiration_date': _whois_date(_get('expiration_date')),
        'updated_date':    _whois_date(_get('updated_date')),
        'name_servers':    _get('name_servers'),
        'status':          _get('status'),
        'dnssec':          False if dnssec.startswith(('unsigned', 'no', 'inactive')) else True if dnssec else None,
        'emails':          _get('emails'),
    }
    info = {k: v for k, v in info.items() if v not in (None, '', [])}
    if not info.keys() - {'domain', 'dnssec', 'registrant_privacy'}:
        return None, t('whois.no_data')
    return info, None


def _registration_lookup(domain: str) -> dict:
    """查注册信息。失败时返回 {'_error': 说明};确定没注册时另带 'not_registered': True。"""
    rdap, rdap_error = _rdap_query(domain)
    who, whois_error = None, None
    if not (rdap and rdap.get('registrar') and rdap.get('creation_date')):
        who, whois_error = _whois_query(domain)
    if rdap or who:
        return _merge_registration(rdap, who)
    if 'not_found' in (rdap_error, whois_error):
        return {'_error': t('err.not_registered', domain=domain), 'not_registered': True}
    return {'_error': t('err.registration_failed', whois=whois_error, rdap=_source_error_text(rdap_error))}


def _merge_registration(rdap: Optional[dict], who: Optional[dict]) -> dict:
    """合并两路结果:每个字段以 RDAP 为准(格式规整),缺的用 WHOIS 补。"""
    merged: dict = {key: None for key, _, optional in _WHOIS_FIELDS if not optional}
    merged.update({**(who or {}), **(rdap or {})})
    if rdap and who and who.get('emails'):
        extra = who['emails'] if isinstance(who['emails'], list) else [who['emails']]
        merged['emails'] = list(dict.fromkeys(
            str(e).lower() for e in [*rdap.get('emails', []), *extra] if str(e).lower() != rdap.get('abuse_email', '').lower())) or None
    if merged.get('registrant_privacy') == 'redacted' and (merged.get('registrant') or merged.get('org')):
        del merged['registrant_privacy']              # 一边隐藏、另一边有,就不算隐藏
    merged['sources'] = [name for name, part in (('RDAP', rdap), ('WHOIS', who)) if part]
    return merged


def _provider_name(host: str, rules: tuple) -> Optional[str]:
    for pattern, en, zh in rules:
        if re.search(pattern, '.' + host.lower().rstrip('.')):
            return zh if zh and get_lang() == 'zh' else en
    return None


def _provider_of_hosts(hosts: list[str], base: str, rules: tuple) -> Optional[str]:
    """一组 NS / MX 主机名 → 供应商名。主机就在自己域名下 = 自建;认不出来的显示对方的主域名。"""
    names: list[str] = []
    for host in hosts:
        owner = _registrable_domain(host.lower())
        name = (t('whois.self_hosted', domain=base) if owner == base else _provider_name(host, rules) or owner)
        if name not in names:
            names.append(name)
    return ' + '.join(names[:4]) or None


def _resolve_name_servers(domain: str) -> list[str]:
    try:
        return sorted(str(r.target).lower().rstrip('.') for r in dns.resolver.resolve(domain, 'NS'))
    except Exception:
        return []


def _server_info(ip: str) -> dict:
    """一个 IP 属于哪家服务商、在哪个国家。查不到时只有 ip。"""
    out: dict = {'ip': ip, 'provider': None, 'asn': None, 'country_code': None, 'country': None, 'city': None}
    try:
        if _special_ip_kind(ipaddress.ip_address(ip)):
            return {**out, 'provider': t('whois.private_ip')}
    except ValueError:
        return out
    data = track_ip(ip)
    if '_error' in data:
        return out
    conn = data.get('connection')
    if isinstance(conn, dict):
        out['provider'] = conn.get('org') or conn.get('isp')
        out['asn'] = conn.get('asn')
    out.update({k: data.get(k) for k in ('country_code', 'country', 'city')})
    return out


def _domain_infrastructure(host: str, base: str) -> dict:
    """网站服务器、DNS、邮箱各由哪家提供。只看公开的 DNS 记录和 IP 归属,注册信息查不到时也能给出。"""
    if not HAS_DNS:
        return {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        web_fut = ex.submit(_resolve_one_subdomain, host)
        ns_fut = ex.submit(_resolve_name_servers, base)
        mx_fut = ex.submit(mx_lookup, base)
        web, name_servers, mx = web_fut.result(), ns_fut.result(), mx_fut.result()
    if not (web['a'] or web['aaaa']) and host == base:        # 有些网站只开了 www
        web = _resolve_one_subdomain(f'www.{base}')
    ips = (web['a'] or web['aaaa'])[:WHOIS_MAX_SERVER_IPS]
    servers: list[dict] = []
    if ips:
        with ThreadPoolExecutor(max_workers=len(ips)) as ex:
            servers = list(ex.map(_server_info, ips))
    cdn = next((name for hop in (web.get('cname') or '').split(' → ')
                if hop and (name := _provider_name(hop, _CDN_PROVIDERS))), None)
    cdn = cdn or next((_CDN_ASNS[s['asn']] for s in servers if s['asn'] in _CDN_ASNS), None)
    exchanges = [r['exchange'] for r in mx.get('records') or []]
    no_mail = mx.get('_error_kind') in (MX_ERR_NO_MX, MX_ERR_NULL_MX)
    infra = {
        'server_host':   web['host'] if ips and web['host'] != base else None,
        'servers':       servers,
        'cdn':           cdn,
        'dns_provider':  _provider_of_hosts(name_servers, base, _DNS_PROVIDERS),
        'mail_provider': t('whois.no_mail') if no_mail else mx.get('provider'),
        'mail_servers':  exchanges,
        'name_servers':  name_servers,
    }
    return {k: v for k, v in infra.items() if v}


def whois_lookup(domain: str, *, providers: bool = True) -> dict:
    """域名的注册信息(RDAP / WHOIS),加上服务器 / DNS / 邮件供应商(providers=False 时跳过)。

    注册信息查不到时返回 `_error`,但查到的供应商信息仍然一起返回。"""
    normalized = _normalize_domain(domain)
    if normalized is None:
        return {'_error': t('err.invalid_domain', domain=(domain or '').strip()[:80])}
    domain, base = normalized, _registrable_domain(normalized)
    with ThreadPoolExecutor(max_workers=2) as ex:
        registration_fut = ex.submit(_registration_lookup, base)
        infra = _domain_infrastructure(domain, base) if providers else {}
        result = registration_fut.result()
    if result.pop('not_registered', False) and 'name_servers' not in infra:
        return result               # 没注册的域名谈不上「没开通邮箱」;有 NS 则说明注册局的答复不可信
    if result.get('name_servers'):
        infra.pop('name_servers', None)
    return {**result, **infra}


def _whois_date(value):
    """python-whois 对某些 TLD 返回 list[datetime]（多次记录），不能直接 str()
    会得到 repr 字符串 "[datetime.datetime(...)]"，必须逐项转换为列表。
    list 内 None / 异常元素被过滤（避免 'None' 字面字符串污染输出）。"""
    if value is None:
        return None
    if isinstance(value, list):
        cleaned = [str(d) for d in value if d is not None]
        return cleaned or None
    return str(value)


def mx_lookup(domain: str) -> dict:
    """查询 MX 记录。
    成功: {'domain': str, 'records': [{'preference': int, 'exchange': str}, ...]}
    失败: {'_error': i18n_msg, '_error_kind': MX_ERR_*}
        _error_kind 是稳定枚举供调用方判断（避免 substring 误匹配 i18n msg）
    """
    if not HAS_DNS:
        return {'_error': t('err.no_dns'), '_error_kind': MX_ERR_NO_DNS_DEP}
    normalized = _normalize_domain(domain)
    if normalized is None:
        return {'_error': t('err.invalid_domain', domain=(domain or '').strip()[:80]),
                '_error_kind': MX_ERR_INVALID_DOMAIN}
    domain = normalized
    try:
        answers = dns.resolver.resolve(domain, 'MX')
    except dns.resolver.NXDOMAIN:
        return {'_error': t('err.nxdomain', domain=domain), '_error_kind': MX_ERR_NXDOMAIN}
    except dns.resolver.NoAnswer:
        return {'_error': t('err.no_mx', domain=domain), '_error_kind': MX_ERR_NO_MX}
    except Exception as e:
        # NoNameservers / Timeout / 等都归到 dns_failed —— 不要让 message
        # 内部细节（server IP / 解析栈）泄漏到 _error_kind 决策
        return {'_error': t('err.dns_failed', e=e), '_error_kind': MX_ERR_DNS_FAILED}
    records = sorted(
        [{'preference': r.preference, 'exchange': str(r.exchange).rstrip('.')} for r in answers],
        key=lambda r: r['preference'],
    )
    exchanges = [r['exchange'] for r in records if r['exchange']]
    if not exchanges:           # RFC 7505:唯一一条 MX 指向「.」= 这个域名不收邮件
        return {'_error': t('err.null_mx', domain=domain), '_error_kind': MX_ERR_NULL_MX}
    return {'domain': domain, 'provider': _provider_of_hosts(exchanges, _registrable_domain(domain), _MAIL_PROVIDERS),
            'records': records}


# Email 本地部分：ASCII；domain 部分允许 IDN（先转 punycode 再校验）
EMAIL_RE = re.compile(r"^([A-Za-z0-9._%+\-']+)@([\w.\-¡-￿]+\.[\w\-¡-￿]{2,})$")

# 域名 punycode 形式（IDN 转换后）的格式校验
# Label 首字符允许下划线：DKIM/DMARC/ACME 用的 _dmarc.example.com / _acme-challenge.x
# 是 RFC-compliant DNS label（OSINT 工具的合法查询场景）
DOMAIN_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'[_A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    r'(?:\.[_A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
)


def _normalize_domain(domain: str) -> Optional[str]:
    """规范化并校验 domain。非法返回 None；合法返回 lower-case ASCII 形式。

    支持:
    - IDN（中文/韩文/日文等）: 先 encode('idna') 转 punycode (xn--...)
    - DKIM/DMARC/ACME 子域: 允许下划线开头的 label（_dmarc / _acme-challenge）
    - Trailing dot FQDN: 'example.com.' 是合法 DNS FQDN，自动 rstrip

    防御目标：拒绝换行注入 / URL 形式 / 路径片段。
    """
    domain = (domain or '').strip().lower().rstrip('.')
    if not domain:
        return None
    # IDN 转 punycode（如 '中国' → 'xn--fiqs8s'）
    # 失败的非法 Unicode 域名（控制字符、不规范 label 等）走 except → None
    try:
        # encode('idna') 对纯 ASCII 域名也能 work，对带 _ 的 label 不行
        # → 先按 . 分 label 逐个 encode（避免 idna 拒绝 _dmarc 这类合法 OSINT 域名）
        labels = []
        for label in domain.split('.'):
            if label.startswith('_'):
                # _ 开头的 label 不参与 IDN 转换，保持原样
                if not label.replace('_', '').replace('-', '').isalnum():
                    return None
                labels.append(label)
            else:
                labels.append(label.encode('idna').decode('ascii'))
        ascii_form = '.'.join(labels)
    except (UnicodeError, UnicodeDecodeError):
        return None
    if not DOMAIN_RE.match(ascii_form):
        return None
    return ascii_form


# mx_lookup 错误类型枚举（agent feedback：之前用 substring 匹配 dns 错误 message
# 容易误判，比如 'NoNameservers' 含 'no' 会被错归为 no_mx；改用显式枚举）
MX_ERR_NXDOMAIN = 'nxdomain'
MX_ERR_NO_MX = 'no_mx'
MX_ERR_NULL_MX = 'null_mx'      # 域名声明自己不收邮件
MX_ERR_INVALID_DOMAIN = 'invalid_domain'
MX_ERR_NO_DNS_DEP = 'no_dns_dep'
MX_ERR_DNS_FAILED = 'dns_failed'


_FREE_MAIL_DOMAINS = frozenset('''
gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com icloud.com me.com mac.com aol.com
proton.me protonmail.com pm.me tutanota.com tuta.com gmx.com gmx.net gmx.de web.de mail.com zoho.com fastmail.com hey.com
qq.com foxmail.com 163.com 126.com yeah.net sina.com sina.cn sohu.com aliyun.com 139.com 189.cn 21cn.com tom.com
mail.ru yandex.ru yandex.com rambler.ru naver.com daum.net hanmail.net yahoo.co.jp yahoo.es yahoo.fr yahoo.de yahoo.co.uk
hotmail.es hotmail.fr hotmail.co.uk outlook.es orange.fr free.fr laposte.net libero.it virgilio.it terra.com.br uol.com.br
bol.com.br t-online.de seznam.cz wp.pl o2.pl interia.pl rediffmail.com'''.split())
_DISPOSABLE_MAIL_DOMAINS = frozenset('''
mailinator.com guerrillamail.com guerrillamail.net guerrillamail.org sharklasers.com grr.la 10minutemail.com 10minutemail.net
temp-mail.org tempmail.com tempmail.net tempmailo.com yopmail.com yopmail.fr yopmail.net trashmail.com trash-mail.com
maildrop.cc getnada.com dispostable.com throwawaymail.com fakeinbox.com mintemail.com mohmal.com moakt.com emailondeck.com
mailnesia.com mailcatch.com spamgourmet.com tempr.email discard.email 33mail.com burnermail.io'''.split())


def _email_kind(local: str, domain: str) -> str:
    """邮箱类型:disposable(一次性)/ role(info@、support@)/ free(免费邮箱)/ org(单位或自有域名)。"""
    domain = domain.lower()
    if domain in _DISPOSABLE_MAIL_DOMAINS:
        return 'disposable'
    if domain in _FREE_MAIL_DOMAINS:
        return 'free'
    return 'role' if _personal_email_score(local, domain) == 0 else 'org'


def email_validate(email: str) -> dict:
    email = (email or '').strip()
    if not email:
        return {'email': '', 'syntax_valid': False, '_error': t('err.empty_input')}
    m = EMAIL_RE.match(email)
    if not m:
        return {'email': email, 'syntax_valid': False, '_error': t('err.email_format')}
    domain = m.group(2)  # group(1)=local part, group(2)=domain
    result: dict = {'email': email, 'syntax_valid': True, 'domain': domain, 'kind': _email_kind(m.group(1), domain)}
    mx = mx_lookup(domain)
    if '_error' in mx:
        result['mx_valid'] = False
        # mx_error: 稳定枚举供程序判定（'nxdomain' / 'no_mx' / ...）
        # mx_error_msg: i18n 友好消息供 UI 显示（避免用户看到英文枚举字符串）
        result['mx_error'] = mx.get('_error_kind', MX_ERR_DNS_FAILED)
        result['mx_error_msg'] = mx.get('_error', '')
    else:
        result['mx_valid'] = True
        result['mx_records'] = mx['records']
        result['provider'] = mx.get('provider', '')
    return result


# ====================================================================
# v1.3.0: 子域名枚举(被动多源 + DNS 验证 + 可选 HTTP probe)
# ====================================================================
# 设计:
#   - 被动多源(crt.sh / HackerTarget / AlienVault OTX / ThreatCrowd)并发拉取
#   - 单源失败/超时不影响其它源(每源独立 try/except,返回空 set)
#   - Wildcard 检测:解析 32 字符随机前缀,命中则给所有结果加 wildcard_suspect 标记
#   - DNS A/AAAA/CNAME 解析每个候选,确认活性
#   - HTTP probe(默认开启,--no-probe 关闭)对 alive 子域抓 status + <title>
#   - 所有用户输入字段经 _normalize_domain 校验(沿用 whois/mx 同套防御)
SUBDOMAIN_MAX_RESULTS = 5000           # 默认最多验证这么多候选(--max-hosts 可调),超出的按 _cap_subdomain_candidates 取舍
SUBDOMAIN_DEFAULT_WORKERS = 30         # DNS 并发线程数(系统 resolver 不喜欢过高并发)
SUBDOMAIN_HTTP_WORKERS = 80            # v1.4.11:HTTP probe 用更高并发(I/O bound,~3 倍速)
SUBDOMAIN_DNS_TIMEOUT = 3.0            # 单条 DNS 查询超时
SUBDOMAIN_HTTP_PROBE_TIMEOUT = 4.0     # v1.4.11:5s → 4s(连不上的快点失败)
SUBDOMAIN_PROBE_MAX_BODY = 16384       # probe 抓取 body 上限(只为提取 <title>)
SUBDOMAIN_SOURCE_TIMEOUT = 45.0        # v1.4.4:单源被动 API 拉取超时(crt.sh 对 .do 等 TLD 慢,15s 不够)

SUBDOMAIN_MAX_HOSTS_LIMIT = 50000      # --max-hosts 的上限
CERTSPOTTER_MAX_PAGES = 3              # certspotter 每页约 100 张证书;匿名配额很紧,少翻几页
CERTSPOTTER_MAX_PAGES_WITH_KEY = 10    # 配了 SPYEYES_CERTSPOTTER_API_KEY 时

# hostname 字符白名单:字母数字 + . - + 下划线(_dmarc 等合法 OSINT 子域)
_SUBDOMAIN_HOSTNAME_RE = re.compile(r'^[a-z0-9._\-]+$')

# 提取 <title> 用的正则;case-insensitive + dotall 不必要(title 一般在头部 16KB 内)
_HTML_TITLE_RE = re.compile(rb'<title[^>]*>([^<]{0,200})</title>', re.IGNORECASE)


def _clean_subdomain_candidates(raw_hosts, parent_domain: str) -> set[str]:
    """归一化被动源返回的 hostname:小写、strip、过滤 wildcard `*.`、去 trailing dot,
    丢弃不属于 parent_domain 的项(防被动源串域)。"""
    parent = parent_domain.lower().strip().rstrip('.')
    out: set[str] = set()
    if not isinstance(raw_hosts, (list, tuple, set)):
        return out
    for h in raw_hosts:
        if not isinstance(h, str):
            continue
        host = h.strip().lower().rstrip('.')
        # 去掉 wildcard 前缀 `*.example.com` → `example.com`
        if host.startswith('*.'):
            host = host[2:]
        # 部分源会返回多行(crt.sh `name_value` 含换行),逐行处理交给上层
        if '\n' in host or '\r' in host:
            continue
        # 必须是 parent_domain 的子域(包括 parent 本身)
        if not (host == parent or host.endswith('.' + parent)):
            continue
        if not _SUBDOMAIN_HOSTNAME_RE.match(host):
            continue
        if len(host) > 253:  # DNS 上限
            continue
        out.add(host)
    return out


# 数据源的对外约定:失败时返回空集、不抛异常,一个源挂掉不影响其它源。代价是「挂了」和「真的没有」
# 都是 0,用户看到 `wayback: 0` 会以为没有结果。失败原因走这条旁路:数据源 `return _source_fail(...)`,
# 由 _run_source 在同一个线程里取走(每个源独占一个线程,互不串扰)。
# 原因是稳定代码(会进 JSON 的 _stats.errors),展示文字由 _source_error_text 翻译:
#   network 连不上 / 超时 · http_<状态码> · rate_limited 限流或配额用完 · blocked 被反爬页拦截
#   bad_response 返回内容无法解析 · not_installed 可选工具没装(不算失败,单独记入 skipped)
_source_status = threading.local()


def _source_fail(reason: str) -> set[str]:
    """记下当前数据源的失败原因并返回空集。"""
    _source_status.reason = reason
    return set()


def _source_http_fail(resp) -> set[str]:
    """按响应归类失败原因:没有响应 / 限流 / 其它状态码。"""
    if resp is None:
        return _source_fail('network')
    return _source_fail('rate_limited' if resp.status_code == 429 else f'http_{resp.status_code}')


def _run_source(fn, domain: str) -> tuple[set[str], Optional[str]]:
    """运行一个数据源,返回 (结果, 失败原因)。拿到了结果就不算失败(分页 / 多查询的源可能只有部分失败)。
    数据源抛出的异常照常向上抛。"""
    _source_status.reason = None
    found = fn(domain)
    return found, (None if found else getattr(_source_status, 'reason', None))


_SOURCE_NAMES = {
    'crtsh': 'crt.sh', 'certspotter': 'Cert Spotter', 'hackertarget': 'HackerTarget', 'otx': 'AlienVault OTX',
    'wayback': 'Wayback Machine', 'bing': 'Bing', 'ddg': 'DuckDuckGo', 'github': 'GitHub', 'whois': 'WHOIS'}


def _source_name(key: str) -> str:
    """数据源代号 → 给人看的名字。"""
    if key in ('crawl', 'pattern', 'bruteforce', 'js_extract'):
        return t(f'source_name.{key}')
    return _SOURCE_NAMES.get(key, key)


def _source_error_text(reason: Any) -> str:
    """失败原因代码 → 当前语言的说明。旧版报告存的 True / 异常类名归为笼统的「错误」。"""
    if isinstance(reason, str):
        if reason in ('network', 'rate_limited', 'blocked', 'bad_response', 'not_installed', 'lookup_failed',
                      'rdap_unsupported', 'not_found'):
            return t(f'source.{reason}')
        if re.fullmatch(r'http_\d{3}', reason):
            return f'HTTP {reason[5:]}'
    return t('subdomain.source_error_tag')


def _src_crtsh(domain: str) -> set[str]:
    """https://crt.sh/?q=%25.{domain}&output=json — Certificate Transparency 日志。
    返回 [{name_value: "a.example.com\\nb.example.com", ...}, ...]"""
    url = f'https://crt.sh/?q=%25.{domain}&output=json'
    # v1.4.3:OSINT 源首次连接握手可能很慢(crt.sh ~5s),不能让 connect 卡 3s
    resp = safe_get(url, timeout=SUBDOMAIN_SOURCE_TIMEOUT, connect_timeout=10.0)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return _source_fail('bad_response')
    if not isinstance(data, list):
        return _source_fail('bad_response')
    hosts: list[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        # name_value 可能含 \n 分隔的多个 SAN
        nv = entry.get('name_value') or ''
        if isinstance(nv, str):
            for line in nv.split('\n'):
                hosts.append(line)
        cn = entry.get('common_name')
        if isinstance(cn, str):
            hosts.append(cn)
    return _clean_subdomain_candidates(hosts, domain)


def _src_hackertarget(domain: str) -> set[str]:
    """https://api.hackertarget.com/hostsearch/?q={domain} — text/CSV `host,ip`(每日 ~50 quota)。"""
    url = f'https://api.hackertarget.com/hostsearch/?q={domain}'
    # v1.4.3:OSINT 源首次连接握手可能很慢(crt.sh ~5s),不能让 connect 卡 3s
    resp = safe_get(url, timeout=SUBDOMAIN_SOURCE_TIMEOUT, connect_timeout=10.0)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    text = (resp.text or '').strip()
    # 只认 `host,ip` 形式的行。quota 用尽 / 参数错误时返回的是一句不带逗号的英文
    # ("API count exceeded - ..." / "error check your search parameter"),自然被滤掉;
    # 即便错误文本里带逗号,逗号前也不是本域的合法主机名,过不了下面的清洗。
    # 之前对整段文本搜 'error' / 'exceeded' 子串:只要有一个主机名带这些字样
    # (errors.example.com),整个数据源的结果就全被丢弃。
    hosts = [line.split(',', 1)[0] for line in text.splitlines() if ',' in line]
    if not hosts and 'api count exceeded' in text.lower():
        return _source_fail('rate_limited')
    return _clean_subdomain_candidates(hosts, domain)


def _src_otx(domain: str) -> set[str]:
    """https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns
    AlienVault OTX:passive DNS 数据库。
    v1.4.4:2024 年起匿名访问被限速(429 anonymous limited),需要 API key。
    设 SPYEYES_OTX_API_KEY=YOUR_KEY 启用(免费注册 https://otx.alienvault.com)。
    无 key 时仍试匿名(可能 work 也可能 429)。"""
    url = f'https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns'
    api_key = (os.environ.get('SPYEYES_OTX_API_KEY') or '').strip()
    headers = {'X-OTX-API-KEY': api_key} if api_key else None
    resp = safe_get(url, timeout=SUBDOMAIN_SOURCE_TIMEOUT,
                    connect_timeout=10.0, headers=headers)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return _source_fail('bad_response')
    if not isinstance(data, dict):
        return _source_fail('bad_response')
    records = data.get('passive_dns') or []
    if not isinstance(records, list):
        return set()
    hosts = [r.get('hostname') for r in records if isinstance(r, dict)]
    return _clean_subdomain_candidates(hosts, domain)


def _src_certspotter(domain: str) -> set[str]:
    """https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names
    SSLMate CertSpotter:免费 CT 日志查询 API,替补 crt.sh(后者经常超时)。
    返回 [{dns_names: [host1, host2], ...}, ...]
    v1.4.7:加 SPYEYES_CERTSPOTTER_API_KEY 支持(免费层 100 req/h → 注册后宽很多;
    https://sslmate.com/account/api_credentials)"""
    base = (f'https://api.certspotter.com/v1/issuances?domain={domain}'
            f'&include_subdomains=true&expand=dns_names')
    api_key = (os.environ.get('SPYEYES_CERTSPOTTER_API_KEY') or '').strip()
    headers = {'Authorization': f'Bearer {api_key}'} if api_key else None
    # 结果按证书分页(每页约 100 张),之前只读第一页。匿名配额很紧,所以没有 key 时少翻几页
    max_pages = CERTSPOTTER_MAX_PAGES_WITH_KEY if api_key else CERTSPOTTER_MAX_PAGES
    hosts: list = []
    after = ''
    for _ in range(max_pages):
        resp = safe_get(f'{base}&after={urllib.parse.quote(after)}' if after else base,
                        timeout=SUBDOMAIN_SOURCE_TIMEOUT, connect_timeout=10.0, headers=headers)
        # 后续页失败:保留已经拿到的(_run_source 只在一无所获时才算失败)
        if resp is None or resp.status_code != 200:
            _source_http_fail(resp)
            break
        try:
            data = resp.json()
        except (ValueError, requests.exceptions.RequestException):
            data = None
        if not isinstance(data, list):
            _source_fail('bad_response')
            break
        last_id = None
        for entry in data:
            if not isinstance(entry, dict):
                continue
            last_id = entry.get('id') or last_id
            names = entry.get('dns_names') or []
            if isinstance(names, list):
                hosts.extend(n for n in names if isinstance(n, str))
        # 还有下一页时,响应头是 `Link: <...>; rel="next"; results="true"`
        more = 'results="true"' in str(resp.headers.get('Link') or '')
        if not more or not isinstance(last_id, str) or last_id == after:
            break
        after = last_id
    return _clean_subdomain_candidates(hosts, domain)


def _src_wayback(domain: str) -> set[str]:
    """v1.4.9:Web Archive(Wayback Machine) CDX API。
    https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&fl=original&collapse=urlkey
    返回 [["original"], [url1], [url2], ...] — 历史归档过的所有 URL,从中抽 hostname。
    特点:覆盖时间长(Internet Archive 自 1996),能挖出已下线但曾出现过的子域。"""
    url = (f'https://web.archive.org/cdx/search/cdx?url=*.{domain}'
           f'&output=json&fl=original&collapse=urlkey&limit=10000')
    resp = safe_get(url, timeout=SUBDOMAIN_SOURCE_TIMEOUT, connect_timeout=10.0)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return _source_fail('bad_response')
    if not isinstance(data, list):
        return _source_fail('bad_response')
    hosts: list[str] = []
    for row in data[1:]:  # 第一行是 header ["original"]
        if not isinstance(row, list) or not row:
            continue
        u = row[0]
        if not isinstance(u, str) or not u:
            continue
        if '://' not in u:
            u = 'http://' + u
        try:
            host = urllib.parse.urlsplit(u).hostname
        except (ValueError, AttributeError):
            continue
        if host:
            hosts.append(host)
    return _clean_subdomain_candidates(hosts, domain)


# v1.4.8:可选集成 ProjectDiscovery 的 subfinder(30+ 数据源,行业最强被动子域工具)
# 设计:用户机器装了 subfinder 二进制 → SpyEyes 自动调用作为第 5 个源;
#        没装 → silent skip,4 源照常工作。零强制依赖。
# subfinder 自己管 chaos / SecurityTrails / Censys / Shodan 等付费 API key
# (~/.config/subfinder/provider-config.yaml 或读 PDCP_API_KEY env var)
SUBFINDER_TIMEOUT = 90  # 单次 subfinder 跑总超时(s),subfinder 自己也有 -timeout

# 模块级缓存:每次 enumerate 不重复跑 which (~ms 但累积)
_SUBFINDER_BIN: Optional[str] = None
_SUBFINDER_CHECKED = False


def _has_subfinder() -> Optional[str]:
    """检测 subfinder 二进制路径,返 path 或 None。结果缓存到模块级。"""
    global _SUBFINDER_BIN, _SUBFINDER_CHECKED
    if not _SUBFINDER_CHECKED:
        _SUBFINDER_BIN = shutil.which('subfinder')
        _SUBFINDER_CHECKED = True
    return _SUBFINDER_BIN


def _src_subfinder(domain: str) -> set[str]:
    """v1.4.8:调用 ProjectDiscovery subfinder 二进制,聚合 30+ 数据源结果。
    没装 subfinder 时返空 set(silent skip,不破坏 SpyEyes 4 源主流程)。

    安装:
      brew install subfinder
      或 go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

    subfinder 自动读 ~/.config/subfinder/provider-config.yaml 与 env vars
    (PDCP_API_KEY / VIRUSTOTAL_API_KEY 等)— SpyEyes 不参与认证。"""
    bin_path = _has_subfinder()
    if not bin_path:
        return _source_fail('not_installed')
    # subfinder 是用户主动安装的可信工具,bin_path 来自 shutil.which
    # (仅返 PATH 内可执行文件),domain 已 _normalize_domain 校验,
    # 参数全是字面量,shell=False(默认)。安全。
    try:
        proc = subprocess.run(  # nosec B603
            [bin_path, '-d', domain, '-silent', '-json',
             '-timeout', '30', '-max-time', '2'],  # max-time 单位:分钟
            capture_output=True, text=True,
            timeout=SUBFINDER_TIMEOUT, shell=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return _source_fail('network')
    if proc.returncode != 0:
        return _source_fail('lookup_failed')
    out: list = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            # subfinder 老版本可能直接打 plain hostname,不是 JSON
            out.append(line)
            continue
        if isinstance(rec, dict):
            host = rec.get('host', '')
            if isinstance(host, str) and host:
                out.append(host)
    # _clean_subdomain_candidates:跨域过滤 + 字符白名单 + 长度上限
    return _clean_subdomain_candidates(out, domain)


# v1.4.4:源映射表(测试可 monkeypatch 单个源;调整顺序不影响合并结果)
# v1.4.8:加 subfinder 第 5 源(可选 — 检测到二进制才用)
SUBDOMAIN_SOURCES = {
    'crtsh':         _src_crtsh,
    'certspotter':   _src_certspotter,
    'hackertarget':  _src_hackertarget,
    'otx':           _src_otx,
    'wayback':       _src_wayback,    # v1.4.9:Web Archive 历史归档(可挖已下线子域)
    'subfinder':     _src_subfinder,  # 30+ 源聚合,装了 subfinder 自动启用
}


# v1.4.9:DNS 字典爆破(opt-in via --bruteforce 或 SPYEYES_BRUTEFORCE=1)
# ~220 个高命中率前缀(jhaddix top 1k 的精选子集)。用户可设
# SPYEYES_DNS_WORDLIST=/path/to/big.txt 覆盖(massdns / shuffledns 用的大字典)。
_SUBDOMAIN_BUILTIN_WORDLIST: tuple = (
    'www', 'www1', 'www2', 'www3', 'mail', 'mail2', 'webmail', 'webmail2',
    'smtp', 'pop', 'pop3', 'imap', 'autodiscover', 'email', 'mx', 'mx1', 'mx2',
    'ns', 'ns1', 'ns2', 'ns3', 'ns4', 'dns', 'dns1', 'dns2',
    'admin', 'administrator', 'dashboard', 'cpanel', 'whm', 'webdisk',
    'api', 'api1', 'api2', 'api-dev', 'api-staging', 'api-prod', 'api-test',
    'app', 'apps', 'application', 'mobile', 'm', 'wap', 'mobi',
    'static', 'cdn', 'cdn1', 'cdn2', 'assets', 'media', 'images', 'img',
    'video', 'videos', 'stream', 'streaming', 'live',
    'dev', 'development', 'dev1', 'dev2', 'staging', 'stage',
    'test', 'testing', 'test1', 'test2', 'qa', 'sandbox', 'demo', 'beta',
    'alpha', 'preview', 'preprod', 'pre-prod', 'prod', 'production',
    'rc', 'uat', 'sit',
    'blog', 'news', 'forum', 'forums', 'community',
    'help', 'support', 'kb', 'docs', 'doc', 'documentation', 'wiki', 'faq',
    'shop', 'store', 'cart', 'checkout', 'pay', 'payment', 'payments',
    'billing', 'invoice', 'orders',
    'login', 'signin', 'signup', 'register', 'auth', 'sso', 'oauth',
    'account', 'accounts', 'profile', 'user', 'users', 'my', 'me',
    'portal', 'gateway', 'proxy', 'router', 'edge', 'gw',
    'vpn', 'vpn1', 'vpn2', 'remote', 'rdp', 'ssh',
    'git', 'gitlab', 'svn', 'jenkins', 'ci', 'build', 'deploy',
    'jira', 'confluence', 'bamboo', 'bitbucket',
    'monitor', 'monitoring', 'metrics', 'grafana', 'kibana', 'prometheus',
    'log', 'logs', 'logging', 'syslog',
    'db', 'database', 'mysql', 'postgres', 'redis', 'mongo', 'mongodb',
    'es', 'elastic', 'elasticsearch', 'solr', 'search',
    'crm', 'erp', 'hr', 'finance', 'sales', 'marketing',
    'public', 'private', 'internal', 'intranet', 'extranet',
    'old', 'new', 'temp', 'tmp', 'backup', 'bak',
    'office', 'office365', 'lync', 'sip', 'voip', 'pbx',
    'cloud', 'aws', 'azure', 'gcp', 's3', 'storage', 'files', 'file',
    'download', 'upload', 'uploads', 'fileserver',
    'ws', 'websocket', 'rtc', 'meet', 'chat', 'im',
    'analytics', 'tracking', 'pixel', 'tag', 'tags', 'tagmanager',
    'ads', 'ad', 'campaign', 'promo',
    'partner', 'partners', 'vendor', 'reseller',
    'event', 'events', 'webinar',
    'job', 'jobs', 'careers',
    'about', 'contact', 'press', 'investor', 'investors',
    'home', 'root', 'main',
    'secure', 'security', 'cert', 'ssl',
    'web', 'web1', 'web2',
    'ftp', 'ftps', 'sftp',
)


def _load_bruteforce_wordlist() -> tuple:
    """加载用户字典(`SPYEYES_DNS_WORDLIST=/path`)或内置 ~220 词字典。
    用户字典每行一个前缀,空行 / `#` 注释行忽略;若加载失败 silent fall back 到内置字典。"""
    custom_path = (os.environ.get('SPYEYES_DNS_WORDLIST') or '').strip()
    if custom_path:
        try:
            with open(custom_path, 'r', encoding='utf-8', errors='ignore') as f:
                words = []
                for line in f:
                    w = line.strip()
                    if not w or w.startswith('#'):
                        continue
                    words.append(w)
                if words:
                    return tuple(words)
        except OSError:
            pass
    return _SUBDOMAIN_BUILTIN_WORDLIST


def _generate_bruteforce_candidates(domain: str) -> set[str]:
    """v1.4.9:从内置 / 用户字典生成 `<prefix>.<domain>` 候选列表。
    返回的是候选 hostname set(尚未做 DNS 验证),后续主流程的 stage 3 DNS resolve 自动验证。"""
    domain = (domain or '').lower().strip().rstrip('.')
    if not domain:
        return set()
    words = _load_bruteforce_wordlist()
    raw = [f'{w}.{domain}' for w in words]
    return _clean_subdomain_candidates(raw, domain)


# v1.4.9:JS / HTML 提取 — 在 alive 子域 HTTP probe 时,扫 body 中的 hostname 引用
# 例:`fetch('https://api.example.com/...')` / `<script src="//cdn.example.com/...">`
# 提取后再走一轮 DNS 验证,挖出页面上硬编码但被动源没收录的子域。
_HTML_HOSTNAME_RE = re.compile(rb'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
                                rb'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',
                                re.IGNORECASE)


def _extract_hosts_from_body(body: bytes, parent_domain: str) -> set[str]:
    """v1.4.9:从 HTML/JS body 中正则提取 `*.parent_domain` 的 hostname。
    body 已经是 16KB 截断的(SUBDOMAIN_PROBE_MAX_BODY),正则扫描成本极低。
    跨域 hostname 自动过滤(parent_domain 校验在 _clean_subdomain_candidates 中做)。"""
    if not body or not parent_domain:
        return set()
    hosts: list[str] = []
    for m in _HTML_HOSTNAME_RE.finditer(body):
        try:
            h = m.group(0).decode('ascii', errors='replace').lower()
        except (UnicodeDecodeError, AttributeError):
            continue
        hosts.append(h)
        if len(hosts) > 5000:  # 防恶意页面把内存压垮
            break
    return _clean_subdomain_candidates(hosts, parent_domain)


def _stage_log(msg: str) -> None:
    """子域名枚举阶段反馈(写 stderr,仅 TTY 时输出避免污染管道)。"""
    if sys.stderr.isatty():
        sys.stderr.write(msg + '\n')
        sys.stderr.flush()


def passive_collect_subdomains(domain: str, *, show_progress: bool = True) -> dict:
    """并发拉取所有被动源,返回 {sources: {name: count}, candidates: set,
    errors: {name: 原因}, skipped: {name: 原因}}.
    任何单源失败都被吞,只在 errors 中记录(原因代码见 _source_fail);调用方据此判断结果可信度。
    skipped 是没参与的源(没装 subfinder),不算失败。
    show_progress=True 时每个源完成后输出一行到 stderr(消除"卡顿期"困惑)。"""
    candidates: set[str] = set()
    sources_count: dict = {}
    errors: dict = {}
    skipped: dict = {}
    with ThreadPoolExecutor(max_workers=len(SUBDOMAIN_SOURCES)) as ex:
        futures = {ex.submit(_run_source, fn, domain): name for name, fn in SUBDOMAIN_SOURCES.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                hosts, reason = fut.result()
            except Exception as e:
                errors[name] = type(e).__name__
                sources_count[name] = 0
                if show_progress:
                    _stage_log(f"   {Color.Re}{t('subdomain.source_err', name=_pad(_source_name(name), 16), err=str(e)[:60])}{Color.Reset}")
                continue
            sources_count[name] = len(hosts)
            candidates |= hosts
            if reason == 'not_installed':
                skipped[name] = reason
                if show_progress:
                    _stage_log(f"   {Color.Bl}{_pad(_source_name(name), 16)}{_source_error_text(reason)}{Color.Reset}")
                continue
            if reason:
                errors[name] = reason
                if show_progress:
                    _stage_log(f"   {Color.Ye}{t('subdomain.source_err', name=_pad(_source_name(name), 16), err=_source_error_text(reason))}{Color.Reset}")
                continue
            if show_progress:
                color = Color.Gr if hosts else Color.Bl  # 命中 = 绿,空 = 蓝
                _stage_log(f"   {color}{t('subdomain.source_done', name=_pad(_source_name(name), 16), n=len(hosts))}{Color.Reset}")
    return {'sources': sources_count, 'candidates': candidates, 'errors': errors, 'skipped': skipped}


def _cap_subdomain_candidates(hosts: set[str], domain: str, limit: int) -> tuple[set[str], int]:
    """候选超过 limit 时选出最值得验证的,返回 (保留的, 丢掉的个数)。
    优先级:主域自己 → 常见前缀的一级子域(www / mail / vpn …)→ 层级浅的 → 名字短的。
    之前按字母序截断,大域名的 www、vpn 排在最后,总是最先被丢掉。"""
    if len(hosts) <= limit:
        return hosts, 0
    common = set(_SUBDOMAIN_BUILTIN_WORDLIST)

    def _rank(host: str) -> tuple:
        if host == domain:
            return (0, 0, 0, 0, host)
        labels = host[:-len(domain) - 1].split('.')
        return (1, 0 if len(labels) == 1 and labels[0] in common else 1, len(labels), len(host), host)

    return set(sorted(hosts, key=_rank)[:limit]), len(hosts) - limit


def _detect_wildcard_dns(domain: str, dns_timeout: float = SUBDOMAIN_DNS_TIMEOUT) -> bool:
    """检测 `*.example.com` 是否解析到 IP。命中 = wildcard DNS,所有结果可信度降低。
    随机 32 字符前缀 + 不在被动结果里 → 几乎不可能真有此子域,若解析成功必是 wildcard。"""
    if not HAS_DNS:
        return False
    probe_label = secrets.token_hex(16)  # 32 hex chars
    probe_host = f'{probe_label}.{domain}'
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = dns_timeout
        resolver.lifetime = dns_timeout
        resolver.resolve(probe_host, 'A')
        return True
    except Exception:
        return False


def _resolve_one_subdomain(host: str, dns_timeout: float = SUBDOMAIN_DNS_TIMEOUT) -> dict:
    """对单个 hostname 跑 A/AAAA/CNAME 三种查询,返回 dict.
    alive=True 当且仅当至少有一种记录命中。任何 DNS 异常归到 alive=False。
    v1.6.7:CNAME 跟踪完整 chain(防 CNAME → CNAME → A 多级链路只显示头一级)。
    """
    rec: dict = {'host': host, 'alive': False, 'a': [], 'aaaa': [], 'cname': None}
    if not HAS_DNS:
        return rec
    resolver = dns.resolver.Resolver()
    resolver.timeout = dns_timeout
    resolver.lifetime = dns_timeout
    for qtype, key in (('A', 'a'), ('AAAA', 'aaaa')):
        try:
            ans = resolver.resolve(host, qtype)
            rec[key] = sorted(str(r).rstrip('.') for r in ans)
            rec['alive'] = True
        except Exception:
            pass
    # v1.6.7:递归跟 CNAME chain(最多 5 级,防循环)
    # 例:www.x.com → cdn1.x.com → cdn-real.cloudflare.net
    # 输出格式:'cdn1.x.com → cdn-real.cloudflare.net'(箭头连接完整链路)
    try:
        chain: list[str] = []
        current = host
        seen: set[str] = set()  # 防 CNAME 循环
        for _ in range(5):  # 最多 5 跳
            if current.lower() in seen:
                break
            seen.add(current.lower())
            try:
                ans = resolver.resolve(current, 'CNAME')
            except Exception:
                break
            if not ans:
                break
            target = str(ans[0].target).rstrip('.')
            if not target or target.lower() == current.lower():
                break
            chain.append(target)
            current = target
        if chain:
            # 用 ' → ' 连接,首跳是从 host 出发,所以不要 host 自己
            rec['cname'] = ' → '.join(chain)
            rec['alive'] = True
    except Exception:
        pass
    return rec


def _probe_one_subdomain(host: str, timeout: float = SUBDOMAIN_HTTP_PROBE_TIMEOUT,
                         parent_domain: Optional[str] = None) -> dict:
    """对 alive 子域抓 HTTP status + <title>。先试 https,失败回退 http。
    复用 _get_session 连接池;stream 早停只读 16KB 提取 title。
    v1.4.9:若传 parent_domain,顺带从 body 提取 `*.parent_domain` 的 hostname 引用,
    返回 'extracted_hosts' 字段(主流程会再 DNS 验证找出新子域)。
    v1.4.11:connect_timeout 拆出 (默认 2s) — 死站快速失败,大幅提升整体速度。"""
    out: dict = {'http_status': None, 'title': None, 'scheme': None,
                 'extracted_hosts': set()}
    # v1.4.11:连接超时单独控制(2s),读取超时仍是 timeout(4s)
    # 死站:TCP RST 立刻或 2s 内超时 → 早失败 + 切 http 重试,总 ≤ 4s 而非 ≤ 8s
    connect_to = min(2.0, timeout)
    for scheme in ('https', 'http'):
        url = f'{scheme}://{host}/'
        resp = safe_get(url, timeout=timeout, connect_timeout=connect_to,
                        stream=True, allow_redirects=True)
        if resp is None:
            continue
        try:
            out['scheme'] = scheme
            out['http_status'] = resp.status_code
            # v1.6.7:所有状态码都提取 title — 用户反馈 Cloudflare 403 challenge
            # 页面 title="Just a moment..." 是有用情报(知道被 WAF 挡了),不是噪声。
            # 401/403/404/500 等的 title 同样有信息价值:
            #   "Just a moment..."        ← Cloudflare WAF
            #   "Attention Required!"     ← Cloudflare WAF
            #   "Welcome to nginx!"       ← 默认页(未配置)
            #   "Sign in"                 ← 401 但有登录页
            #   "Page not found"          ← 真 404
            try:
                chunks = []
                remaining = SUBDOMAIN_PROBE_MAX_BODY
                while remaining > 0:
                    chunk = resp.raw.read(remaining, decode_content=True)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                body = b''.join(chunks)
                m = _HTML_TITLE_RE.search(body)
                if m:
                    out['title'] = _clean_page_title(m.group(1))
                # v1.4.9:从 body 抽 hostname 引用(几乎免费 — body 已经在内存里)
                # 仅对 2xx/3xx 抽,4xx/5xx 的 body 通常是 CF 错误页,无业务 host 引用
                if parent_domain and 200 <= resp.status_code < 400:
                    out['extracted_hosts'] = _extract_hosts_from_body(body, parent_domain)
            except (OSError, ValueError, urllib3.exceptions.HTTPError, requests.exceptions.RequestException):
                pass
            return out
        finally:
            resp.close()
    return out


def _clean_page_title(raw: bytes) -> str:
    """<title> 的内容 → 一行文字:还原 `&mdash;` 这类实体,去掉控制字符
    (标题由对方网站控制,会直接打印到终端,里面的 ESC 序列能改写屏幕内容)。"""
    text = ' '.join(_html.unescape(raw.decode('utf-8', errors='replace')).split())
    return ''.join(c for c in text if c.isprintable())[:120]


def enumerate_subdomains(domain: str, *, probe: bool = True,
                        max_workers: int = SUBDOMAIN_DEFAULT_WORKERS,
                        dns_timeout: float = SUBDOMAIN_DNS_TIMEOUT,
                        probe_timeout: float = SUBDOMAIN_HTTP_PROBE_TIMEOUT,
                        bruteforce: bool = False,
                        js_extract: bool = True,
                        max_hosts: Optional[int] = None,
                        show_progress: bool = True) -> dict:
    """子域名枚举主入口。

    流程:
    1. _normalize_domain 校验输入(沿用 whois/mx 同套防御:拒 URL/路径穿越/控制字符)
    2. passive_collect_subdomains 并发跑 4 个被动源
    3. _detect_wildcard_dns 探测 wildcard
    4. ThreadPoolExecutor 并发 DNS 解析每个候选
    5. 若 probe=True,对 alive 子域并发跑 HTTP probe
    6. 按 host 字母序输出

    候选数超过 max_hosts(默认 SUBDOMAIN_MAX_RESULTS)时,只验证最值得看的那些,
    丢掉的个数记入 _stats.truncated 并提示。

    返回结构:
      {'domain': str,                   # 规范化后的 punycode/lowercase
       'sources': {name: int},          # 每源贡献候选数
       'wildcard_suspect': bool,        # wildcard DNS 检测结果
       'subdomains': [                  # 按 host 字母序
         {'host': str, 'alive': bool, 'a': [...], 'aaaa': [...], 'cname': str|None,
          'http_status': int|None, 'title': str|None, 'scheme': str|None},
         ...
       ],
       '_stats': {'total': int, 'alive': int, 'probed': int, 'errors': {源: 原因},
                  'skipped': {源: 原因}, 'truncated': int, 'max_hosts': int}
      }
      失败:{'_error': i18n_msg}
    """
    if not HAS_DNS:
        return {'_error': t('err.no_dns')}
    normalized = _normalize_domain(domain)
    if normalized is None:
        return {'_error': t('err.invalid_domain', domain=(domain or '').strip()[:80])}
    domain = normalized

    # 1) 被动多源
    if show_progress:
        _stage_log(f"\n {Color.Cy}{t('subdomain.stage_passive')}{Color.Reset}")
    passive = passive_collect_subdomains(domain, show_progress=show_progress)
    candidates = passive['candidates']

    # v1.4.9:DNS 字典爆破(opt-in)— 把字典 prefix 直接拼成 candidates,
    # 让 stage 3 的 DNS 解析自动验证,死的自然过滤掉。
    bruteforce_count = 0
    if bruteforce or os.environ.get('SPYEYES_BRUTEFORCE') == '1':
        bf_cands = _generate_bruteforce_candidates(domain)
        # 仅统计"新引入"的(已经在 passive 里的不算 bruteforce 贡献)
        new_bf = bf_cands - candidates
        bruteforce_count = len(new_bf)
        candidates = candidates | bf_cands
        if show_progress:
            _stage_log(f"   {Color.Bl}{t('subdomain.bruteforce_done', name=_pad(_source_name('bruteforce'), 16), n=len(bf_cands), new=bruteforce_count)}{Color.Reset}")

    # 2) wildcard 探测(独立,失败不阻塞主流程)
    if show_progress:
        _stage_log(f"\n {Color.Cy}{t('subdomain.stage_wildcard')}{Color.Reset}")
    wildcard = _detect_wildcard_dns(domain)
    if show_progress:
        if wildcard:
            _stage_log(f"   {Color.Re}{t('subdomain.wildcard_yes')}{Color.Reset}")
        else:
            _stage_log(f"   {Color.Gr}{t('subdomain.wildcard_no')}{Color.Reset}")

    # 3) DNS 解析 — 候选数设上限,防巨型 wildcard 域(blogspot 等)拖垮
    host_limit = max(1, max_hosts if max_hosts is not None else SUBDOMAIN_MAX_RESULTS)
    candidates, truncated = _cap_subdomain_candidates(candidates, domain, host_limit)
    if truncated and show_progress:
        _stage_log(f"   {Color.Ye}{t('subdomain.truncated', skipped=truncated, limit=host_limit)}{Color.Reset}")

    if max_workers < 1:
        max_workers = 1
    resolved: list = []
    total = len(candidates)
    done = 0
    alive_so_far = 0  # 增量计数(之前每完成一条就全表 sum 一遍,2000 候选时 O(n²))
    if show_progress:
        _stage_log(f"\n {Color.Cy}{t('subdomain.stage_dns', n=total)}{Color.Reset}")
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_resolve_one_subdomain, h, dns_timeout): h for h in candidates}
        try:
            for fut in as_completed(futures):
                try:
                    rec = fut.result()
                except Exception:
                    rec = {'host': futures[fut], 'alive': False,
                           'a': [], 'aaaa': [], 'cname': None}
                resolved.append(rec)
                done += 1
                if rec.get('alive'):
                    alive_so_far += 1
                if show_progress:
                    _print_scan_progress(done, total, alive_so_far)
        except KeyboardInterrupt:
            ex.shutdown(wait=False, cancel_futures=True)
            if show_progress:
                _clear_progress_line()
            raise
    if show_progress:
        _clear_progress_line()

    # 4) HTTP probe(仅 alive,除非 wildcard 全标记不可信)
    probed = 0
    responsive = 0  # v1.4.11:HTTP 真返了状态码的(不是 None)— 用作进度条 found_count
    extracted_total: set[str] = set()
    # v1.4.11:HTTP probe 是 I/O bound,可用更高并发(80 vs DNS 的 30)
    http_workers = max(max_workers, SUBDOMAIN_HTTP_WORKERS)
    if probe:
        alive_recs = [r for r in resolved if r.get('alive')]
        if show_progress and alive_recs:
            _stage_log(f"\n {Color.Cy}{t('subdomain.stage_probe', n=len(alive_recs))}{Color.Reset}")
        # v1.4.9:js_extract=True 时把 parent_domain 传给 probe,从 body 抽硬编码 host
        probe_parent = domain if js_extract else None
        with ThreadPoolExecutor(max_workers=http_workers) as ex:
            probe_futures = {ex.submit(_probe_one_subdomain, r['host'], probe_timeout,
                                       probe_parent): r
                             for r in alive_recs}
            try:
                for probe_fut in as_completed(probe_futures):
                    rec = probe_futures[probe_fut]
                    try:
                        result = probe_fut.result()
                    except Exception:
                        rec['http_status'] = None
                        probed += 1
                        if show_progress:
                            _print_scan_progress(probed, len(alive_recs), responsive)
                        continue
                    extracted = result.pop('extracted_hosts', set()) or set()
                    rec.update(result)
                    if extracted:
                        extracted_total |= extracted
                    probed += 1
                    if rec.get('http_status') is not None:
                        responsive += 1
                    # v1.4.11:HTTP probe 实时进度(之前没有,baidu 1203 个时看着像卡了)
                    if show_progress:
                        _print_scan_progress(probed, len(alive_recs), responsive)
            except KeyboardInterrupt:
                ex.shutdown(wait=False, cancel_futures=True)
                if show_progress:
                    _clear_progress_line()
                raise
        if show_progress and alive_recs:
            _clear_progress_line()

    # v1.4.9:JS 提取的第二轮 — 对 body 中发现的"已知列表外"新 host 做 DNS+probe
    # 单轮即止(不递归),避免对话窗口里跑出爆炸式扩张。
    js_extracted_count = 0
    if probe and js_extract and extracted_total:
        known_hosts = {r['host'] for r in resolved}
        new_hosts = extracted_total - known_hosts
        # 截断到 MAX,避免恶意 / SPA 大页面引入几千个无关 host
        new_hosts, js_truncated = _cap_subdomain_candidates(new_hosts, domain, host_limit)
        truncated += js_truncated
        if new_hosts:
            if show_progress:
                _stage_log(f"\n {Color.Cy}{t('subdomain.stage_js_extract', n=len(new_hosts))}{Color.Reset}")
            extra_resolved: list = []
            extra_done = 0
            extra_alive_count = 0
            with ThreadPoolExecutor(max_workers=max_workers) as ex:
                futures = {ex.submit(_resolve_one_subdomain, h, dns_timeout): h
                           for h in new_hosts}
                try:
                    for fut in as_completed(futures):
                        try:
                            rec = fut.result()
                        except Exception:
                            rec = {'host': futures[fut], 'alive': False,
                                   'a': [], 'aaaa': [], 'cname': None}
                        rec['source_hint'] = 'js_extract'
                        extra_resolved.append(rec)
                        extra_done += 1
                        if rec.get('alive'):
                            extra_alive_count += 1
                        # v1.4.11:JS 提取阶段 DNS 解析进度
                        if show_progress:
                            _print_scan_progress(extra_done, len(new_hosts), extra_alive_count)
                except KeyboardInterrupt:
                    ex.shutdown(wait=False, cancel_futures=True)
                    if show_progress:
                        _clear_progress_line()
                    raise
            if show_progress:
                _clear_progress_line()
            # 对 alive 的 extracted host 跑 probe(不再递归提取 — 单轮即止)
            extra_alive = [r for r in extra_resolved if r.get('alive')]
            if extra_alive:
                extra_probe_done = 0
                extra_responsive = 0
                with ThreadPoolExecutor(max_workers=http_workers) as ex:
                    probe_futures = {ex.submit(_probe_one_subdomain, r['host'],
                                               probe_timeout, None): r
                                     for r in extra_alive}
                    try:
                        for probe_fut in as_completed(probe_futures):
                            rec = probe_futures[probe_fut]
                            try:
                                result = probe_fut.result()
                            except Exception:
                                rec['http_status'] = None
                                probed += 1
                                extra_probe_done += 1
                                if show_progress:
                                    _print_scan_progress(extra_probe_done, len(extra_alive), extra_responsive)
                                continue
                            result.pop('extracted_hosts', None)
                            rec.update(result)
                            probed += 1
                            extra_probe_done += 1
                            if rec.get('http_status') is not None:
                                extra_responsive += 1
                            if show_progress:
                                _print_scan_progress(extra_probe_done, len(extra_alive), extra_responsive)
                    except KeyboardInterrupt:
                        ex.shutdown(wait=False, cancel_futures=True)
                        if show_progress:
                            _clear_progress_line()
                        raise
                if show_progress:
                    _clear_progress_line()
            resolved.extend(extra_resolved)
            js_extracted_count = len(extra_resolved)

    # 默认填空(报告生成器不要做存在性检查)
    for r in resolved:
        r.setdefault('http_status', None)
        r.setdefault('title', None)
        r.setdefault('scheme', None)

    resolved.sort(key=lambda r: r.get('host', ''))
    alive_count = sum(1 for r in resolved if r.get('alive'))
    return {
        'domain': domain,
        'sources': passive['sources'],
        'wildcard_suspect': wildcard,
        'subdomains': resolved,
        '_stats': {
            'total': len(resolved),
            'alive': alive_count,
            'probed': probed,
            'bruteforce_added': bruteforce_count,
            'js_extracted': js_extracted_count,
            'errors': passive.get('errors', {}),
            'skipped': passive.get('skipped', {}),
            'truncated': truncated,
            'max_hosts': host_limit,
        },
    }


# ====================================================================
# v1.5.0: 子域名 Diff 模式 — 对比两次扫描,挖出新增/消失/状态变更
# ====================================================================
# 用例:OSINT 持续监控 — 周一跑一次保存 JSON,周五再跑一次,diff 出新冒出来的子域
# 输入:两份 enumerate_subdomains 的 JSON 输出
# 输出:{added: [...], removed: [...], changed: [{host, before, after, changes}], unchanged_count}

def _keep_together(text: str) -> str:
    """折行时不能从中间断开的一小段(「✓ Wayback Machine: 2」):里面的空格换成不换行空格。"""
    return text.replace(' ', '\u00a0')


def _format_source_breakdown(data: dict) -> str:
    """v1.6.8:格式化所有源的状态字符串(报告 / 终端共用)。
    v1.6.9:emoji ✅⊘❌ → ✓○✗(PDF 中文字体不支持 emoji,会乱码;✓○✗ 在 STSong-Light
    及大多数 CJK 字体里都有,跨终端/HTML/PDF/Markdown 一致渲染)。

    用户反馈"为什么数据源数字一会 2 一会 3,看不到内部"。
    展示 ALL configured sources(包括返 0 的)+ 状态符号:
      ✓ N      源成功返 N 个 hosts
      ○ 0      源成功但返 0(API 限速 / 域无数据 / 没 key 等)
      ✗ 原因    源没查成(连不上 / 限流 / HTTP 503 …),不代表没有结果
      – 未安装  可选工具没装(subfinder),没参与

    输入:enumerate_subdomains() 输出 dict
    输出:`✓ certspotter: 21 · ○ crtsh: 0 · ○ otx: 0 · ✗ wayback (错误) · ✓ subfinder: 20`
    """
    sources = data.get('sources') or {}
    errors = (data.get('_stats') or {}).get('errors') or {}
    skipped = (data.get('_stats') or {}).get('skipped') or {}
    if not sources and not errors:
        return ''
    # 同时展示成功 + 错误的源(都按字母序)
    all_names = sorted(set(sources) | set(errors))
    parts = []
    for name in all_names:
        if errors.get(name):
            parts.append(f'✗ {_source_name(name)} ({_source_error_text(errors[name])})')
        elif skipped.get(name):
            parts.append(f'– {_source_name(name)} ({_source_error_text(skipped[name])})')
        else:
            n = sources.get(name, 0)
            if n > 0:
                parts.append(f'✓ {_source_name(name)}: {n}')
            else:
                parts.append(f'○ {_source_name(name)}: 0')
    return ' · '.join(parts)


def _format_source_errors(errors: Any) -> str:
    """没查成的数据源 + 原因,一行;没有则返回空串(域名邮箱的终端输出和各种报告共用)。"""
    if not isinstance(errors, dict) or not errors:
        return ''
    return t('source.failed', items=' · '.join(
        f'{_source_name(name)} ({_source_error_text(reason)})' for name, reason in sorted(errors.items())))


def _filter_alive_only(data: dict) -> dict:
    """v1.6.5:智能 --alive-only 过滤,自动应对 wildcard DNS / DNS 劫持场景。

    背景:
    用户反馈在 wildcard DNS / 公司 WARP / VPN 劫持环境下,即使开了 --alive-only
    报告里仍然全是 fake host(都"解析"到劫持 IP 198.18.x.x)。

    根因:
    `alive` 字段只看 DNS 是否返 A/AAAA,不看 IP 真不真。劫持环境下任何字符串都"alive"。

    设计:
    - 正常情况(wildcard_suspect=False):alive = DNS 有 A/AAAA 记录
    - wildcard 命中:升级严格模式 — DNS + (HTTP 探测响应 OR 真实 CNAME)
      理由:劫持的 fake IP 不会响应 HTTP;真实 CNAME 是 wildcard 不会伪造的强证据

    返回原 dict 的浅拷贝(subdomains 替换 + 加 _filtered 元数据)。
    """
    if not isinstance(data, dict) or 'subdomains' not in data:
        return data
    subs = data.get('subdomains') or []
    if not isinstance(subs, list):
        return data
    wildcard = bool(data.get('wildcard_suspect'))
    if wildcard:
        # 严格:DNS 解析 + (HTTP 响应 OR 真实 CNAME)
        # http_status is not None 表示 probe 阶段拿到了响应(不一定 2xx,
        # 401/403 也算"真实站点"); CNAME 非空字符串表示 DNS 链路真实
        def _passes(s: dict) -> bool:
            if not isinstance(s, dict) or not s.get('alive'):
                return False
            has_http = s.get('http_status') is not None
            has_cname = bool(s.get('cname'))
            return has_http or has_cname
        filtered = [s for s in subs if _passes(s)]
        mode = 'alive_only_strict'
    else:
        filtered = [s for s in subs if isinstance(s, dict) and s.get('alive')]
        mode = 'alive_only'
    return {**data, 'subdomains': filtered,
            '_filtered': {'mode': mode,
                          'hidden': len(subs) - len(filtered),
                          'wildcard_suspect': wildcard}}


_DIFF_FIELDS = ('alive', 'a', 'aaaa', 'cname', 'http_status', 'title')


def diff_subdomain_results(old: dict, new: dict) -> dict:
    """对比两次子域扫描结果。返回 added/removed/changed 三组 + 元数据。

    added:   new 里有但 old 里没有的 host
    removed: old 里有但 new 里没有的 host
    changed: 两边都有,但 alive / a / aaaa / cname / http_status / title 有变化
    unchanged_count:  两边完全一致的 host 数

    每个 changed 条目含具体变化字段,便于报告生成器突出显示。
    """
    # 别的命令的报告也是 JSON 对象:不看有没有子域名列表的话,会得出「两次完全一样」
    if not all(isinstance(scan, dict) and isinstance(scan.get('subdomains'), list) for scan in (old, new)):
        return {'_error': 'invalid input — both must be enumerate_subdomains() output'}
    old_subs = old.get('subdomains') or []
    new_subs = new.get('subdomains') or []
    # 显式类型收窄(满足 mypy):host 必须是非空 str 才入 map
    old_map: dict[str, dict] = {}
    for s in old_subs:
        if isinstance(s, dict):
            h = s.get('host')
            if isinstance(h, str) and h:
                old_map[h] = s
    new_map: dict[str, dict] = {}
    for s in new_subs:
        if isinstance(s, dict):
            h = s.get('host')
            if isinstance(h, str) and h:
                new_map[h] = s

    added = sorted([new_map[h] for h in new_map if h not in old_map],
                   key=lambda r: r.get('host', ''))
    removed = sorted([old_map[h] for h in old_map if h not in new_map],
                     key=lambda r: r.get('host', ''))

    changed: list = []
    unchanged_count = 0
    # 对两边都有的 host,逐字段比较
    common_hosts = sorted(set(old_map) & set(new_map))
    for host in common_hosts:
        before = old_map[host]
        after = new_map[host]
        diffs: dict = {}
        for f in _DIFF_FIELDS:
            b_val = before.get(f)
            a_val = after.get(f)
            # 列表比较前先归一化(顺序无关)
            if isinstance(b_val, list) and isinstance(a_val, list):
                if sorted(b_val) != sorted(a_val):
                    diffs[f] = {'before': b_val, 'after': a_val}
            elif b_val != a_val:
                diffs[f] = {'before': b_val, 'after': a_val}
        if diffs:
            changed.append({'host': host, 'changes': diffs,
                            'before': {f: before.get(f) for f in _DIFF_FIELDS},
                            'after': {f: after.get(f) for f in _DIFF_FIELDS}})
        else:
            unchanged_count += 1

    return {
        'domain': new.get('domain') or old.get('domain') or '',
        'added': added,
        'removed': removed,
        'changed': changed,
        '_stats': {
            'added': len(added),
            'removed': len(removed),
            'changed': len(changed),
            'unchanged': unchanged_count,
            'total_old': len(old_subs),
            'total_new': len(new_subs),
            # 哪次扫描有数据源没回答:「消失」的子域名可能只是那次没查到
            'unanswered_old': sorted((old.get('_stats') or {}).get('errors') or {}),
            'unanswered_new': sorted((new.get('_stats') or {}).get('errors') or {}),
        },
    }


# ====================================================================
# v1.4.0: 域名邮箱枚举(多源 OSINT + 深度爬取 + 可选模式生成 + 可选 SMTP 验证)
# ====================================================================
# 设计哲学:"全 + 准" — 默认开所有被动源 + 深度爬取 + 含 alive 子域;高调动作 opt-in
# 数据源(默认全开):
#   1. crt.sh CT 日志的 SAN/email 字段
#   2. WHOIS 注册联系人 emails
#   3. 深度爬取主域(或主域 + alive 子域)
# 高级(opt-in):
#   4. 模式生成 `--guess "John Doe,Jane Smith"`(姓名 → firstname.lastname@domain 等)
#   5. SMTP HELO/RCPT 验证(`--verify-smtp`,带强 disclaimer)

DOMAIN_EMAIL_DEFAULT_MAX_PAGES = 200      # v1.6.11:500→200(用户反馈"卡 5 分钟")
                                          # 实践:典型企业域 contact/about/team 等高邮箱密度页 < 100 页
                                          # 更大 budget 长尾 page 邮箱密度急剧降到几乎 0,纯花时间
DOMAIN_EMAIL_MAX_PAGES_LIMIT = 2000       # CLI --max-pages 上限(交互菜单「深度」档为 500)
DOMAIN_EMAIL_MIN_PAGES_PER_TARGET = 10    # 一个爬取目标至少给这么多页,否则不值得爬;也决定了目标数上限
DOMAIN_EMAIL_DEFAULT_DEPTH = 5
DOMAIN_EMAIL_DEFAULT_WORKERS = 5
DOMAIN_EMAIL_RATE_LIMIT_MS = 500          # 单域请求间最少 500ms 防被反爬墙拉黑
DOMAIN_EMAIL_PAGE_TIMEOUT = 10.0
DOMAIN_EMAIL_MAX_BODY = 256 * 1024        # 单页只读前 256KB(防大页面拖慢)
DOMAIN_EMAIL_TOTAL_TIMEOUT = 300.0        # 总超时 5 分钟,防跑飞
DOMAIN_EMAIL_PROGRESS_EVERY = 20          # v1.6.11:每 20 页打一行进度(平衡信噪比)

# v1.6.11:并行多 target 爬虫时,各 target 写 stderr 进度需要互斥避免行交织
_DEMAIL_PROGRESS_LOCK = threading.Lock()
DOMAIN_EMAIL_PRIORITY_PATHS = (
    '/', '/contact', '/contact-us', '/about', '/about-us', '/team',
    '/imprint', '/legal', '/privacy', '/support', '/help', '/jobs',
    '/careers', '/press',
)

# 地址里带这些词的页面最可能写着邮箱:爬虫排队和 Wayback 选快照都优先看它们
_CONTACT_URL_KEYWORDS = (
    'contact', 'kontakt', 'contato', 'about', 'team', 'people', 'staff', 'imprint', 'impressum',
    'support', 'help', 'press', 'lianxi',
)


def _is_contact_like_url(url: str) -> bool:
    """地址(不看域名部分)里有没有联系 / 关于 / 团队一类的词。"""
    try:
        path = urllib.parse.urlsplit(url).path.lower()
    except ValueError:
        return False
    return any(kw in path for kw in _CONTACT_URL_KEYWORDS)


def _url_path_depth(url: str) -> int:
    """路径有几级:`/contact` 是 1,`/a/b/c` 是 3。"""
    return len([p for p in urllib.parse.urlsplit(url).path.split('/') if p])


# 邮箱提取正则(比 EMAIL_RE 宽松,因为爬取场景可能含混杂上下文)
# (?<![a-zA-Z0-9._%+-]) lookbehind 防 "abc@gmail.com" 被截成 "bc@gmail.com"
_DOMAIN_EMAIL_EXTRACT_RE = re.compile(
    r'(?<![a-zA-Z0-9._%+-])'
    r'([a-zA-Z0-9][a-zA-Z0-9._%+-]{0,63})'      # local part(首字符必须字母数字)
    r'@'
    r'([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)'       # domain
    r'(?![a-zA-Z0-9.-])',
)

# mailto: 链接专用正则
_MAILTO_RE = re.compile(r'mailto:\s*([^?\s"\'<>]+)', re.IGNORECASE)

# 内部链接提取(href / src)— 仅 http/https/相对路径
_HREF_RE = re.compile(r'''<a\s[^>]*href\s*=\s*["']([^"'#]+)["']''', re.IGNORECASE)

# 占位域名黑名单:仅用于过滤"用户没在查这些域,但爬出来碰巧含这些域邮箱"的场景
# 注意:仅当 target_domain 与黑名单**不重叠**时才生效 — 用户主动查 example.com 是合法的
_FAKE_DOMAINS = ('yourdomain.com', 'yoursite.com', 'domain.example')


# 说明文档里的示例写法(`username@python.org`),不是真邮箱
_PLACEHOLDER_LOCALS = frozenset('''user username yourname your.name your-name your_name yourusername your.username youremail your.email
firstname.lastname first.last firstname lastname example someone somebody'''.split())


def _is_email_relevant(email: str, target_domain: str) -> bool:
    """判断邮箱是否属于 target_domain 或其子域。
    target = example.com → 接受 *@example.com / *@mail.example.com,拒绝 *@gmail.com 和示例写法 username@example.com。"""
    email_l = email.lower().strip()
    if '@' not in email_l:
        return False
    local, _, edomain = email_l.rpartition('@')
    if not local or not edomain or local in _PLACEHOLDER_LOCALS:
        return False
    target = target_domain.lower().strip().rstrip('.')
    # 必须等于 target 或其子域(endswith '.' + target);跨域自动拒
    if edomain == target or edomain.endswith('.' + target):
        # 仅当 target 不是占位符域时才过滤(用户主动查 yourdomain.com 是允许的)
        if target not in _FAKE_DOMAINS:
            for fake in _FAKE_DOMAINS:
                if edomain == fake or edomain.endswith('.' + fake):
                    return False
        return True
    return False


# 内嵌 JSON / JS 里的转义:`\u0022@x.com` 直接套正则会得到不存在的 `u0022@x.com`,
# `\njane@x.com` 会得到 `njane@x.com`。只还原 ASCII 字符,够用且不会产生孤立代理项。
_JS_ASCII_ESCAPE_RE = re.compile(r'\\(?:u00|x)([0-7][0-9a-fA-F])')
_JS_CONTROL_ESCAPE_RE = re.compile(r'\\[nrtbf]')
# URL 编码里会贴在邮箱两侧或夹在中间的字符:空格 " ' , : < > @
_PERCENT_ESCAPE_RE = re.compile(r'%(20|22|27|2[cC]|3[aAcCeE]|40)')
# Cloudflare 的邮箱保护:页面里只有一串十六进制,第一个字节是异或密钥
_CF_EMAIL_RE = re.compile(r'(?:data-cfemail=["\']|/cdn-cgi/l/email-protection#)((?:[0-9a-fA-F]{2}){4,256})\b')
# 手写的防爬写法,只认带括号的:`jane [at] x.com` / `jane(at)x(dot)com`
_BRACKET_AT_RE = re.compile(r'\s*[\[({]\s*(?:at|@)\s*[\])}]\s*', re.IGNORECASE)
_BRACKET_DOT_RE = re.compile(r'\s*[\[({]\s*(?:dot|\.)\s*[\])}]\s*', re.IGNORECASE)


def _decode_cf_email(hex_text: str) -> str:
    """还原 Cloudflare 保护的邮箱;内容不合法时返回空串。"""
    raw = bytes.fromhex(hex_text)
    try:
        return bytes(b ^ raw[0] for b in raw[1:]).decode('ascii')
    except UnicodeDecodeError:
        return ''


def _normalize_email_text(text: str) -> str:
    """提取邮箱前先还原常见的编码和防爬写法 —— 既去掉由转义字符拼出来的假邮箱,也找回被藏起来的真邮箱。"""
    decoded = [_decode_cf_email(m.group(1)) for m in _CF_EMAIL_RE.finditer(text)]
    if '\\' in text:
        text = _JS_ASCII_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
        text = _JS_CONTROL_ESCAPE_RE.sub(' ', text)
    if '&' in text:
        text = _html.unescape(text)
    if '%' in text:
        text = _PERCENT_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    text = _BRACKET_DOT_RE.sub('.', _BRACKET_AT_RE.sub('@', text))
    return ' '.join([text, *decoded])


def _extract_emails_from_text(text: str, target_domain: str) -> set[str]:
    """从一段文本(HTML / 纯文本)提取 target_domain 的邮箱。
    优先匹配 mailto: + 通用 email regex,合并去重。"""
    if not text:
        return set()
    text = _normalize_email_text(text)
    found: set[str] = set()
    # mailto: 链接(优先 + 高可信)
    for m in _MAILTO_RE.finditer(text):
        addr = m.group(1).strip().lower()
        if _is_email_relevant(addr, target_domain):
            found.add(addr)
    # 通用 email regex(扫描所有匹配)
    for m in _DOMAIN_EMAIL_EXTRACT_RE.finditer(text):
        local = m.group(1).strip().lower()
        edom = m.group(2).strip().lower()
        addr = f'{local}@{edom}'
        if _is_email_relevant(addr, target_domain):
            found.add(addr)
    return found


def _emails_from_crtsh(domain: str) -> set[str]:
    """crt.sh CT 日志的 entries 含 'name_value'(SAN)和 'common_name';有些证书把
    管理员邮箱放到 SAN 里(`email:admin@example.com`)。同时挖 'name_value' 字段
    所有 substring 匹配的邮箱(部分 CA 在 OU 字段写 contact email)。"""
    url = f'https://crt.sh/?q=%25.{domain}&output=json'
    # v1.4.3:OSINT 源首次连接握手可能很慢(crt.sh ~5s),不能让 connect 卡 3s
    resp = safe_get(url, timeout=SUBDOMAIN_SOURCE_TIMEOUT, connect_timeout=10.0)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return _source_fail('bad_response')
    if not isinstance(data, list):
        return _source_fail('bad_response')
    found: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for key in ('name_value', 'common_name', 'issuer_name'):
            v = entry.get(key) or ''
            if isinstance(v, str):
                found |= _extract_emails_from_text(v, domain)
    return found


def _emails_from_whois(domain: str) -> set[str]:
    """从注册信息(RDAP / WHOIS)的联系人邮箱提取。复用 whois_lookup,容错 None 值。"""
    result = whois_lookup(domain, providers=False)
    if not isinstance(result, dict) or '_error' in result:
        return _source_fail('lookup_failed')
    found: set[str] = set()
    val = result.get('emails')
    if isinstance(val, str):
        if _is_email_relevant(val, domain):
            found.add(val.lower().strip())
    elif isinstance(val, list):
        for e in val:
            if isinstance(e, str) and _is_email_relevant(e, domain):
                found.add(e.lower().strip())
    return found


def _emails_from_bing(domain: str) -> set[str]:
    """v1.6.0:Bing SERP dorking — 完全免费、无需 token。
    用 `\"@domain\" site:domain` 在搜索引擎结果页(SERP)抽邮箱。
    Bing 对自动化检测较 Google 宽松,User-Agent 伪装即可。

    限制:
    - Bing 偶发返 captcha → 静默返空(不阻塞主流程)
    - 单次最多 50 结果(2 页 × 25)
    - 加 ~500ms 延迟降低被 ban 概率
    """
    found: set[str] = set()
    headers = {
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) '
                      'AppleWebKit/537.36 (KHTML, like Gecko) '
                      'Chrome/120.0.0.0 Safari/537.36',
        'Accept-Language': 'en-US,en;q=0.9',
    }
    # 两个查询模式分别拿不同邮箱(尽量不重复)
    queries = [
        f'"@{domain}" site:{domain}',
        f'"@{domain}" -site:{domain}',  # 域外页面(博客/论坛)提到的
    ]
    for q in queries:
        for offset in (1, 11):  # 第 1-10 + 11-20 条结果
            url = (f'https://www.bing.com/search?q={urllib.parse.quote(q)}'
                   f'&first={offset}&count=10&FORM=PERE')
            resp = safe_get(url, timeout=15.0, connect_timeout=5.0,
                            headers=headers)
            if resp is None or resp.status_code != 200:
                _source_http_fail(resp)
                break  # captcha / rate limit → 跳过本 query 剩余页
            text = (resp.text or '')[:DOMAIN_EMAIL_MAX_BODY]
            if 'id="b_results"' not in text:  # 正常结果页一定有结果容器,没有就是验证页
                _source_fail('blocked')
            new_found = _extract_emails_from_text(text, domain)
            if not new_found:
                break  # 结果页没新邮箱,后续页也大概率没,提早退出
            found |= new_found
            time.sleep(0.5)  # 礼貌延迟
    return found


def _emails_from_ddg(domain: str) -> set[str]:
    """v1.6.0:DuckDuckGo HTML SERP dorking — 完全免费、无 token、对自动化最友好。
    `html.duckduckgo.com/html/?q=...` 返回纯 HTML 无 JS,直接 regex 解析。"""
    found: set[str] = set()
    headers = {
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
                      '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    }
    queries = [
        f'"@{domain}"',
        f'"@{domain}" contact',
        f'"@{domain}" email',
    ]
    for q in queries:
        url = f'https://html.duckduckgo.com/html/?q={urllib.parse.quote(q)}'
        resp = safe_get(url, timeout=15.0, connect_timeout=5.0,
                        headers=headers)
        if resp is None or resp.status_code != 200:
            # 反爬验证页用的是 202;继续换词再问也一样会被拦
            if resp is not None and resp.status_code == 202:
                _source_fail('blocked')
                break
            _source_http_fail(resp)
            continue
        text = (resp.text or '')[:DOMAIN_EMAIL_MAX_BODY]
        found |= _extract_emails_from_text(text, domain)
        time.sleep(0.4)
    return found


def _emails_from_wayback(domain: str) -> set[str]:
    """v1.6.0:Wayback Machine 历史归档 — 挖出已下线但归档的页面里的邮箱。
    流程:
    1. CDX API 拿历史归档过的 URL 列表(限 200 条)
    2. 对部分 URL 拉 Wayback 快照(`/web/<timestamp>id_/<url>`)
    3. 从快照 HTML 抽邮箱

    限制:
    - 只抓 50 个 URL(避免触发 wayback 限速)
    - 每页 8s 超时
    """
    cdx_url = (f'https://web.archive.org/cdx/search/cdx?url={domain}'
               f'&output=json&fl=timestamp,original&filter=mimetype:text/html'
               f'&filter=statuscode:200&collapse=urlkey&limit=200')
    resp = safe_get(cdx_url, timeout=30.0, connect_timeout=10.0)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return _source_fail('bad_response')
    if not isinstance(data, list):
        return _source_fail('bad_response')
    # 优先抓"看起来是 contact / about / team 页"的(高邮箱密度)
    candidates: list = []
    for row in data[1:]:
        if not isinstance(row, list) or len(row) < 2:
            continue
        ts, orig = row[0], row[1]
        if not isinstance(orig, str):
            continue
        candidates.append((_is_contact_like_url(orig), ts, orig))
    # 优先页放前面
    candidates.sort(key=lambda x: not x[0])
    candidates = candidates[:50]
    found: set[str] = set()
    for _, ts, orig in candidates:
        snap_url = f'https://web.archive.org/web/{ts}id_/{orig}'
        snap_resp = safe_get(snap_url, timeout=8.0, connect_timeout=4.0)
        if snap_resp is None or snap_resp.status_code != 200:
            continue
        body = (snap_resp.text or '')[:DOMAIN_EMAIL_MAX_BODY]
        found |= _extract_emails_from_text(body, domain)
        if len(found) >= 50:  # 邮箱够多就停
            break
    return found


def _emails_from_github(domain: str) -> set[str]:
    """v1.6.0:GitHub commit emails 挖掘 — 完全免费、无需 token(走未认证 API)。
    搜提交信息里出现的 `@域名`(Signed-off-by / Co-authored-by / 正文),再从提交信息、作者和提交者里
    取邮箱。之前用 `author-email:域名` 限定词,它只匹配完整的邮箱地址,按域名搜永远是 0 条。

    限制:
    - 未认证 rate limit:10 req/min(GitHub Search API),只发 1 次请求、取最近 100 条
    - 用户可设 SPYEYES_GITHUB_TOKEN 环境变量提升到 30 req/min(可选)
    """
    found: set[str] = set()
    query = urllib.parse.quote(f'"@{domain}"')
    api_url = (f'https://api.github.com/search/commits?q={query}'
               f'&per_page=100')   # 不按时间排序:GitHub 的匹配很宽,按时间排会把不相关的排到前面
    headers = {
        # commits 搜索曾需 cloak-preview header,现已 stable 但兼容旧版仍接受
        'Accept': 'application/vnd.github.cloak-preview+json',
        'User-Agent': f'SpyEyes/{__version__}',
    }
    # 可选:用户配置了 GITHUB token 时附上(rate limit 大幅提升)
    gh_token = (os.environ.get('SPYEYES_GITHUB_TOKEN') or '').strip()
    if gh_token:
        headers['Authorization'] = f'Bearer {gh_token}'
    resp = safe_get(api_url, timeout=20.0, connect_timeout=5.0, headers=headers)
    if resp is None or resp.status_code != 200:
        return _source_http_fail(resp)
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.RequestException):
        return _source_fail('bad_response')
    if not isinstance(data, dict):
        return _source_fail('bad_response')
    items = data.get('items') or []
    if not isinstance(items, list):
        return _source_fail('bad_response')
    for item in items:
        if not isinstance(item, dict):
            continue
        commit = item.get('commit')
        if not isinstance(commit, dict):
            continue
        texts = [commit.get('message')]
        for role in ('author', 'committer'):
            person = commit.get(role)
            if isinstance(person, dict):
                texts.append(person.get('email'))
        for text in texts:
            if isinstance(text, str):
                found |= _extract_emails_from_text(text, domain)
    return found


# v1.6.0:邮箱被动数据源映射表 — 与 SUBDOMAIN_SOURCES 同一设计哲学
# 全并发拉取,任何一源失败 silent 降级,不影响其他源
DOMAIN_EMAIL_SOURCES: dict = {
    'crtsh':   _emails_from_crtsh,
    'whois':   _emails_from_whois,
    'bing':    _emails_from_bing,
    'ddg':     _emails_from_ddg,
    'wayback': _emails_from_wayback,
    'github':  _emails_from_github,
}


def _fetch_robots_txt(scheme: str, host: str) -> tuple[set[str], list[str]]:
    """拉取 robots.txt,返回 (sitemap urls, disallow paths)。
    失败时返回空,不影响主流程。

    Disallow 只收对所有爬虫生效的规则:`User-agent: *` 分组,以及出现在任何 User-agent
    行之前的规则。之前不分组、见到 Disallow 就收 —— 站点只写一句针对 GPTBot 的
    `Disallow: /`(现在很常见),整站就一页都不爬,而且没有任何提示。"""
    url = f'{scheme}://{host}/robots.txt'
    resp = safe_get(url, timeout=DOMAIN_EMAIL_PAGE_TIMEOUT)
    if resp is None or resp.status_code != 200:
        return set(), []
    text = (resp.text or '')[:DOMAIN_EMAIL_MAX_BODY]
    sitemaps: set[str] = set()
    disallows: list[str] = []
    group_agents: list[str] = []  # 当前分组的 User-agent(连续多行 User-agent 共用一组规则)
    group_has_rules = False       # 当前分组已出现规则行 → 再遇到 User-agent 就是新分组
    seen_agent = False
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()  # 去掉行内注释
        key, sep, value = line.partition(':')
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == 'sitemap':
            if value:
                sitemaps.add(value)
        elif key == 'user-agent':
            if group_has_rules:
                group_agents, group_has_rules = [], False
            group_agents.append(value)
            seen_agent = True
        elif key in ('disallow', 'allow'):
            group_has_rules = True
            if key == 'disallow' and value and (not seen_agent or '*' in group_agents):
                disallows.append(value)
    return sitemaps, disallows


def _url_in_domain(url: str, target: str) -> bool:
    """URL 的 host 是否为 target 或其子域。
    用 .hostname(剥端口 / userinfo / 小写化)而非 .netloc:
    - `https://example.com:443/x` 不再被误判为站外
    - `https://example.com@evil.com/` 的真实 host 是 evil.com,不会被放行"""
    try:
        host = (urllib.parse.urlsplit(url).hostname or '').rstrip('.')
    except ValueError:
        return False
    return bool(host) and (host == target or host.endswith('.' + target))


_SITEMAP_LOC_RE = re.compile(r'<loc>\s*([^<\s]+)\s*</loc>', re.IGNORECASE)


def _fetch_sitemap_urls(sitemap_url: str, target_domain: str,
                       max_urls: int = 2000) -> set[str]:
    """拉取 sitemap.xml 提取 <loc> 标签 URL。支持 sitemap index 嵌套(一层)。

    sitemap 地址来自目标站自己的 robots.txt / sitemap index,属于不可信输入 ——
    只请求 target 本域(含子域)上的 sitemap,防止目标站把爬虫引向内网 / 第三方
    (crawler SSRF)。返回的页面 URL 同样只保留本域。"""
    target = target_domain.lower().rstrip('.')
    if not _url_in_domain(sitemap_url, target):
        return set()
    resp = safe_get(sitemap_url, timeout=DOMAIN_EMAIL_PAGE_TIMEOUT)
    if resp is None or resp.status_code != 200:
        return set()
    text = (resp.text or '')[:DOMAIN_EMAIL_MAX_BODY * 4]  # sitemap 通常较大
    urls: set[str] = set()
    nested: list[str] = []

    def _collect(body: str, allow_nested: bool) -> None:
        # 简单 regex 提 <loc>(避免 xml 解析复杂度)
        for m in _SITEMAP_LOC_RE.finditer(body):
            if len(urls) >= max_urls:
                return
            u = m.group(1).strip()
            if not u or not _url_in_domain(u, target):
                continue
            if u.endswith('.xml'):
                if allow_nested and u not in nested:
                    nested.append(u)
            else:
                urls.add(u)

    _collect(text, allow_nested=True)
    # 处理一层嵌套 sitemap index(最多展开 10 个)
    for nu in nested[:10]:
        if len(urls) >= max_urls:
            break
        sub_resp = safe_get(nu, timeout=DOMAIN_EMAIL_PAGE_TIMEOUT)
        if sub_resp is None or sub_resp.status_code != 200:
            continue
        _collect((sub_resp.text or '')[:DOMAIN_EMAIL_MAX_BODY * 4], allow_nested=False)
    return urls


def _is_path_disallowed(url: str, disallows: list[str]) -> bool:
    """判断 URL 是否被 robots.txt Disallow 命中(简单前缀匹配)。"""
    if not disallows:
        return False
    try:
        path = urllib.parse.urlsplit(url).path or '/'
    except ValueError:
        return False
    for d in disallows:
        if d == '/' or path.startswith(d):
            return True
    return False


def _crawl_domain_for_emails(domain: str, *,
                             max_pages: int = DOMAIN_EMAIL_DEFAULT_MAX_PAGES,
                             max_depth: int = DOMAIN_EMAIL_DEFAULT_DEPTH,
                             workers: int = DOMAIN_EMAIL_DEFAULT_WORKERS,
                             obey_robots: bool = True,
                             show_progress: bool = True,
                             page_limit: Optional[Callable[[int], int]] = None) -> dict:
    """深度爬取 domain,返回 {emails: set, pages_crawled: int, sitemap_found: bool, ...}.

    起点:robots.txt + sitemap.xml + 主页 + DOMAIN_EMAIL_PRIORITY_PATHS。
    BFS 跟内部链接,深度限制,礼貌速率限制(单域 500ms 间隔)。
    page_limit(已用页数) → 当前允许的页数,供调用方边爬边定预算(0 = 停止);不给就用 max_pages。
    两次请求的间隔固定,但不干等响应:最多 workers 个请求同时在路上 —— 响应慢的网站不会拖成一页一页地爬。"""
    target = domain.lower().rstrip('.')
    found_emails: set[str] = set()
    page_emails: dict = {}  # email → first 出现的 page url(用于 source 元数据)
    pages_crawled = 0
    robots_skipped = 0  # 被 robots.txt 挡下、没去请求的 URL 数(用于向用户解释「为什么一页没爬」)

    # 1) robots.txt
    sitemaps, disallows = _fetch_robots_txt('https', target)
    if not sitemaps and not disallows:
        # 试 http(有些 site 没 https)
        sitemaps, disallows = _fetch_robots_txt('http', target)
    if not obey_robots:
        disallows = []

    # 2) sitemap.xml(显式来自 robots 的 + 默认路径)
    sitemap_urls: set[str] = set(sitemaps)
    sitemap_urls.add(f'https://{target}/sitemap.xml')
    sitemap_urls.add(f'https://{target}/sitemap_index.xml')
    seed_urls: set[str] = set()
    sitemap_found = False
    for sm in sitemap_urls:
        urls = _fetch_sitemap_urls(sm, target, max_urls=max_pages * 2)
        if urls:
            sitemap_found = True
            seed_urls |= urls
        if len(seed_urls) >= max_pages * 2:
            break

    # 3) 排队顺序:固定的优先路径(主页 / 联系 / 关于 …)→ sitemap 里像联系页的 → 其余的(层级浅的在前)。
    #    之前种子放在 set 里,爬取顺序是随机的:sitemap 一大,页数预算常在碰到 /contact 之前就用完,
    #    而且同一个站每次跑的结果都不一样。
    ordered_seeds = [f'https://{target}{p}' for p in DOMAIN_EMAIL_PRIORITY_PATHS]
    ordered_seeds += sorted(seed_urls, key=lambda u: (not _is_contact_like_url(u), _url_path_depth(u), u))

    # 4) BFS 队列:(url, depth)。deque O(1) 出队;enqueued 去重 —— 每个 URL 只入队一次
    #    (旧实现 list.pop(0) + 同一导航链接每页重复入队,大站队列会膨胀到数万条)
    enqueued: set[str] = set(ordered_seeds)
    queue: deque = deque((u, 0) for u in dict.fromkeys(ordered_seeds))

    def _fetch_page(url: str) -> Optional[str]:
        """拉取一页 HTML,返 text 或 None。"""
        resp = safe_get(url, timeout=DOMAIN_EMAIL_PAGE_TIMEOUT, stream=True)
        if resp is None or resp.status_code != 200:
            return None
        try:
            ctype = (resp.headers.get('Content-Type') or '').lower()
            if 'html' not in ctype and 'text/' not in ctype and 'xml' not in ctype:
                return None
            chunks = []
            remaining = DOMAIN_EMAIL_MAX_BODY
            while remaining > 0:
                chunk = resp.raw.read(remaining, decode_content=True)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b''.join(chunks).decode('utf-8', errors='replace')
        except (OSError, ValueError, urllib3.exceptions.HTTPError, requests.exceptions.RequestException):
            return None
        finally:
            resp.close()

    def _next_page() -> Optional[tuple[str, int]]:
        """队列里下一个该请求的地址(跳过 robots.txt 不让爬的、不属于本站的)。"""
        nonlocal robots_skipped
        while queue:
            url, depth = queue.popleft()
            if _is_path_disallowed(url, disallows):
                robots_skipped += 1
                continue
            try:
                scheme = urllib.parse.urlsplit(url).scheme
            except ValueError:
                continue
            if scheme in ('http', 'https') and _url_in_domain(url, target):
                return url, depth
        return None

    started = time.time()
    last_request_ts = 0.0
    # 按发出的顺序处理响应(不是谁先回来先处理谁),同一个网站每次爬到的页面才会一样
    in_flight: deque = deque()          # (地址, 深度, future)
    window = 1                          # 先单独看首页:上面链到的联系页要排到其它页面前面
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        while True:
            while len(in_flight) < window:
                used = pages_crawled + len(in_flight)
                if used >= min(max_pages, page_limit(used) if page_limit else max_pages):
                    break
                if time.time() - started > DOMAIN_EMAIL_TOTAL_TIMEOUT or (page := _next_page()) is None:
                    break
                time.sleep(max(0.0, last_request_ts + DOMAIN_EMAIL_RATE_LIMIT_MS / 1000.0 - time.time()))
                last_request_ts = time.time()
                in_flight.append((*page, pool.submit(_fetch_page, page[0])))
            if not in_flight:
                break
            url, depth, future = in_flight.popleft()
            body = future.result()
            window = max(1, workers)
            if body is None:
                continue
            pages_crawled += 1
            for email in _extract_emails_from_text(body, target):
                if email not in found_emails:
                    found_emails.add(email)
                    page_emails[email] = url
            # 进度用「\n + 目标前缀」而不是 \r:几个目标同时在爬,\r 会互相覆盖
            if show_progress and pages_crawled % DOMAIN_EMAIL_PROGRESS_EVERY == 0 and sys.stderr.isatty():
                with _DEMAIL_PROGRESS_LOCK:
                    sys.stderr.write(f"   [{target}] pages={pages_crawled}/{max_pages} "
                                     f"emails={len(found_emails)} queue={len(queue)}\n")
                    sys.stderr.flush()
            if depth >= max_depth:
                continue
            for m in _HREF_RE.finditer(body):
                href = m.group(1).strip()
                if not href:
                    continue
                try:
                    abs_url = urllib.parse.urljoin(url, href).split('#', 1)[0]
                except ValueError:
                    continue
                if abs_url and abs_url not in enqueued:
                    enqueued.add(abs_url)
                    # 页面上链到的联系页插到队首;限制层级,免得 /support/articles/… 成百上千篇占满预算
                    if _is_contact_like_url(abs_url) and _url_path_depth(abs_url) <= 2:
                        queue.appendleft((abs_url, depth + 1))
                    else:
                        queue.append((abs_url, depth + 1))
    return {
        'emails': found_emails,
        'page_map': page_emails,  # email → first page url
        'pages_crawled': pages_crawled,
        'sitemap_found': sitemap_found,
        'robots_disallows': len(disallows),
        'robots_skipped': robots_skipped,
    }


# 模式生成:用户给的姓名 → 常见邮箱组合
_EMAIL_PATTERNS = (
    '{first}.{last}',
    '{f}.{last}',
    '{first}.{l}',
    '{first}{last}',
    '{f}{last}',
    '{first}_{last}',
    '{last}.{first}',
    '{first}',
    '{last}',
    '{f}{l}',
)


def _generate_email_patterns(names_csv: str, domain: str) -> list[str]:
    """从 'John Doe, Jane Smith' 生成模式邮箱。每个姓名生成 ~10 变体。
    输入用 [,;] 分隔多人,空白分隔 first/last。"""
    domain = domain.lower().strip()
    out: list[str] = []
    seen: set[str] = set()
    for entry in re.split(r'[,;]+', names_csv or ''):
        entry = entry.strip()
        if not entry:
            continue
        parts = re.split(r'\s+', entry)
        if not parts:
            continue
        first = re.sub(r'[^\w]', '', parts[0]).lower()
        last = re.sub(r'[^\w]', '', parts[-1]).lower() if len(parts) > 1 else ''
        if not first:
            continue
        f = first[0]
        last_initial = last[0] if last else ''
        for tpl in _EMAIL_PATTERNS:
            try:
                local = tpl.format(first=first, last=last, f=f, l=last_initial)
            except (KeyError, IndexError):
                continue
            local = local.strip('.').replace('..', '.')  # 干净化
            if not local:
                continue
            email = f'{local}@{domain}'
            if email not in seen:
                seen.add(email)
                out.append(email)
    return out


def _verify_smtp(email: str, *, helo_domain: str = 'spyeyes.osint',
                from_addr: str = 'verify@spyeyes.osint',
                timeout: float = 8.0) -> tuple[bool, str]:
    """SMTP HELO/MAIL/RCPT 验证邮箱是否存在。
    返回 (verified_bool, reason)。
    高调动作:走目标域 MX → SMTP 25 端口连接 → 提示用户负责合法性。"""
    if not HAS_DNS:
        return False, 'dns dependency missing'
    _, _, edom = email.rpartition('@')
    if not edom:
        return False, 'no domain part'
    try:
        # 拿 MX
        mx_ans = dns.resolver.resolve(edom, 'MX')
        mx_records = sorted(
            [(r.preference, str(r.exchange).rstrip('.')) for r in mx_ans])
        if not mx_records:
            return False, 'no MX records'
        # 试最高优先级 MX(preference 数字最小)
        target = mx_records[0][1]
    except Exception as e:
        return False, f'mx lookup failed: {e}'
    try:
        import smtplib
        with smtplib.SMTP(target, 25, timeout=timeout) as srv:
            srv.helo(helo_domain)
            srv.mail(from_addr)
            code, _ = srv.rcpt(email)
            # 250 = exists,550/551/553 = not exists,其它 = ambiguous
            if code in (250, 251):
                return True, f'rcpt accepted ({code})'
            if code in (550, 551, 553):
                return False, f'rcpt rejected ({code})'
            return False, f'rcpt ambiguous ({code})'
    except Exception as e:
        return False, f'smtp connect failed: {e}'


DOMAIN_EMAIL_TARGET_WORKERS = 5          # 同时爬几个子域名(每个各守 500ms 间隔)
# 子域名里一般没有给人看的页面:排到最后,预算有剩才爬
_MACHINE_HOST_RE = re.compile(r'(?:^|[.-])(?:api|cdn|static|assets?|img|images?|media|files?|dev|test|testing|stag(?:e|ing)|beta|'
                              r'status|monitor|git|ci|build\w*|sso|auth|login|vpn|ns\d*|mx\d*|smtp|imap|autodiscover)(?:\d*)(?:[.-]|$)')
_PEOPLE_HOST_RE = re.compile(r'contact|about|team|people|staff|support|help|press|career|jobs|communit|lists?\b|mail|members|uk\b')


def _rank_crawl_targets(subdomains: list, domain: str) -> list[str]:
    """值得爬的子域名,最可能写着邮箱的在前。打不开的(4xx / 5xx、没有网站)不爬;
    www 就是主站、标题和 IP 都相同的是同一个页面,也不重复爬。"""
    rows, seen = [], set()
    for sub in subdomains:
        host, status, title = sub.get('host') or '', sub.get('http_status'), sub.get('title')
        if not sub.get('alive') or not isinstance(status, int) or status >= 400 or host in (domain, f'www.{domain}'):
            continue
        page = (title, tuple(sub.get('a') or ()))
        if title and page in seen:
            continue
        seen.add(page)
        name = host[:-len(domain) - 1] if host.endswith(f'.{domain}') else host
        rank = 0 if _PEOPLE_HOST_RE.search(name) else 2 if _MACHINE_HOST_RE.search(name) else 1
        rows.append((rank, name.count('.'), name, host))
    return [host for *_, host in sorted(rows)]


def enumerate_domain_emails(domain: str, *,
                           crawl: bool = True,
                           include_subdomains: bool = True,
                           max_pages: int = DOMAIN_EMAIL_DEFAULT_MAX_PAGES,
                           max_depth: int = DOMAIN_EMAIL_DEFAULT_DEPTH,
                           workers: int = DOMAIN_EMAIL_DEFAULT_WORKERS,
                           obey_robots: bool = True,
                           guess_names: Optional[str] = None,
                           verify_smtp: bool = False,
                           show_progress: bool = True) -> dict:
    """域名邮箱枚举主入口。
    - 同时进行:查公开数据源、爬主站、发现子域名;子域名找到后挑最可能有邮箱的接着爬
    - 可选:按姓名生成常见写法(guess_names)、SMTP 验证(verify_smtp)

    页数预算 max_pages 是总数:主站至少拿一半,其余分给子域名(每个不少于 DOMAIN_EMAIL_MIN_PAGES_PER_TARGET 页,
    不够分的就不爬);子域名用不完的归主站。

    返回结构:
      {'domain': str,
       'emails': [{'address': str, 'sources': [str], 'page': str|None,
                   'verified': None | True | False, 'verify_reason': str|None}, ...],
       '_stats': {'total': int, 'by_source': {...}, 'pages_crawled': int,
                  'sitemap_found': bool, 'verified': int,
                  'targets_skipped': int,   # 页数预算不够、没爬的子域数
                  'robots_skipped': int,    # 被 robots.txt 挡下的 URL 数
                  'errors': {source: 原因代码}}}   # 见 _source_fail
    """
    normalized = _normalize_domain(domain)
    if normalized is None:
        return {'_error': t('err.invalid_domain', domain=(domain or '').strip()[:80])}
    domain = normalized

    # email → {sources: set, page: str|None}
    by_email: dict = {}

    def _add(email: str, source: str, page: Optional[str] = None) -> None:
        rec = by_email.setdefault(email.lower().strip(),
                                   {'sources': set(), 'page': None})
        rec['sources'].add(source)
        if page and not rec['page']:
            rec['page'] = page

    def _log(text: str, color: str = '', lead: str = '   ') -> None:
        if show_progress:
            _stage_log(f"{lead}{color or Color.Gr}{text}{Color.Reset}")

    main_floor = min(max_pages, max(DOMAIN_EMAIL_MIN_PAGES_PER_TARGET, max_pages // 2))
    slots = (max_pages - main_floor) // DOMAIN_EMAIL_MIN_PAGES_PER_TARGET
    want_subdomains = crawl and include_subdomains and HAS_DNS and slots > 0
    stop = threading.Event()                    # Ctrl-C 之后让还在爬的线程尽快收工

    def _find_targets() -> tuple[list[str], int]:
        """(要爬的子域名, 预算不够没排上的个数)"""
        found = enumerate_subdomains(domain, probe=True, show_progress=False)
        hosts = _rank_crawl_targets(found.get('subdomains') or [], domain)
        return hosts[:slots], max(0, len(hosts) - slots)

    def _crawl(target: str, pages: int, limit: Callable[[int], int]) -> dict:
        return _crawl_domain_for_emails(
            target, max_pages=pages, max_depth=max_depth, workers=workers, obey_robots=obey_robots,
            show_progress=show_progress, page_limit=lambda used: 0 if stop.is_set() else limit(used))

    def _main_limit(used: int) -> int:
        """主站先爬自己那一半;爬完了再等子域名的数量定下来,看还剩多少可以用。"""
        if used < main_floor or plan is None:
            return main_floor if plan is not None else max_pages
        try:
            hosts = plan.result()[0]
        except Exception:
            return max_pages
        return max_pages - len(hosts) * ((max_pages - main_floor) // len(hosts)) if hosts else max_pages

    _log(t('demails.stage_collect' if crawl else 'demails.stage_passive'), Color.Cy, '\n ')
    source_errors: dict = {}
    pages_crawled_total = targets_skipped = robots_skipped_total = 0
    sitemap_found_any = False
    main_ex = ThreadPoolExecutor(max_workers=len(DOMAIN_EMAIL_SOURCES) + 2)
    subs_ex = ThreadPoolExecutor(max_workers=DOMAIN_EMAIL_TARGET_WORKERS)
    pending: dict = {main_ex.submit(_run_source, fn, domain): ('source', name) for name, fn in DOMAIN_EMAIL_SOURCES.items()}
    plan: Optional[Future] = main_ex.submit(_find_targets) if want_subdomains else None
    if plan is not None:
        pending[plan] = ('plan', 'subdomains')
    if crawl:
        pending[main_ex.submit(_crawl, domain, max_pages, _main_limit)] = ('crawl', domain)
    try:
        while pending:
            for fut in wait(pending, return_when=FIRST_COMPLETED).done:
                kind, name = pending.pop(fut)
                try:
                    result = fut.result()
                except Exception as e:
                    if kind == 'source':
                        source_errors[name] = type(e).__name__
                    _log(t('demails.source_err', name=name, err=type(e).__name__), Color.Re)
                    continue
                if kind == 'source':
                    emails, failure = result
                    if failure:
                        source_errors[name] = failure
                        _log(t('demails.source_err', name=name, err=_source_error_text(failure)), Color.Ye)
                        continue
                    for addr in emails:
                        _add(addr, name)
                    _log(f"[{name:>8}] {len(emails)} {t('demails.found_emails')}", Color.Gr if emails else Color.Bl)
                elif kind == 'plan':
                    hosts, targets_skipped = result
                    _log(t('demails.subdomains_planned', n=len(hosts)), Color.Gr if hosts else Color.Bl)
                    if targets_skipped:
                        _log(t('demails.targets_capped', skipped=targets_skipped), Color.Ye)
                    share = (max_pages - main_floor) // len(hosts) if hosts else 0
                    for host in hosts:
                        pending[subs_ex.submit(_crawl, host, share, lambda used: max_pages)] = ('crawl', host)
                else:
                    for em in result.get('emails', set()):
                        _add(em, 'crawl', result.get('page_map', {}).get(em))
                    pages = result.get('pages_crawled', 0)
                    pages_crawled_total += pages
                    robots_skipped_total += result.get('robots_skipped', 0)
                    sitemap_found_any = sitemap_found_any or result.get('sitemap_found', False)
                    n_emails = len(result.get('emails', set()))
                    _log(t('demails.crawled', target=name, pages=pages, emails=n_emails), Color.Gr if n_emails else Color.Bl)
    except KeyboardInterrupt:
        stop.set()
        main_ex.shutdown(wait=False, cancel_futures=True)
        subs_ex.shutdown(wait=False, cancel_futures=True)
        raise
    main_ex.shutdown()
    subs_ex.shutdown()

    # 阶段 3:模式生成(opt-in)
    if guess_names:
        if show_progress:
            _stage_log(f"\n {Color.Cy}{t('demails.stage_guess')}{Color.Reset}")
        for em in _generate_email_patterns(guess_names, domain):
            _add(em, 'pattern')
        n_pat = sum(1 for v in by_email.values() if 'pattern' in v['sources'])
        if show_progress:
            _stage_log(f"   {Color.Gr}{n_pat} {t('demails.pattern_emails')}{Color.Reset}")

    # 阶段 4:SMTP 验证(opt-in)
    verified_count = 0
    if verify_smtp and by_email:
        if show_progress:
            _stage_log(f"\n {Color.Cy}{t('demails.stage_smtp', n=len(by_email))}{Color.Reset}")
            _stage_log(f"   {Color.Re}⚠ {t('demails.smtp_warn')}{Color.Reset}")
        for em, rec in list(by_email.items()):
            ok, reason = _verify_smtp(em)
            rec['verified'] = ok
            rec['verify_reason'] = reason
            if ok:
                verified_count += 1
            if show_progress and sys.stderr.isatty():
                sys.stderr.write(
                    f"\r   [smtp] {em[:40]:40} → "
                    f"{'✓' if ok else '✗'} {reason[:40]}     "
                )
                sys.stderr.flush()
        if show_progress and sys.stderr.isatty():
            sys.stderr.write('\r' + ' ' * 100 + '\r')
            sys.stderr.flush()

    # 整理输出:list of dict 按字母序
    emails_list = []
    for em in sorted(by_email.keys()):
        rec = by_email[em]
        emails_list.append({
            'address': em,
            'sources': sorted(rec['sources']),
            'page': rec.get('page'),
            'verified': rec.get('verified'),       # None / True / False
            'verify_reason': rec.get('verify_reason'),
        })

    # 按 source 统计
    by_source: dict = {}
    for em in emails_list:
        for s in em['sources']:
            by_source[s] = by_source.get(s, 0) + 1

    return {
        'domain': domain,
        'emails': emails_list,
        '_stats': {
            'total': len(emails_list),
            'by_source': by_source,
            'pages_crawled': pages_crawled_total,
            'sitemap_found': sitemap_found_any,
            'verified': verified_count,
            'targets_skipped': targets_skipped,
            'robots_skipped': robots_skipped_total,
            'errors': source_errors,
        },
    }


# ====================================================================
# v1.7.0: INVESTIGATE — 综合调查（一次输入域名,自动 fan-out + 单向接力,出综合报告）
# ====================================================================
# 设计:
#   1. 入口:do_investigate(target, ...) -> dict.MVP 仅支持 domain 实体
#   2. 阶段 1 并发:whois + mx + subdomain + domain-emails(4 个原子任务)
#   3. 阶段 2 单向 pivot(depth>=1):
#        subdomain.alive[*].a → track_ip(每 IP)         # 单向叶子,不回根
#        emails[*].address → track_username(local-part) # 单向叶子,不回根
#      物理上无环:user/ip 都不再反查域名 — 不可能出现"死循环"
#   4. 硬上限:
#        - budget (总时间硬超时;default 300s,深度 0 时只跑阶段 1)
#        - max_pivot_ips (默认 20 个 IP)
#        - max_pivot_emails (默认 15 个邮箱,且按"看着像真人名"评分排序优先)
#        - role-account 邮箱(noreply/info/...)自动跳过
#   5. 错误隔离:任何单任务失败只在自己槽位记 _error,其它任务照常进行

INVESTIGATE_DEFAULT_BUDGET = 300.0          # 5 分钟硬超时(深度 1 时)
INVESTIGATE_MAX_PIVOT_IPS = 20              # 子域接 IP 最多查 20 个 unique IP
INVESTIGATE_MAX_PIVOT_EMAILS = 15           # 邮箱接 user 最多 15 个邮箱
INVESTIGATE_MIN_PIVOT_EMAIL_LEN = 3         # local-part 长度门槛(防 a@x.com)
INVESTIGATE_EMAILS_MAX_PAGES = 80           # 综合调查默认轻量爬取(对比 domain-emails 默认 200)
INVESTIGATE_IP_PIVOT_WORKERS = 20           # v1.8.0:10 → 20,track_ip 单 HTTP 调用,可激进
INVESTIGATE_USER_PIVOT_OUTER_WORKERS = 4    # v1.8.0:Phase 2b 并行邮箱数(配合 INNER_WORKERS 控制总线程)
INVESTIGATE_USER_PIVOT_INNER_WORKERS = 50   # v1.8.0:每邮箱内部 worker 数(50×4=200 持平单 user 150)

# 邮箱本地部分 role-account 黑名单 → 自动跳过 user pivot
_EMAIL_NONPERSONAL_PREFIXES = frozenset({
    'noreply', 'no-reply', 'donotreply', 'do-not-reply', 'info',
    'admin', 'administrator', 'support', 'help', 'contact', 'hello',
    'sales', 'marketing', 'press', 'jobs', 'careers', 'team',
    'webmaster', 'postmaster', 'hostmaster', 'mailer-daemon', 'mailer',
    'abuse', 'security', 'privacy', 'legal', 'compliance', 'office',
    'billing', 'accounts', 'service', 'feedback', 'news', 'newsletter',
    'updates', 'notifications', 'notify', 'noticias', 'root',
})
# 邮件列表、部门、职务:`python-dev`、`psf-donations`、`conduct-wg` 都不是某个人。任一段出现就算
_EMAIL_GROUP_WORDS = _EMAIL_NONPERSONAL_PREFIXES | frozenset('''
account advert ads alerts alert all announce announcements api archive board bookings booking bot bugs bug build business ceo
cert chair ci committee community conduct conference contributors core council customer customers data dev devel developer
developers devops director discuss discussion dmca dns docs doc documentation domain domains donate donations download editor
editors email engineering enquiries events event everyone example fellow fellows finance foundation general git group groups
hq hr ideas infra invoice invoices issues it list lists mail main maintainers management media member members membership
noc noc ops order orders owner partners partnerships patches payments platform pr president product program project projects
psirt qa reception recruiting recruitment registrar registration release releases report reports request requests research
reservations sec secretary shop sig soc spam sponsor sponsors sponsorship staff steering store studio subscribe success
sysadmin system talent tech technical test testing trademark trademarks treasurer trust unsubscribe user username users web
website wg wiki workgroup your yourname firstname lastname name
presse kontakt contacto ventas soporte ayuda prensa empleo reservas'''.split())


def _personal_email_score(local: str, domain: str = '') -> int:
    """邮箱 @ 前面那段像不像某个人的用户名(0..3,越高越值得拿去查)。
       0 = 公用邮箱、邮件列表(info / python-dev / psf-donations)→ 不查
       1 = 很短的单个词(stan)→ 多半是到处都有人用的名字
       2 = 一般的单个词
       3 = 有辨识度:多段(john.doe)、带数字,或者比较长(kumaraditya)
    """
    lp = (local or '').lower().split('+')[0]  # 去掉 +tag
    parts = [p for p in re.split(r'[._-]+', lp) if p]
    own = domain.lower().split('.')[0]        # python-dev@python.org:带着自家域名的是列表,不是人
    if not parts or lp.isdigit() or lp in _EMAIL_NONPERSONAL_PREFIXES or any(p in _EMAIL_GROUP_WORDS or p == own for p in parts):
        return 0
    if (len(parts) > 1 and all(len(p) > 1 for p in parts)) or len(lp) >= 8 or re.search(r'[a-z]\d|\d[a-z]', lp):
        return 3
    return 2 if len(lp) > 4 else 1


def _detect_entity_type(target: str) -> str:
    """v1.7.0:实体侦测,返回 'domain' / 'email' / 'ip' / 'username' / 'unknown'.
    MVP 只 'domain' 走完整 investigate 流程,其余 v2 实现。"""
    s = (target or '').strip()
    if not s:
        return 'unknown'
    try:
        ipaddress.ip_address(s)
        return 'ip'
    except ValueError:
        pass
    if '@' in s and EMAIL_RE.match(s):
        return 'email'
    if '.' in s and _normalize_domain(s) is not None:
        return 'domain'
    if not _is_invalid_username(s):
        return 'username'
    return 'unknown'


def _build_investigate_graph(target: str, tasks: dict, pivots: dict) -> dict:
    """v1.7.0:把任务/接力结果折成图(nodes + edges),给 HTML 报告用.
    单向 DAG — domain 是根,其它节点都是叶子(无回边)。"""
    nodes: list = [{'id': target, 'type': 'domain', 'label': target}]
    edges: list = []
    seen_ids: set = {target}

    def _add_node(nid: str, ntype: str, label: Optional[str] = None) -> None:
        if nid in seen_ids:
            return
        seen_ids.add(nid)
        nodes.append({'id': nid, 'type': ntype, 'label': label or nid})

    def _add_edge(src: str, dst: str, kind: str) -> None:
        edges.append({'src': src, 'dst': dst, 'kind': kind})

    # WHOIS 注册邮箱
    w = tasks.get('whois') or {}
    if isinstance(w, dict) and '_error' not in w:
        wem = w.get('emails')
        if isinstance(wem, str):
            wem = [wem]
        for em in (wem or []):
            # 注册商的匿名转发地址(e89d6901ba3e…@contact.gandi.net)看不出任何信息,不画
            if isinstance(em, str) and em and not re.match(r'[0-9a-f]{16,}', em, re.I):
                _add_node(em, 'email')
                _add_edge(target, em, 'whois_email')

    # MX 服务器
    mx_d = tasks.get('mx') or {}
    if isinstance(mx_d, dict) and '_error' not in mx_d:
        for r in (mx_d.get('records') or []):
            ex = r.get('exchange') if isinstance(r, dict) else None
            if ex:
                _add_node(ex, 'mx', label=ex)
                _add_edge(target, ex, 'mx_record')

    # 子域名(只画 alive)
    sub_d = tasks.get('subdomain') or {}
    sub_list = sub_d.get('subdomains') if isinstance(sub_d, dict) else None
    for s in (sub_list or []):
        if isinstance(s, dict) and s.get('alive'):
            host = s.get('host', '')
            if host and host != target:
                _add_node(host, 'subdomain', label=host)
                _add_edge(target, host, 'subdomain')

    # 域名邮箱
    em_d = tasks.get('emails') or {}
    if isinstance(em_d, dict) and '_error' not in em_d:
        for e in (em_d.get('emails') or []):
            addr = e.get('address') if isinstance(e, dict) else None
            if addr:
                _add_node(addr, 'email', label=addr)
                _add_edge(target, addr, 'email')

    # Pivot IP — 用 subdomain.a 反查 host
    for ip in (pivots.get('ips') or {}).keys():
        _add_node(ip, 'ip', label=ip)
        for s in (sub_list or []):
            if isinstance(s, dict) and ip in (s.get('a') or []):
                _add_edge(s.get('host', ''), ip, 'resolves_to')

    # Pivot user 命中
    for addr, ud in (pivots.get('users') or {}).items():
        if not isinstance(ud, dict):
            continue
        result = ud.get('result')
        local = ud.get('local_part', '')
        if not isinstance(result, dict) or _is_common_name(result):     # 太常见的名字,报告里也不列出账号
            continue
        for plat_name, url in result.items():
            if plat_name.startswith('_') or not url:
                continue
            plat_id = f'platform:{plat_name}:{addr}'
            _add_node(plat_id, 'platform', label=f'{plat_name} / {local}')
            _add_edge(addr, plat_id, 'username_hit')

    return {'nodes': nodes, 'edges': edges}


def do_investigate(target: str, *,
                   depth: int = 1,
                   budget: float = INVESTIGATE_DEFAULT_BUDGET,
                   max_pivot_ips: int = INVESTIGATE_MAX_PIVOT_IPS,
                   max_pivot_emails: int = INVESTIGATE_MAX_PIVOT_EMAILS,
                   quick: bool = True,
                   probe: bool = True,
                   show_progress: bool = True) -> dict:
    """v1.7.0:综合调查 — domain 输入,自动 fan-out + 单向 pivot,出整合 dict.

    MVP 仅支持 domain 实体;其余实体类型返回 _error('only_domain').

    pivot 设计是单向 DAG(domain 是根,user/ip/mx/email 都是叶子),物理上不可能死循环。
    explosion 防御靠 cap:子域 → 最多 max_pivot_ips 个 IP;邮箱 → 按真人评分排前
    max_pivot_emails 个,role-account(noreply/info/...)自动跳过。
    """
    raw = (target or '').strip()
    if not raw:
        return {'_error': t('err.empty_input'), 'target': raw, 'entity_type': 'unknown'}

    entity = _detect_entity_type(raw)
    if entity != 'domain':
        return {'_error': t('err.investigate_only_domain'),
                'target': raw, 'entity_type': entity}

    normalized = _normalize_domain(raw)
    if normalized is None:
        return {'_error': t('err.invalid_domain', domain=raw[:80]),
                'target': raw, 'entity_type': entity}
    domain = normalized

    started_at = time.time()
    deadline = (started_at + budget) if budget and budget > 0 else float('inf')

    def _remaining() -> float:
        return max(0.0, deadline - time.time())

    if show_progress:
        _stage_log(f"\n {Color.Cy}{t('investigate.stage_start', target=domain)}{Color.Reset}")
        _stage_log(f" {Color.Wh}{t('investigate.stage_atomic')}{Color.Reset}")

    # 阶段 1:4 个原子任务并发(每个 task 内部已有自己的超时/异常处理)
    # 注意:emails 任务用 include_subdomains=False — 否则会再跑一遍 subdomain
    # 枚举(重复 + 慢 2x).综合调查里 subdomain 独立任务已经覆盖子域视图.
    def _task_whois() -> dict:
        return whois_lookup(domain)

    def _task_mx() -> dict:
        return mx_lookup(domain)

    def _task_subdomain() -> dict:
        return enumerate_subdomains(domain, probe=probe, show_progress=False)

    def _task_emails() -> dict:
        return enumerate_domain_emails(
            domain,
            crawl=True,
            include_subdomains=False,
            max_pages=INVESTIGATE_EMAILS_MAX_PAGES,
            show_progress=False,
        )

    tasks_result: dict = {'whois': None, 'mx': None, 'subdomain': None, 'emails': None}
    fn_map = {
        'whois': _task_whois, 'mx': _task_mx,
        'subdomain': _task_subdomain, 'emails': _task_emails,
    }
    tasks_failed = 0
    phase1_start = time.time()
    with ThreadPoolExecutor(max_workers=4) as ex:
        futures = {ex.submit(fn): name for name, fn in fn_map.items()}
        try:
            for fut in as_completed(futures):
                name = futures[fut]
                try:
                    tasks_result[name] = fut.result()
                except Exception as e:
                    tasks_result[name] = {'_error': str(e)}
                if isinstance(tasks_result[name], dict) and '_error' in tasks_result[name]:
                    tasks_failed += 1
                if show_progress:
                    ok = isinstance(tasks_result[name], dict) and '_error' not in tasks_result[name]
                    sym = '✓' if ok else '✗'
                    color = Color.Gr if ok else Color.Re
                    phase1_elapsed = int(time.time() - phase1_start)
                    _stage_log(f"   {color}{t('investigate.task_done', elapsed=phase1_elapsed, sym=sym, name=t(f'investigate.section_{name}'))}{Color.Reset}")
        except KeyboardInterrupt:
            ex.shutdown(wait=False, cancel_futures=True)
            raise

    # 阶段 2:单向 pivot(depth>=1 且仍有 budget)
    pivots: dict = {'ips': {}, 'users': {}}
    truncated = {'ips': 0, 'emails': 0}
    pivots_done = 0
    pivots_skipped = 0

    if depth >= 1 and _remaining() > 0:
        # Pivot 1:alive subdomain → IP enrichment(country/ASN/org)
        sub_data = tasks_result.get('subdomain') or {}
        if isinstance(sub_data, dict) and 'subdomains' in sub_data:
            all_alive_ips: Counter = Counter()
            for s in sub_data.get('subdomains', []) or []:
                if isinstance(s, dict) and s.get('alive'):
                    for ip in (s.get('a') or []):
                        if ip:
                            all_alive_ips[ip] += 1
            # 名额有限时,先查承载子域名最多的
            unique_ips = sorted(all_alive_ips, key=lambda ip: (-all_alive_ips[ip], ip))[:max_pivot_ips]
            truncated['ips'] = max(0, len(all_alive_ips) - len(unique_ips))

            if unique_ips:
                if show_progress:
                    _stage_log(f"\n {Color.Wh}{t('investigate.stage_ip_pivot', n=len(unique_ips))}{Color.Reset}")
                ip_total = len(unique_ips)
                ip_completed = 0
                with ThreadPoolExecutor(
                    max_workers=min(INVESTIGATE_IP_PIVOT_WORKERS, ip_total),
                ) as ex:
                    fut_to_ip = {ex.submit(track_ip, ip): ip for ip in unique_ips}
                    try:
                        for fut in as_completed(fut_to_ip):
                            ip = fut_to_ip[fut]
                            try:
                                pivots['ips'][ip] = fut.result()
                            except Exception as e:
                                pivots['ips'][ip] = {'_error': str(e)}
                                pivots_skipped += 1
                                ip_completed += 1
                                if show_progress:
                                    _stage_log(f"   {Color.Re}{t('investigate.ip_pivot_done', n=ip_completed, total=ip_total, sym='✗', ip=ip, summary='')}{Color.Reset}")
                                continue
                            ip_completed += 1
                            if isinstance(pivots['ips'][ip], dict) and '_error' in pivots['ips'][ip]:
                                pivots_skipped += 1
                                if show_progress:
                                    _stage_log(f"   {Color.Re}{t('investigate.ip_pivot_done', n=ip_completed, total=ip_total, sym='✗', ip=ip, summary='')}{Color.Reset}")
                            else:
                                pivots_done += 1
                                if show_progress:
                                    geo = pivots['ips'][ip] or {}
                                    cc = geo.get('country_code') or geo.get('country') or ''
                                    asn = (geo.get('connection') or {}).get('org', '') if isinstance(geo.get('connection'), dict) else ''
                                    summary = f' → {cc} {asn}'.rstrip() if (cc or asn) else ''
                                    _stage_log(f"   {Color.Gr}{t('investigate.ip_pivot_done', n=ip_completed, total=ip_total, sym='✓', ip=ip, summary=summary)}{Color.Reset}")
                            if _remaining() <= 0:
                                ex.shutdown(wait=False, cancel_futures=True)
                                if show_progress:
                                    _stage_log(f"   {Color.Ye}{t('investigate.budget_warn')}{Color.Reset}")
                                break
                    except KeyboardInterrupt:
                        ex.shutdown(wait=False, cancel_futures=True)
                        raise

        # Pivot 2:emails → username 扫描(local-part)
        email_data = tasks_result.get('emails') or {}
        if isinstance(email_data, dict) and '_error' not in email_data and _remaining() > 0:
            scored: list = []
            for em_rec in (email_data.get('emails') or []):
                addr = (em_rec.get('address') if isinstance(em_rec, dict) else '') or ''
                if '@' not in addr:
                    continue
                local = addr.split('@', 1)[0]
                if len(local) < INVESTIGATE_MIN_PIVOT_EMAIL_LEN:
                    continue
                if _is_invalid_username(local):
                    continue
                score = _personal_email_score(local, domain)
                if score == 0:  # 公用邮箱 / 邮件列表 → 跳过
                    continue
                scored.append((score, len(local), addr, local))
            # 有辨识度的先查:短名字(stan)到处都有人用,查了也看不出是谁
            scored.sort(key=lambda r: (-r[0], -r[1], r[2]))
            picks = scored[:max_pivot_emails]
            truncated['emails'] = max(0, len(scored) - len(picks))

            if picks:
                outer = min(INVESTIGATE_USER_PIVOT_OUTER_WORKERS, len(picks))
                if show_progress:
                    _stage_log(f"\n {Color.Wh}{t('investigate.stage_user_pivot', n=len(picks))}{Color.Reset}")
                # v1.8.0:从串行改并行 — outer 4 邮箱 × inner 50 worker = 200 总线程
                # (持平单 user 默认 150,单平台 burst 风险≈不变 因为 4 outer 同时打同一平台
                # 概率极低:每个 outer 同一时刻只有 1/1700 概率打 GitHub)
                cats = [QUICK_CATEGORY] if quick else None

                def _scan_one_email(payload: tuple) -> tuple:
                    """子线程:跑 track_username,返回 (addr, local, result_or_error_dict)。"""
                    addr_, local_ = payload
                    if _remaining() <= 0:
                        return addr_, local_, {'_error': 'budget_exceeded'}
                    try:
                        r = track_username(local_,
                                           max_workers=INVESTIGATE_USER_PIVOT_INNER_WORKERS,
                                           timeout=3.0, categories=cats,
                                           show_progress=False)
                        return addr_, local_, {'result': r}
                    except Exception as exc:
                        return addr_, local_, {'_error': str(exc)}

                user_completed = 0
                user_total = len(picks)
                with ThreadPoolExecutor(max_workers=outer) as ex_users:
                    fut_to_pick = {
                        ex_users.submit(_scan_one_email, (addr, local)): (addr, local)
                        for _, _, addr, local in picks
                    }
                    try:
                        for efut in as_completed(fut_to_pick):
                            addr, local = fut_to_pick[efut]
                            try:
                                _addr, _local, payload = efut.result()
                            except Exception as exc:  # 应该不会到这里(_scan_one_email 已捕获)
                                payload = {'_error': str(exc)}
                            user_completed += 1
                            if '_error' in payload:
                                pivots['users'][addr] = {'local_part': local, '_error': payload['_error']}
                                pivots_skipped += 1
                                if show_progress:
                                    _stage_log(f"   {Color.Re}{t('investigate.user_pivot_done', n=user_completed, total=user_total, sym='✗', local=local, summary='')}{Color.Reset}")
                            else:
                                r = payload['result']
                                pivots['users'][addr] = {'local_part': local, 'result': r}
                                pivots_done += 1
                                if show_progress:
                                    # 计 hit 数:dict 里非 None 且非以 _ 开头的 key 个数
                                    hits = sum(1 for k, v in (r or {}).items()
                                               if v is not None and not k.startswith('_'))
                                    summary = f' → {t("msg.hits", n=hits)}' if hits else ''
                                    _stage_log(f"   {Color.Gr}{t('investigate.user_pivot_done', n=user_completed, total=user_total, sym='✓', local=local, summary=summary)}{Color.Reset}")
                            if _remaining() <= 0:
                                ex_users.shutdown(wait=False, cancel_futures=True)
                                if show_progress:
                                    _stage_log(f"   {Color.Ye}{t('investigate.budget_warn')}{Color.Reset}")
                                break
                    except KeyboardInterrupt:
                        ex_users.shutdown(wait=False, cancel_futures=True)
                        raise

    elapsed = time.time() - started_at
    budget_exceeded = bool(budget) and budget > 0 and _remaining() <= 0
    graph = _build_investigate_graph(domain, tasks_result, pivots)

    if show_progress:
        _stage_log(f"\n {Color.Cy}{t('investigate.elapsed_total', elapsed=int(elapsed))}{Color.Reset}")

    return {
        'entity_type': 'domain',
        'target': domain,
        'depth': depth,
        'started_at': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started_at)),
        'finished_at': time.strftime('%Y-%m-%d %H:%M:%S'),
        'elapsed': round(elapsed, 2),
        'tasks': tasks_result,
        'pivots': pivots,
        'graph': graph,
        '_stats': {
            'tasks_done': sum(1 for v in tasks_result.values()
                              if isinstance(v, dict) and '_error' not in v),
            'tasks_failed': tasks_failed,
            'pivots_done': pivots_done,
            'pivots_skipped': pivots_skipped,
            'truncated': truncated,
            'budget_exceeded': budget_exceeded,
        },
    }


# ====================================================================
# 输出格式化
# ====================================================================
def _print_section_header(section_key: str, *, equals: int = 10) -> None:
    """打印 `========== Section ==========` 标题。多处 print_* 函数共用。"""
    bar = '=' * equals
    print(f"\n {Color.Wh}{bar} {Color.Gr}{t(section_key)} {Color.Wh}{bar}")


def _emit_json(data: Any) -> None:
    """统一 JSON 输出（中文不转义、缩进 2、datetime 等回退 str）。
    所有 CLI 子命令 --json 走这里。"""
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def print_banner() -> None:
    sys.stderr.write(f"""{Color.Brand}
███████╗██████╗ ██╗   ██╗███████╗██╗   ██╗███████╗███████╗
██╔════╝██╔══██╗╚██╗ ██╔╝██╔════╝╚██╗ ██╔╝██╔════╝██╔════╝
███████╗██████╔╝ ╚████╔╝ █████╗   ╚████╔╝ █████╗  ███████╗
╚════██║██╔═══╝   ╚██╔╝  ██╔══╝    ╚██╔╝  ██╔══╝  ╚════██║
███████║██║        ██║   ███████╗   ██║   ███████╗███████║
╚══════╝╚═╝        ╚═╝   ╚══════╝   ╚═╝   ╚══════╝╚══════╝
       {Color.Wh}👁  All-in-One OSINT Toolkit  ·  github.com/Akxan/SpyEyes  👁{Color.Reset}
""")


def _map_url(lat: float, lon: float) -> str:
    return f'https://www.google.com/maps?q={lat},{lon}'


def _print_sections(sections: list) -> None:
    """[(标题, [(标签, 值), ...]), ...] → 终端分节输出,各节的冒号对齐。"""
    width = max([12, *(display_width(label) for _, rows in sections for label, _ in rows)])
    for title, rows in sections:
        print(f"\n {Color.Cy}{title}{Color.Reset}")
        for label, value in rows:
            print_field(label, value, width=width)


def _flat_record(data: dict, nested: tuple) -> dict:
    """把 nested 里列的子对象展开一层:{'connection': {'asn': 1}} → {'connection.asn': 1}。"""
    flat: dict = {}
    for key, value in data.items():
        if key in nested and isinstance(value, dict):
            flat.update({f'{key}.{k}': v for k, v in value.items()})
        else:
            flat[str(key)] = value
    return flat


def _sections_of(groups: list, flat: dict, known: frozenset) -> list:
    """去掉空行和空节;接口新增的、不认识的字段原样列在最后,不悄悄丢掉。"""
    rest = [(k, _report_value(v)) for k, v in flat.items()
            if k not in known and k not in _RECORD_SKIP and not k.startswith('_') and v not in (None, '', [], {})]
    groups = [(title, [(label, value) for label, value in rows if value not in (None, '')]) for title, rows in groups]
    return [(title, rows) for title, rows in [*groups, (t('report.other'), rest)] if rows]


# 首都、国际区号、大洲这类与查询目的无关的字段不展示,JSON / CSV 里仍然完整保留
_IP_KNOWN = frozenset({
    'ip', 'type', 'country', 'country_code', 'region', 'region_code', 'city', 'postal', 'latitude', 'longitude', 'is_eu',
    'continent', 'calling_code', 'capital', 'flag', 'connection', 'timezone', 'connection.asn', 'connection.org',
    'connection.isp', 'connection.domain', 'connection.type', 'connection.rir', 'timezone.id', 'timezone.abbr', 'timezone.utc',
    'readme'})
# 接口给的网络用途 → 翻译 key;没见过的值原样显示
_IP_NETWORK_KINDS = {'hosting': 'ip.net_hosting', 'isp': 'ip.net_isp', 'business': 'ip.net_business', 'education': 'ip.net_education'}


def _ip_sections(data: dict) -> list:
    """IP 归属的各个小节,终端和报告共用。"""
    flat = _flat_record(data, ('connection', 'timezone', 'flag'))
    try:
        lat, lon = float(data['latitude']), float(data['longitude'])
        spot, link = f'{lat}, {lon}', _map_url(lat, lon)
    except (KeyError, TypeError, ValueError):
        spot = link = ''
    org, isp, asn, usage = (flat.get(f'connection.{k}') for k in ('org', 'isp', 'asn', 'type'))
    clock = ', '.join(x for x in (flat.get('timezone.abbr'), f"UTC{flat['timezone.utc']}" if flat.get('timezone.utc') else '') if x)
    zone = f"{flat.get('timezone.id') or ''} ({clock})".strip() if clock else flat.get('timezone.id')
    return _sections_of([
        (t('ip.section_place'), [
            (t('field.country'), localized_country(data.get('country_code'), data['country']) if data.get('country') else ''),
            (t('field.region'), data.get('region')), (t('field.city'), data.get('city')), (t('field.postal'), data.get('postal')),
            (t('field.coordinates'), spot), (t('field.maps'), link), (t('field.timezone'), zone),
            (t('field.is_eu'), _report_value(data['is_eu']) if isinstance(data.get('is_eu'), bool) else '')]),
        (t('ip.section_network'), [
            (t('field.org'), org), (t('field.isp'), isp if isp != org else ''), (t('field.asn'), f'AS{asn}' if asn else ''),
            (t('field.domain'), flat.get('connection.domain')),
            (t('field.net_kind'), t(_IP_NETWORK_KINDS[usage]) if usage in _IP_NETWORK_KINDS else usage)]),
    ], flat, _IP_KNOWN)


def print_ip_info(ip: str, data: dict) -> None:
    _print_section_header('section.ip', equals=13)
    print()
    if '_error' in data:
        print(f" {Color.Re}{t('err.query_failed', msg=data['_error'])}{Color.Reset}")
        return
    print_field(t('field.target_ip'), f"{ip} ({data['type']})" if data.get('type') else ip, width=12)
    _print_sections(_ip_sections(data))


def _myip_verdict(data: dict) -> tuple[str, str]:
    """本机 IP 的结论:(等级, 文字)。等级 warn = 需要留意,note = 一般说明。"""
    if data.get('proxied'):
        return ('warn', t('myip.leak_v6')) if data.get('ipv6_leak') else ('note', t('myip.proxied'))
    if data.get('proxied') is False:
        return 'note', t('myip.proxy_unused' if data.get('via') else 'myip.no_proxy')
    return 'warn', t('myip.unknown_via' if data.get('via') else 'myip.unknown')


def _myip_rows(brief: dict) -> list:
    """一个 IP 的归属 → [(标签, 值)]。"""
    place = ' · '.join(str(x) for x in (localized_country(brief.get('country_code'), brief.get('country') or ''),
                                        brief.get('region'), brief.get('city')) if x)
    isp = str(brief.get('isp') or '') + (f" (AS{brief['asn']})" if brief.get('asn') else '')
    return [(label, value) for label, value in ((t('myip.address'), brief.get('ip')), (t('report.place'), place),
                                                (t('myip.isp'), isp.strip())) if value]


def _myip_sections(data: dict) -> list:
    """本机 IP 的各个小节:[(标题, [(标签, 值), ...]), ...]。终端和报告共用。"""
    out = []
    if data.get('proxied'):
        out = [(t('myip.section_exit'), _myip_rows(data.get('exit') or {'ip': data.get('ip')})),
               (t('myip.section_real'), _myip_rows(data['real']))]
    elif data.get('ip'):
        out = [(t('myip.section_public'), _myip_rows(data.get('exit') or {'ip': data['ip']}))]
    if data.get('ipv6'):
        out.append((t('myip.section_v6'), _myip_rows(data['ipv6'])))
    local = [(t('myip.lan'), data.get('lan_ip')), (t('myip.interface'), data.get('interface')),
             (t('myip.via'), t(f"myip.via_{data['via']}") if data.get('via') else '')]
    if any(value for _, value in local):
        out.append((t('myip.section_local'), [(label, value) for label, value in local if value]))
    return out


def print_my_ip(data: dict) -> None:
    _print_section_header('section.my_ip')
    if '_error' in data:
        print(f"\n {Color.Re}{t('msg.network_failed')}{Color.Reset}")
        return
    level, text = _myip_verdict(data)
    print(f"\n {Color.Ye if level == 'warn' else Color.Wh}{text}{Color.Reset}")
    _print_sections(_myip_sections(data))


_PHONE_KNOWN = frozenset({
    'location', 'country', 'region_code', 'timezones', 'carrier', 'carrier_note', 'is_valid', 'is_possible', 'international',
    'mobile_dial', 'national', 'e164', 'country_code', 'number_type', 'carrier_realtime', 'carrier_realtime_hint',
    'carrier_realtime_error'})


def _phone_sections(data: dict) -> list:
    """号码信息的各个小节,终端和报告共用。"""
    dial = data.get('mobile_dial')
    return _sections_of([
        (t('phone.section_number'), [
            (t('field.intl_format'), data.get('international')), (t('field.e164_format'), data.get('e164')),
            (t('field.mobile_dial'), dial if dial != data.get('international') else ''),
            (t('field.number_type'), data.get('number_type'))]),
        (t('phone.section_origin'), [
            (t('field.country'), localized_country(data.get('region_code'), data['country']) if data.get('country') else ''),
            (t('field.location'), data.get('location')), (t('field.carrier'), data.get('carrier')),
            (t('field.carrier_realtime'), data.get('carrier_realtime')), (t('field.timezone'), _report_value(data.get('timezones') or ''))]),
    ], data, _PHONE_KNOWN)


def _phone_notes(data: dict) -> list[tuple[str, str]]:
    """关于运营商的说明:[(等级, 文字)]。等级 error = 实时查询失败。"""
    notes = [('note', data['carrier_note'])] if data.get('carrier_note') else []
    if data.get('carrier_realtime_error'):
        notes.append(('error', data['carrier_realtime_error']))
    elif data.get('carrier_realtime_hint'):
        notes.append(('note', data['carrier_realtime_hint']))
    return [] if data.get('carrier_realtime') else notes


def print_phone_info(data: dict) -> None:
    _print_section_header('section.phone')
    print()
    if '_error' in data:
        print(f" {Color.Re}{data['_error']}{Color.Reset}")
        return
    valid = data.get('is_valid')
    print(f" {Color.Wh if valid else Color.Ye}{t('phone.valid' if valid else 'phone.invalid')}{Color.Reset}")
    _print_sections(_phone_sections(data))
    for level, text in _phone_notes(data):
        print(f"{chr(10) if level == 'note' and text == data.get('carrier_note') else ''}"
              f" {Color.Re if level == 'error' else Color.Bl}{text}{Color.Reset}")


def _platform_only(d: dict) -> dict:
    """从 track_username 返回的 dict 中只取出平台名→URL 项（跳过 _statuses 等私有 key）。
    注意：仅供 username 扫描结果使用 —— 批量 mx/whois 的 key 是用户传入的域名
    （包括合法的 _dmarc.example.com 等以 _ 开头的子域），不能套用此过滤。"""
    return {k: v for k, v in d.items() if not k.startswith('_')}


def _is_common_name(result: dict) -> bool:
    """到处都有人用的名字(stan、barry):命中再多也说明不了是同一个人。"""
    plat = _platform_only(result)
    return len(plat) >= 100 and sum(1 for url in plat.values() if url) > len(plat) * COMMON_NAME_HIT_RATE


def _unanswered_platforms(result: dict) -> list[tuple[str, str, str]]:
    """没给出回答的知名平台(精选列表里的):[(平台, 主页地址, 状态)]。
    Instagram 拦住了查询,和 Instagram 上没有这个人,是两回事 —— 列出来让用户自己点开看。"""
    statuses, username = result.get('_statuses'), result.get('_username')
    if not isinstance(statuses, dict) or not username:
        return []
    return [(p.name, p.url.format(username), statuses[p.name]) for p in _CURATED_PLATFORMS
            if statuses.get(p.name) in (STATUS_WAF, STATUS_NETWORK_ERROR, STATUS_UNVERIFIABLE)]


def _username_json_view(data: Any) -> Any:
    """username 扫描结果的公开 JSON 视图:剥掉 _statuses 等内部 key,但保留 _recursive
    层级数据(递归扫描的核心产出)。`--json` 输出与 `--save x.json` 共用此函数,
    保证两条路径产出一致(之前 --save 会把 _recursive 一并剥掉)。"""
    if not isinstance(data, dict) or '_error' in data:
        return data
    return {k: v for k, v in data.items() if k == '_recursive' or not k.startswith('_')}


def _print_recursive_summary(rec: dict) -> None:
    """打印递归扫描的层级总结（v1.1.0）。"""
    levels = rec.get('levels') or []
    if not levels:
        return
    print()
    print(f" {Color.Cy}━━━ {t('recursive.title')} ━━━{Color.Reset}")
    for level in levels:
        depth = level.get('depth', 0)
        name = level.get('username', '')
        n_found = level.get('found', 0)
        if 'error' in level:
            print(f"  {Color.Re}[depth {depth}]{Color.Reset} {name}: {level['error']}")
        else:
            print(f"  {Color.Bl}[depth {depth}]{Color.Reset} {Color.Wh}{name}{Color.Reset}  →  "
                  f"{Color.Gr}{t('msg.hits', n=n_found)}{Color.Reset}")
    total = rec.get('total_found', 0)
    depths = max((lvl.get('depth', 0) for lvl in levels), default=0) + 1
    print(f"\n {Color.Cy}{t('msg.recursive_done', total=total, depths=depths)}{Color.Reset}")


def _variation_note(scan: dict) -> str:
    """变形扫描汇总表里的说明:扫不成的原因,或者「这个名字太常见」。"""
    return str(scan['_error']) if '_error' in scan else t('permute.common') if _is_common_name(scan) else ''


def _print_variation_summary(scans: dict) -> None:
    """变形扫描结束后的汇总:每个变形命中几个,不用往回翻。"""
    print(f"\n {Color.Cy}{t('permute.overview')}{Color.Reset}")
    width = max(display_width(name) for name in scans)
    for name, scan in scans.items():
        found = sum(1 for url in _platform_only(scan).values() if url)
        pad = ' ' * (width - display_width(name))
        print(f"  {Color.Wh if found else Color.Bl}{name}{pad}  {found:>4}{Color.Reset}"
              f"  {Color.Bl}{_variation_note(scan)}{Color.Reset}".rstrip())


def print_username_results(results: dict, show_all: bool = False) -> None:
    _print_section_header('section.username')
    print()
    if isinstance(results, dict) and '_error' in results:
        print(f" {Color.Re}{t('err.query_failed', msg=results['_error'])}{Color.Reset}")
        return
    statuses = results.get('_statuses', {}) if isinstance(results, dict) else {}
    plat_results = _platform_only(results)
    found = sum(1 for v in plat_results.values() if v)
    print(f" {Color.Wh}{t('msg.scan_summary', total=len(plat_results), found=found)}{Color.Reset}")
    # 打印 status 摘要（WAF / invalid / 网络错误）—— 让用户知道结果可信度
    if statuses:
        status_counts = Counter(statuses.values())
        notes = []
        if status_counts.get(STATUS_WAF, 0):
            notes.append(f"{Color.Mage}{t('username.note_waf', n=status_counts[STATUS_WAF])}{Color.Reset}")
        if status_counts.get(STATUS_UNVERIFIABLE, 0):
            notes.append(f"{Color.Ye}{t('username.note_unverifiable', n=status_counts[STATUS_UNVERIFIABLE])}{Color.Reset}")
        if status_counts.get(STATUS_INVALID_USERNAME, 0):
            notes.append(f"{Color.Bl}{t('username.note_skipped', n=status_counts[STATUS_INVALID_USERNAME])}{Color.Reset}")
        if status_counts.get(STATUS_NETWORK_ERROR, 0):
            notes.append(f"{Color.Re}{t('username.note_neterr', n=status_counts[STATUS_NETWORK_ERROR])}{Color.Reset}")
        if notes:
            print(f" {Color.Ye}[ {t('username.note_label')} ] {Color.Reset}" + "  ·  ".join(notes))
    if found:
        print(f" {Color.Ye if _is_common_name(results) else Color.Bl}{_same_person_text(results)}{Color.Reset}")
    if not show_all:
        print(f" {Color.Bl}{t('msg.show_all_hint')}{Color.Reset}")
    print()
    # 按类别分组打印;类别内部保持平台库的顺序(名气大的在前)
    for cat in CATEGORY_ORDER:
        cat_platforms = [p for p in _get_platforms() if p.category == cat and p.name in plat_results]
        if not cat_platforms:
            continue
        cat_found_list = [p for p in cat_platforms if plat_results.get(p.name)]
        cat_found = len(cat_found_list)
        # 默认只显示有命中的类别；--all 时显示所有
        if not show_all and cat_found == 0:
            continue
        cat_label = t(f'cat.{cat}')
        print(f" {Color.Cy}┌─ {cat_label} ({cat_found}/{len(cat_platforms)}) ─{Color.Reset}")
        if show_all:
            platforms_to_show = cat_found_list + [p for p in cat_platforms if not plat_results.get(p.name)]
        else:
            platforms_to_show = cat_found_list
        for p in platforms_to_show:
            url = plat_results.get(p.name)
            if url:
                print(f" {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {_pad(p.name, 28)} {Color.Gr}{url}{Color.Reset}")
            else:
                # 区分「未找到」「WAF 拦截」「无效用户名」
                p_status = statuses.get(p.name, STATUS_NOT_FOUND)
                if p_status == STATUS_WAF:
                    note = f"{Color.Mage}{t('username.tag_waf')}{Color.Reset}"
                elif p_status == STATUS_UNVERIFIABLE:
                    note = f"{Color.Ye}{t('username.tag_unverifiable')}{Color.Reset}"
                elif p_status == STATUS_INVALID_USERNAME:
                    note = f"{Color.Bl}{t('username.tag_skipped')}{Color.Reset}"
                elif p_status == STATUS_NETWORK_ERROR:
                    note = f"{Color.Re}{t('username.tag_neterr')}{Color.Reset}"
                else:
                    note = f"{Color.Ye}{t('msg.not_found')}"
                print(f" {Color.Wh}[ {Color.Re}- {Color.Wh}] {_pad(p.name, 28)} {note}{Color.Reset}")
        print()
    unanswered = [] if show_all else _unanswered_platforms(results)
    if unanswered:
        print(f" {Color.Cy}┌─ {t('username.unanswered')} ({len(unanswered)}) ─{Color.Reset}")
        print(f" {Color.Bl}{t('username.unanswered_hint')}{Color.Reset}")
        for name, url, _ in unanswered:
            print(f" {Color.Wh}[ {Color.Ye}? {Color.Wh}] {_pad(name, 28)} {Color.Bl}{url}{Color.Reset}")
        print()


# WHOIS 结果的展示顺序和标签(终端与各种报告共用)。第三项为 True 的字段查到了才显示,其余没有也留一行「(无)」
_WHOIS_FIELDS = (
    ('domain',           'field.whois_domain',     False),
    ('registrar',        'field.registrar',        False),
    ('registrar_url',    'field.registrar_url',    True),
    ('registrar_id',     'field.registrar_id',     True),
    ('registrant',       'field.registrant',       True),
    ('org',              'field.whois_org',        False),
    ('country',          'field.whois_country',    False),
    ('address',          'field.address',          True),
    ('registrant_phone', 'field.registrant_phone', True),
    ('emails',           'field.emails',           False),
    ('creation_date',    'field.creation_date',    False),
    ('expiration_date',  'field.expiration_date',  False),
    ('updated_date',     'field.updated_date',     False),
    ('status',           'field.status',           False),
    ('dnssec',           'field.dnssec',           True),
    ('abuse_email',      'field.abuse_email',      True),
    ('abuse_phone',      'field.abuse_phone',      True),
    ('sources',          'field.sources',          True),
    ('name_servers',     'field.name_servers',     False),
    ('dns_provider',     'field.dns_provider',     True),
    ('mail_provider',    'field.mail_provider',    True),
    ('mail_servers',     'field.mail_servers',     True),
    ('server_host',      'field.server_host',      True),
    ('servers',          'field.servers',          True),
    ('cdn',              'field.cdn',              True),
)
_WHOIS_INFRA_KEYS = ('name_servers', 'dns_provider', 'mail_provider', 'mail_servers', 'server_host', 'servers', 'cdn')
# 综合调查的终端摘要只列这几项(完整内容在报告里)
_WHOIS_SUMMARY_KEYS = ('registrar', 'registrant', 'org', 'creation_date', 'expiration_date', 'emails',
                       'name_servers', 'dns_provider', 'mail_provider', 'servers', 'cdn')


def _server_lines(servers: list) -> list[str]:
    """服务器列表 → 每个服务商一行:'Fastly, Inc. (AS54113) · 美国 — 151.101.0.223, 151.101.64.223'。"""
    groups: dict[str, list[str]] = {}
    for s in _dict_items(servers):
        who = f"{s['provider']} (AS{s['asn']})" if s.get('provider') and s.get('asn') else s.get('provider') or ''
        where = localized_country(s.get('country_code'), s.get('country') or '') if s.get('country') else ''
        groups.setdefault(' · '.join(x for x in (who, where) if x), []).append(str(s.get('ip')))
    return [f"{label} — {', '.join(ips)}" if label else ', '.join(ips) for label, ips in groups.items()]


def _whois_value(data: dict, key: str) -> Union[str, list[str], None]:
    """一个字段的展示文字。返回 list 表示要分行显示。"""
    value = data.get(key)
    if key == 'registrant' and data.get('registrant_privacy'):
        if data['registrant_privacy'] == 'redacted':
            return t('whois.redacted')
        return t('whois.proxy', name=value or data.get('org') or '')
    if key == 'registrant' and not value and not data.get('org') and data.get('registrar'):
        return t('whois.not_published')            # 查到了注册信息、但里面没有所有人:明说,别让人以为漏查
    if key == 'servers':
        return _server_lines(value or []) or None
    if value is None or value == '' or value == []:
        return None
    if key == 'dnssec':
        return t('whois.dnssec_on') if value is True else t('whois.dnssec_off') if value is False else str(value)
    if key == 'cdn':
        return t('whois.cdn_note', name=value)
    if key == 'country' and isinstance(value, str) and re.fullmatch(r'[A-Za-z]{2}', value):
        return localized_country(value, value.upper())
    if key == 'sources':
        return ' + '.join(str(v) for v in value)
    if isinstance(value, (list, tuple, set)):
        return ', '.join(str(v) for v in value)
    return str(value)


def _whois_rows(data: dict, keys: Optional[tuple] = None) -> list[tuple[str, Union[str, list[str], None]]]:
    """按展示顺序给出 (标签, 值)。查到了才显示的字段没有值时不出现。"""
    rows = []
    for key, label_key, optional in _WHOIS_FIELDS:
        if keys is not None and key not in keys:
            continue
        value = _whois_value(data, key)
        if value is not None or not optional:
            rows.append((t(label_key), value))
    return rows


def _print_whois_rows(rows: list) -> None:
    for label, value in rows:
        first, *rest = value if isinstance(value, list) else [value]
        print_field(label, first if first is not None else t('msg.none'), width=18)
        for line in rest:                       # 多个服务商:后续行与第一行的值对齐
            print(f"{' ' * 22}{Color.Gr}{line}{Color.Reset}")


def print_whois(data: dict) -> None:
    _print_section_header('section.whois')
    print()
    infra = {k: data[k] for k in _WHOIS_INFRA_KEYS if data.get(k)}
    if '_error' in data:
        print(f" {Color.Re}{data['_error']}{Color.Reset}")
        if not infra:
            return
    else:
        _print_whois_rows(_whois_rows(data, tuple(k for k, _, _ in _WHOIS_FIELDS if k not in _WHOIS_INFRA_KEYS)))
    print(f"\n {Color.Cy}{t('whois.section_infra')}{Color.Reset}")
    _print_whois_rows(_whois_rows(infra, _WHOIS_INFRA_KEYS))


def print_mx(data: dict) -> None:
    _print_section_header('section.mx')
    print()
    if '_error' in data:
        print(f" {Color.Re}{data['_error']}{Color.Reset}")
        return
    print_field(t('field.mx_domain'), data['domain'], width=12)
    if data.get('provider'):
        print_field(t('field.mail_provider'), data['provider'], width=12)
    print()
    for r in data['records']:
        print(f"  {Color.Wh}{t('field.priority')} {r['preference']:>4}  →  {Color.Gr}{r['exchange']}{Color.Reset}")


def print_email(result: dict) -> None:
    _print_section_header('section.email')
    print()
    if not result.get('syntax_valid'):
        print_field(t('field.email'), result.get('email'), width=12)
        print(f" {Color.Re}{result.get('_error', '')}{Color.Reset}")
        return
    ok = result.get('mx_valid')
    print(f" {Color.Wh if ok else Color.Re}{t('email.ok') if ok else result.get('mx_error_msg') or result.get('mx_error', '')}{Color.Reset}")
    print()
    print_field(t('field.email'), result['email'], width=12)
    print_field(t('field.domain'), result['domain'], width=12)
    if result.get('kind'):
        print_field(t('email.kind'), t(f"email.kind_{result['kind']}"), width=12)
    if result.get('provider'):
        print_field(t('field.mail_provider'), result['provider'], width=12)
    for r in result.get('mx_records') or []:
        print(f"  {Color.Wh}{t('field.priority')} {r['preference']:>4}  →  {Color.Gr}{r['exchange']}{Color.Reset}")


def _email_source_group(sources) -> str:
    """邮箱展示分组:'crawl'(爬到过)/ 'passive'(任一被动源佐证)/ 'pattern'(纯模式猜测)。
    之前只认 crtsh / whois / crawl 三个来源 —— 被 Bing / DDG / Wayback / GitHub 证实存在的
    模式邮箱仍被归进「未验证的猜测」。"""
    srcs = set(sources or [])
    if 'crawl' in srcs:
        return 'crawl'
    if srcs - {'pattern'}:
        return 'passive'
    return 'pattern' if 'pattern' in srcs else 'passive'


def print_domain_emails(data: dict) -> None:
    """v1.4.0:打印域名邮箱枚举结果。按 source 分组(passive / crawl / pattern)。"""
    _print_section_header('section.demails')
    print()
    if '_error' in data:
        print(f" {Color.Re}{t('err.query_failed', msg=data['_error'])}{Color.Reset}")
        return
    domain = data.get('domain', '')
    emails = data.get('emails', []) or []
    stats = data.get('_stats', {}) or {}
    print(f" {Color.Wh}{t('demails.title', domain=domain)}{Color.Reset}")
    print(f" {Color.Wh}{t('demails.summary', total=stats.get('total', 0), pages=stats.get('pages_crawled', 0))}{Color.Reset}")
    by_src = stats.get('by_source', {})
    if by_src:
        breakdown = ' · '.join(f'{_source_name(k)} {v}' for k, v in sorted(by_src.items(), key=lambda kv: -kv[1]))
        print(f" {Color.Bl}{breakdown}{Color.Reset}")
    failed = _format_source_errors(stats.get('errors'))
    if failed:
        print(f" {Color.Ye}{failed}{Color.Reset}")
    if stats.get('targets_skipped'):
        print(f" {Color.Bl}{t('demails.targets_capped', skipped=stats['targets_skipped'])}{Color.Reset}")
    if not stats.get('pages_crawled') and stats.get('robots_skipped'):
        print(f" {Color.Ye}{t('demails.robots_blocked')}{Color.Reset}")
    print()
    if not emails:
        print(f" {Color.Ye}{t('demails.no_results')}{Color.Reset}")
        return

    # 分组:passive(6 个被动源)/ crawl / pattern(仅模式猜测、无任何来源佐证)
    groups: dict = {'passive': [], 'crawl': [], 'pattern': []}
    for e in emails:
        groups[_email_source_group(e.get('sources', []))].append(e)

    section_keys = [('crawl', 'demails.section_crawl'),
                    ('passive', 'demails.section_passive'),
                    ('pattern', 'demails.section_pattern')]
    for key, label_key in section_keys:
        items = groups[key]
        if not items:
            continue
        print(f" {Color.Cy}┌─ {t(label_key)} ({len(items)}) ─{Color.Reset}")
        for e in items:
            addr = e.get('address', '')
            srcs_str = ', '.join(map(_source_name, e.get('sources', [])))
            verified = e.get('verified')
            v_str = ''
            if verified is True:
                v_str = f" {Color.Gr}[{t('demails.tag_verified')}]{Color.Reset}"
            elif verified is False:
                reason = (e.get('verify_reason') or '')[:30]
                v_str = f" {Color.Re}[✗ {reason}]{Color.Reset}"
            page_str = ''
            if e.get('page'):
                page_str = f"  {Color.Bl}{e['page'][:60]}{Color.Reset}"
            print(f" {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {addr:45} {Color.Mage}({srcs_str}){Color.Reset}{v_str}{page_str}")
        print()


def _diff_value(value: Any) -> str:
    """变化前后的值:列表写成逗号分隔,没有就写「(无)」。"""
    if isinstance(value, bool):
        return t('report.yes') if value else t('report.no')
    if isinstance(value, list):
        value = ', '.join(sorted(map(str, value)))
    return t('diff.nothing') if value in (None, '') else str(value)


def _diff_warnings(data: dict) -> list[str]:
    stats = data.get('_stats') or {}
    return [t(f'diff.{which}_incomplete', names=', '.join(map(_source_name, stats[f'unanswered_{which}'])))
            for which in ('old', 'new') if stats.get(f'unanswered_{which}')]


def _diff_changes(entry: dict) -> list[tuple[str, str, str]]:
    """一个子域名的变化:[(字段名, 之前, 现在)]。"""
    return [(t(f'diff.field_{key}') if key in _DIFF_FIELDS else str(key), _diff_value(change.get('before')), _diff_value(change.get('after')))
            for key, change in (entry.get('changes') or {}).items() if isinstance(change, dict)]


def print_subdomain_diff(data: dict) -> None:
    """终端打印两次子域名扫描的差别:新增(绿)→ 消失(红)→ 有变化(黄),每组里在用的排前面。"""
    if isinstance(data, dict) and data.get('_error'):
        print(f"\n {Color.Re}{data['_error']}{Color.Reset}\n")
        return
    _print_section_header('section.diff')
    print()
    stats = data.get('_stats') or {}
    print(f" {Color.Wh}{t('diff.title', domain=data.get('domain', ''))}{Color.Reset}")
    print(f" {Color.Wh}{t('diff.summary', **{k: stats.get(k, 0) for k in ('added', 'removed', 'changed', 'unchanged')})}{Color.Reset}")
    for line in _diff_warnings(data):
        print(f" {Color.Ye}⚠ {line}{Color.Reset}")
    print()
    groups = {key: sorted(_dict_items(data.get(key)), key=lambda s: not s.get('alive')) for key in ('added', 'removed')}
    changed = _dict_items(data.get('changed'))
    width = max((len(str(s.get('host') or '')) for s in groups['added'] + groups['removed']), default=0)
    for key, color, sign in (('added', Color.Gr, '+'), ('removed', Color.Re, '-')):
        if not groups[key]:
            continue
        print(f" {color}{t(f'diff.section_{key}')} ({len(groups[key])}){Color.Reset}")
        for s in groups[key]:
            status = f"HTTP {s['http_status']}" if s.get('http_status') else ''
            address = _short_ips(s) if s.get('a') or s.get('aaaa') or s.get('cname') else '-'
            print(f"   {color}{sign} {str(s.get('host') or ''):{width}}  {Color.Wh}{address:20}  {Color.Cy}{status}".rstrip()
                  + Color.Reset)
        print()
    if changed:
        print(f" {Color.Ye}{t('diff.section_changed')} ({len(changed)}){Color.Reset}")
        for c in changed:
            print(f"   {Color.Ye}~ {c.get('host', '')}{Color.Reset}")
            for field, before, after in _diff_changes(c):
                print(f"       {Color.Bl}{field}{Color.Reset}: {before} → {Color.Gr}{after}{Color.Reset}")
        print()
    if not any(groups.values()) and not changed:
        print(f" {Color.Gr}{t('diff.no_changes')}{Color.Reset}\n")


def _short_ips(sub: dict) -> str:
    """子域名的地址,终端里只写第一个:'151.101.0.223 (+7)'。全部地址在报告和 JSON 里。"""
    ips = (sub.get('a') or []) + (sub.get('aaaa') or [])
    return (ips[0] + (f' (+{len(ips) - 1})' if len(ips) > 1 else '')) if ips else str(sub.get('cname') or '?')


def print_subdomains(data: dict) -> None:
    """v1.3.0：打印子域名枚举结果。按 alive/dead 分组,WAF wildcard 警告优先。"""
    _print_section_header('section.subdomain')
    print()
    if '_error' in data:
        print(f" {Color.Re}{t('err.query_failed', msg=data['_error'])}{Color.Reset}")
        return
    domain = data.get('domain', '')
    subs = data.get('subdomains', []) or []
    stats = data.get('_stats', {}) or {}
    sources = data.get('sources', {}) or {}
    sources_active = sum(1 for v in sources.values() if v > 0)

    # 标题 + 概要
    print(f" {Color.Wh}{t('subdomain.title', domain=domain)}{Color.Reset}")
    print(f" {Color.Wh}{t('subdomain.summary', total=stats.get('total', 0), alive=stats.get('alive', 0), sources=sources_active)}{Color.Reset}")
    if data.get('wildcard_suspect'):
        print(f" {Color.Re}⚠ {t('subdomain.wildcard_warn')}{Color.Reset}")
    if stats.get('truncated'):
        print(f" {Color.Ye}⚠ {t('subdomain.truncated', skipped=stats['truncated'], limit=stats.get('max_hosts', stats.get('total', 0)))}{Color.Reset}")
    terminal = sys.stdout.isatty()
    for note in [b.text for b in _subdomain_notes(data) if b.kind == 'note']:
        lines = _wrap_words(note, shutil.get_terminal_size().columns - 2) if terminal else [note.replace('\u00a0', ' ')]
        for line in lines:
            print(f" {Color.Bl}{line}{Color.Reset}")
    print()

    if not subs:
        print(f" {Color.Ye}{t('subdomain.no_results')}{Color.Reset}")
        return

    alive = [s for s in subs if s.get('alive')]
    dead = [s for s in subs if not s.get('alive')]

    if alive:
        print(f" {Color.Cy}┌─ {t('subdomain.alive_section')} ({len(alive)}) ─{Color.Reset}")
        # 每列按最长的一格对齐(个别特别长的不撑开整列);标题占剩下的宽度,放不下就截断,不折到下一行
        host_width = min(48, max(len(s.get('host') or '') for s in alive))
        ip_width = min(40, max(len(_short_ips(s)) for s in alive))
        room = shutil.get_terminal_size().columns - host_width - ip_width - 22 if terminal else 60
        for s in alive:
            host = s.get('host', '')
            ip_str = _short_ips(s)
            status = s.get('http_status')
            status_str = f"{Color.Gr}{status}{Color.Reset}" if status and status < 400 else \
                         (f"{Color.Ye}{status}{Color.Reset}" if status else f"{Color.Bl}-{Color.Reset}")
            title = _clip(s.get('title') or '', min(60, room)) if room >= 10 else ''
            title_str = f"  {Color.Bl}{title}{Color.Reset}" if title else ''
            print(f" {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {host:{host_width}}  {Color.Gr}{ip_str:{ip_width}}{Color.Reset}"
                  f"  HTTP {status_str}{title_str}")
        print()

    if dead:
        print(f" {Color.Cy}┌─ {t('subdomain.dead_section')} ({len(dead)}) ─{Color.Reset}")
        names = [str(s.get('host') or '') for s in dead]
        if terminal:    # 动辄几百个名字,在终端里分几列显示;输出到管道 / 文件时一行一个,方便脚本处理
            print('\n'.join(_txt_names(names, shutil.get_terminal_size().columns)))
        else:
            for name in names:
                print(f" {Color.Wh}[ {Color.Re}- {Color.Wh}] {name}{Color.Reset}")
        print()


def _investigate_summary(data: dict) -> str:
    """综合调查的一句话概要:继续查了多少、有几项没查成、用了多久。"""
    pivots = data.get('pivots') or {}
    checked = {name: sum(1 for r in (pivots.get(name) or {}).values() if isinstance(r, dict) and '_error' not in r)
               for name in ('ips', 'users')}
    counts = {'checked_ips': checked['ips'], 'checked_users': checked['users'],
              'tasks_failed': (data.get('_stats') or {}).get('tasks_failed', 0), 'took': round(data.get('elapsed') or 0)}
    return ' · '.join(t(f'investigate.{key}', n=n) for key, n in counts.items() if n)


def _investigate_limits(stats: dict) -> list[str]:
    """因为名额限制没有继续查的 IP 和邮箱。"""
    skipped = stats.get('truncated') or {}
    return [t(f'investigate.more_{kind}', n=skipped[kind]) for kind in ('ips', 'emails') if skipped.get(kind)]


def print_investigate(data: dict) -> None:
    """v1.7.0:综合调查终端输出 — 6 个 section,扁平易读.每个 section 失败独立标记."""
    _print_section_header('section.investigate')
    print()
    if not isinstance(data, dict):
        print(f" {Color.Re}invalid data{Color.Reset}")
        return
    if '_error' in data:
        print(f" {Color.Re}{t('err.query_failed', msg=data['_error'])}{Color.Reset}")
        return
    target = data.get('target', '')
    stats = data.get('_stats') or {}
    print(f" {Color.Wh}{t('investigate.title', target=target)}{Color.Reset}")
    if _investigate_summary(data):
        print(f" {Color.Wh}{_investigate_summary(data)}{Color.Reset}")
    if stats.get('budget_exceeded'):
        print(f" {Color.Ye}⚠ {t('investigate.budget_exceeded')}{Color.Reset}")
    for line in _investigate_limits(stats):
        print(f" {Color.Bl}{line}{Color.Reset}")
    print()

    tasks = data.get('tasks') or {}
    pivots = data.get('pivots') or {}

    # WHOIS
    print(f" {Color.Cy}┌─ {t('investigate.section_whois')} ─{Color.Reset}")
    w = tasks.get('whois') or {}
    if isinstance(w, dict) and '_error' in w:
        print(f"   {Color.Re}✗ {w['_error']}{Color.Reset}")
    if isinstance(w, dict):
        keys: tuple[str, ...] = _WHOIS_SUMMARY_KEYS
        if '_error' in w:               # 注册信息查不到时,供应商信息可能仍然查到了
            keys = tuple(k for k in keys if k in _WHOIS_INFRA_KEYS and w.get(k))
        for label, value in _whois_rows(w, keys):
            text = '; '.join(value) if isinstance(value, list) else (value or '-')
            print(f"   {Color.Wh}{label}:{Color.Reset} {text[:160]}")
    print()

    # MX
    print(f" {Color.Cy}┌─ {t('investigate.section_mx')} ─{Color.Reset}")
    mx = tasks.get('mx') or {}
    if isinstance(mx, dict) and '_error' in mx:
        print(f"   {Color.Re}✗ {mx['_error']}{Color.Reset}")
    else:
        if mx.get('provider'):
            print(f"   {Color.Wh}{t('field.mail_provider')}:{Color.Reset} {mx['provider']}")
        for r in (mx.get('records') or []):
            if isinstance(r, dict):
                print(f"   {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {r.get('preference', '-'):>4}  {r.get('exchange', '')}{Color.Reset}")
    print()

    # Subdomains
    print(f" {Color.Cy}┌─ {t('investigate.section_subdomain')} ─{Color.Reset}")
    sub = tasks.get('subdomain') or {}
    if isinstance(sub, dict) and '_error' in sub:
        print(f"   {Color.Re}✗ {sub['_error']}{Color.Reset}")
    elif isinstance(sub, dict):
        subs = sub.get('subdomains') or []
        alive = [s for s in subs if isinstance(s, dict) and s.get('alive')]
        sub_stats = sub.get('_stats') or {}
        print(f"   {Color.Wh}{t('investigate.subdomain_summary', alive=len(alive), total=sub_stats.get('total', 0))}{Color.Reset}")
        for s in alive[:20]:
            host = s.get('host', '')
            print(f"   {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {host:35} {Color.Gr}{_short_ips(s)[:40]}{Color.Reset}")
        if len(alive) > 20:
            print(f"   {Color.Bl}{t('msg.more', n=len(alive) - 20)}{Color.Reset}")
    print()

    # Pivot IP
    print(f" {Color.Cy}┌─ {t('investigate.section_ip_pivot')} ─{Color.Reset}")
    ips = pivots.get('ips') or {}
    if not ips:
        print(f"   {Color.Bl}({t('investigate.no_data')}){Color.Reset}")
    else:
        for ip, ipdata in ips.items():
            if isinstance(ipdata, dict) and '_error' in ipdata:
                print(f"   {Color.Re}✗ {ip}: {ipdata['_error']}{Color.Reset}")
            elif isinstance(ipdata, dict):
                country = localized_country(ipdata.get('country_code'), ipdata.get('country') or '') or '-'
                org = (ipdata.get('connection') or {}).get('org') if isinstance(ipdata.get('connection'), dict) else None
                org = org or ipdata.get('org') or '-'
                print(f"   {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {ip:18} {Color.Gr}{_pad(country, 24)}{Color.Reset} {Color.Bl}{str(org)[:40]}{Color.Reset}")
    print()

    # Emails
    print(f" {Color.Cy}┌─ {t('investigate.section_emails')} ─{Color.Reset}")
    em = tasks.get('emails') or {}
    if isinstance(em, dict) and '_error' in em:
        print(f"   {Color.Re}✗ {em['_error']}{Color.Reset}")
    elif isinstance(em, dict):
        em_list = em.get('emails') or []
        em_stats = em.get('_stats') or {}
        print(f"   {Color.Wh}{t('investigate.email_summary', total=em_stats.get('total', 0), pages=em_stats.get('pages_crawled', 0))}{Color.Reset}")
        for e in em_list[:15]:
            if isinstance(e, dict):
                addr = e.get('address', '')
                srcs = ', '.join(map(_source_name, e.get('sources') or []))
                print(f"   {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {addr:45} {Color.Mage}({srcs}){Color.Reset}")
        if len(em_list) > 15:
            print(f"   {Color.Bl}{t('msg.more', n=len(em_list) - 15)}{Color.Reset}")
    print()

    # Pivot user
    print(f" {Color.Cy}┌─ {t('investigate.section_user_pivot')} ─{Color.Reset}")
    users = pivots.get('users') or {}
    if not users:
        print(f"   {Color.Bl}({t('investigate.no_data')}){Color.Reset}")
    else:
        for addr, ud in users.items():
            if not isinstance(ud, dict):
                continue
            local = ud.get('local_part', '')
            if '_error' in ud:
                print(f"   {Color.Re}✗ {addr} ({local}): {ud['_error']}{Color.Reset}")
                continue
            result = ud.get('result') or {}
            hits = [(k, v) for k, v in result.items() if not k.startswith('_') and v]
            print(f"   {Color.Wh}[ {Color.Gr}+ {Color.Wh}] {addr:35} ({local}) {Color.Gr}→ {t('msg.hits', n=len(hits))}{Color.Reset}")
            if _is_common_name(result):
                print(f"     {Color.Bl}{t('investigate.common_name', name=local, found=len(hits), total=len(_platform_only(result)))}{Color.Reset}")
                continue
            for plat, url in hits[:5]:
                print(f"     {Color.Bl}{plat}{Color.Reset}: {url}")
            if len(hits) > 5:
                print(f"     {Color.Bl}{t('msg.more', n=len(hits) - 5)}{Color.Reset}")
    print()


# ====================================================================
# 语言选择器（首次启动 + 菜单切换）
# ====================================================================
def prompt_language_select() -> str:
    """交互式选择语言，返回 'zh' 或 'en'。"""
    clear_screen()
    print()
    print(f" {Color.Wh}╔════════════════════════════════════════════╗")
    print(f" {Color.Wh}║  {Color.Gr}{t('lang.title'):42s}{Color.Wh}║")
    print(f" {Color.Wh}╚════════════════════════════════════════════╝")
    print()
    print(f"  {Color.Wh}[ 1 ] {Color.Gr}{t('lang.zh')}{Color.Reset}")
    print(f"  {Color.Wh}[ 2 ] {Color.Gr}{t('lang.en')}{Color.Reset}")
    print()
    while True:
        try:
            choice = input(f" {Color.Wh}>>> {Color.Reset}").strip()
            if choice == '1':
                return 'zh'
            if choice == '2':
                return 'en'
        except (EOFError, KeyboardInterrupt):
            return _lang


def switch_language_menu() -> None:
    """从菜单切换语言。"""
    print()
    print(f" {Color.Wh}{t('lang.title')}{Color.Reset}")
    print(f"  {Color.Wh}[ 1 ] {Color.Gr}{t('lang.zh')}{Color.Reset}")
    print(f"  {Color.Wh}[ 2 ] {Color.Gr}{t('lang.en')}{Color.Reset}")
    print(f"  {Color.Wh}[ 0 ] {Color.Ye}{t('lang.cancel')}{Color.Reset}")
    print()
    try:
        choice = input(f" {Color.Wh}>>> {Color.Reset}").strip()
    except (EOFError, KeyboardInterrupt):
        return
    if choice == '1':
        set_lang('zh')
        save_config({**load_config(), 'lang': 'zh'})
        print(f"\n {Color.Gr}{t('lang.changed')}{Color.Reset}")
    elif choice == '2':
        set_lang('en')
        save_config({**load_config(), 'lang': 'en'})
        print(f"\n {Color.Gr}{t('lang.changed')}{Color.Reset}")


# ====================================================================
# 菜单
# ====================================================================
MENU_KEYS = [
    (1, 'menu.ip_track'),
    (2, 'menu.my_ip'),
    (3, 'menu.phone'),
    (4, 'menu.username'),  # v1.2.0: 含变形子流程（permute 不再独立菜单项）
    (5, 'menu.whois'),
    (6, 'menu.mx'),
    (7, 'menu.email'),
    (8, 'menu.subdomain'),       # v1.3.0: 子域名枚举
    (9, 'menu.domain_emails'),   # v1.4.0: 域名邮箱枚举
    (10, 'menu.investigate'),    # v1.7.0: 综合调查 (lang 让位到 [11])
    (11, 'menu.lang'),
    (12, 'menu.upgrade'),        # v1.8.2: 一键升级
    (0, 'menu.exit'),
]


def show_menu() -> None:
    print_banner()
    print()
    for num, key in MENU_KEYS:
        print(f"{Color.Wh}[ {num} ] {Color.Gr}{t(key)}{Color.Reset}")
    # v1.3.2:全局提示子功能内可用 0 / 回车返回主菜单
    print(f"\n  {Color.Bl}{t('menu.back_hint')}{Color.Reset}")


def _ask_input(prompt_key: str, **kwargs) -> Optional[str]:
    """子功能输入 helper(v1.3.2):统一"返回主菜单"语义。
    返回 None 表示用户想返回主菜单 — 触发条件:
      - 空输入(直接回车)
      - 输入 '0'
      - EOFError / KeyboardInterrupt(管道末尾 / Ctrl+C)
    返回非空字符串则是用户实际查询输入。"""
    try:
        v = input(f"\n {Color.Wh}{t(prompt_key, **kwargs)}{Color.Gr}").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not v or v == '0':
        return None
    return v


def _is_affirmative(answer: str) -> bool:
    """统一判定肯定答复（v1.1.0 UX 统一）。
    主推 1/2 数字风格（与主菜单一致），同时兼容老用户习惯：y/yes/是/保存。
    任何其它输入（包括空字符串、'2'、'n'、'no'）一律视为否定。
    """
    return (answer or '').strip().lower() in (
        '1',           # 主推
        'y', 'yes',    # 英文短答（向后兼容）
        '是', '保存',   # 中文（向后兼容老用户）
        'true',        # 极端兼容
    )


def _interactive_save_prompt(prefix: str, data: Any, save_dir: Optional[str]) -> None:
    """交互模式下"保存报告"询问，v1.2.0 改为多格式循环：
      1. 是否保存？(1=是 / 2=否)
      2. 进入循环：选格式（1-8）→ 选文件名 → 保存 → 是否保存其他格式？
         任意时刻 EOF / Ctrl+C / 否 都安全退出。
      3. 默认路径 ~/Downloads/<prefix>_<ts>.<ext>，回车即用。

    若用户启动时传了 --save DIR/path，沿用旧逻辑（保存一次到该路径）。
    """
    if save_dir:
        # CLI 已指定 --save DIR：沿用原有目录归档逻辑，不再问
        _maybe_save(save_dir, prefix, data)
        return
    try:
        ans = input(f"\n {Color.Wh}{t('prompt.save_confirm')}{Color.Gr}")
    except (EOFError, KeyboardInterrupt):
        return
    if not _is_affirmative(ans):
        return

    formats = [
        ('json',       'fmt.json'),
        ('md',         'fmt.md'),
        ('html',       'fmt.html'),
        ('pdf',        'fmt.pdf'),
        ('txt',        'fmt.txt'),
        ('csv',        'fmt.csv'),
        ('xmind',      'fmt.xmind'),
        ('graph.html', 'fmt.graph'),
    ]
    safe_prefix = re.sub(r'[^\w.+-]', '_', prefix)[:60] or 'report'

    # 循环：选格式 → 保存 → 是否再保存一种
    while True:
        print()
        print(f" {Color.Wh}{t('prompt.format_title')}{Color.Reset}")
        for i, (_, key) in enumerate(formats, 1):
            print(f"  {Color.Wh}[ {i} ] {Color.Gr}{t(key)}{Color.Reset}")
        print()
        try:
            choice = input(f" {Color.Wh}{t('prompt.format_select')}{Color.Gr}").strip() or '1'
        except (EOFError, KeyboardInterrupt):
            return
        try:
            idx = int(choice) - 1
        except ValueError:
            idx = 0
        if not (0 <= idx < len(formats)):
            idx = 0
        ext = formats[idx][0]

        # 智能默认文件名 → ~/Downloads/<prefix>_<ts>.<ext>
        # 在循环内重新计算 ts 让多次保存得到不同文件名
        ts_str = time.strftime('%Y%m%d-%H%M%S')
        default_name = os.path.join(_default_report_dir(), f'{safe_prefix}_{ts_str}.{ext}')
        try:
            target = input(
                f" {Color.Wh}{t('prompt.save_filename', default=default_name)}{Color.Gr}"
            ).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not target:
            target = default_name
        elif target.endswith(('/', os.sep)) or os.path.isdir(target):
            # 给的是目录:按选好的格式在里面生成文件(_maybe_save 对目录一律写 JSON)
            target = os.path.join(target, f'{safe_prefix}_{ts_str}.{ext}')
        elif not target.lower().endswith(tuple(f'.{e}' for e, _ in formats)):
            # 文件名没带报告后缀:补上选好的格式。_maybe_save 按后缀分发,
            # 不补的话选了 Markdown、输入 `myreport`,写出来的是 JSON
            target = f'{target}.{ext}'
        _maybe_save(target, prefix, data)

        # 是否继续保存其他格式
        try:
            again = input(f"\n {Color.Wh}{t('prompt.save_another')}{Color.Gr}")
        except (EOFError, KeyboardInterrupt):
            return
        if not _is_affirmative(again):
            return


def _ask_variation_limit(total: int) -> int:
    """变形扫描要扫前几个(已按可能性排好)。不多于默认个数时不用问。"""
    if total <= PERMUTE_SCAN_LIMIT:
        return total
    try:
        answer = input(f"\n {Color.Wh}{t('prompt.permute_limit', n=total, default=PERMUTE_SCAN_LIMIT)}{Color.Gr}").strip()
    except EOFError:
        answer = ''
    return min(int(answer), total) if answer.isdecimal() and int(answer) > 0 else PERMUTE_SCAN_LIMIT


def _ask_permute_method() -> str:
    """v1.2.0：交互式选择 permute 方式（与主菜单 1/2 风格一致）。"""
    print()
    print(f" {Color.Wh}{t('prompt.permute_method')}{Color.Reset}")
    print(f"  {Color.Wh}[ 1 ] {Color.Gr}{t('method.strict')}{Color.Reset}")
    print(f"  {Color.Wh}[ 2 ] {Color.Gr}{t('method.all')}{Color.Reset}")
    print()
    try:
        choice = input(f" {Color.Wh}{t('prompt.permute_method_select')}{Color.Gr}").strip() or '1'
    except (EOFError, KeyboardInterrupt):
        choice = '1'
    return 'all' if choice == '2' else 'strict'


def _ask_username_strategy() -> str:
    """v1.2.0：选择用户名扫描策略（直接 / 变形扫 / 仅变形）。
    返回 'direct' | 'permute_scan' | 'permute_only'。"""
    print()
    print(f" {Color.Wh}{t('prompt.scan_strategy')}{Color.Reset}")
    print(f"  {Color.Wh}[ 1 ] {Color.Gr}{t('strategy.direct')}{Color.Reset}")
    print(f"  {Color.Wh}[ 2 ] {Color.Gr}{t('strategy.permute_scan')}{Color.Reset}")
    print(f"  {Color.Wh}[ 3 ] {Color.Gr}{t('strategy.permute_only')}{Color.Reset}")
    print()
    try:
        choice = input(f" {Color.Wh}{t('prompt.scan_strategy_select')}{Color.Gr}").strip() or '1'
    except (EOFError, KeyboardInterrupt):
        choice = '1'
    return {'2': 'permute_scan', '3': 'permute_only'}.get(choice, 'direct')


def handle_choice(choice: int, save_dir: Optional[str] = None) -> None:
    # v1.3.2:所有顶层输入用 _ask_input,空 / '0' / EOF / Ctrl+C 都返回主菜单
    if choice == 1:
        ip = _ask_input('prompt.input_ip')
        if ip is None:
            return
        data = track_ip(ip)
        print_ip_info(ip, data)
        _interactive_save_prompt(f'ip_{ip}', data, save_dir)
    elif choice == 2:
        data = lookup_my_ip()
        print_my_ip(data)
        _interactive_save_prompt('myip', data, save_dir)
    elif choice == 3:
        num = _ask_input('prompt.input_phone')
        if num is None:
            return
        data = track_phone(num)
        print_phone_info(data)
        _interactive_save_prompt(f'phone_{num}', data, save_dir)
    elif choice == 4:
        name = _ask_input('prompt.input_username')
        if name is None:
            return
        # v1.2.0：先选策略 — 直接 / 变形扫描 / 仅变形（替代旧 [8] permute 菜单项）
        strategy = _ask_username_strategy()

        # 分支 1：仅生成变形（不扫描）
        if strategy == 'permute_only':
            method = _ask_permute_method()
            variations = permute_username(name, method=method)
            if not variations:
                print(f" {Color.Re}{t('err.permute_empty')}{Color.Reset}")
                return
            print(f"\n {Color.Cy}{t('permute.generated', name=name, n=len(variations))}{Color.Reset}\n")
            for v in variations:
                print(f"  {Color.Gr}•{Color.Reset} {v}")
            _interactive_save_prompt(f'permute_{name}',
                                     {'name': name, 'permutations': variations},
                                     save_dir)
            return

        # 分支 2：生成变形 + 批量扫描
        if strategy == 'permute_scan':
            method = _ask_permute_method()
            variations = permute_username(name, method=method)
            if not variations:
                print(f" {Color.Re}{t('err.permute_empty')}{Color.Reset}")
                return
            limit = _ask_variation_limit(len(variations))
            cats = _ask_scan_mode()
            print(f"\n {Color.Cy}{t('permute.generated', name=name, n=len(variations))}{Color.Reset}")
            scan_results = scan_variations(variations[:limit], categories=cats)
            _interactive_save_prompt(f'permute_{name}', scan_results, save_dir)
            return

        # 分支 3（默认）：直接扫描原始用户名
        cats = _ask_scan_mode()
        try:
            recurse_ans = input(f"\n {Color.Wh}{t('prompt.recursive')}{Color.Gr}")
        except EOFError:
            recurse_ans = ''
        if _is_affirmative(recurse_ans):
            try:
                depth_str = input(f" {Color.Wh}{t('prompt.recursive_depth')}{Color.Gr}").strip()
            except EOFError:
                depth_str = ''
            try:
                depth = int(depth_str) if depth_str else 2
            except ValueError:
                depth = 2
            depth = max(0, min(depth, RECURSIVE_MAX_DEPTH))
            results = recursive_track_username(name, max_depth=depth, categories=cats)
            if isinstance(results, dict) and '_recursive' in results:
                _print_recursive_summary(results['_recursive'])
            print_username_results(results)
        else:
            results = track_username(name, categories=cats)
            print_username_results(results)
        _interactive_save_prompt(f'username_{name}', results, save_dir)
    elif choice == 5:
        domain = _ask_input('prompt.input_domain')
        if domain is None:
            return
        data = whois_lookup(domain)
        print_whois(data)
        _interactive_save_prompt(f'whois_{domain}', data, save_dir)
    elif choice == 6:
        domain = _ask_input('prompt.input_domain')
        if domain is None:
            return
        data = mx_lookup(domain)
        print_mx(data)
        _interactive_save_prompt(f'mx_{domain}', data, save_dir)
    elif choice == 7:
        addr = _ask_input('prompt.input_email')
        if addr is None:
            return
        result = email_validate(addr)
        print_email(result)
        _interactive_save_prompt(f'email_{addr}', result, save_dir)
    elif choice == 8:
        # v1.3.0: 子域名枚举
        domain = _ask_input('prompt.input_subdomain')
        if domain is None:
            return
        # 询问 probe 偏好(默认开);'2'=否,其它=是(包括空回车)
        try:
            probe_ans = input(f"\n {Color.Wh}{t('prompt.subdomain_probe')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            probe_ans = ''
        probe = probe_ans != '2'
        # v1.4.9:询问 bruteforce(默认关 — 多数用户只想要被动结果)
        try:
            bf_ans = input(f"\n {Color.Wh}{t('prompt.subdomain_bruteforce')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            bf_ans = ''
        bruteforce = bf_ans == '2'
        result = enumerate_subdomains(domain, probe=probe, bruteforce=bruteforce)
        print_subdomains(result)
        # v1.4.10:保存前询问是否过滤 dead 子域(默认是 — 用户反馈报告太挤)
        # v1.6.5:用 _filter_alive_only,wildcard 时自动严格(防 DNS 劫持)
        try:
            ao_ans = input(f"\n {Color.Wh}{t('prompt.subdomain_alive_only')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            ao_ans = ''
        save_data = result
        if ao_ans != '2':
            save_data = _filter_alive_only(result)
        _interactive_save_prompt(f'subdomain_{domain}', save_data, save_dir)
    elif choice == 9:
        # v1.4.0: 域名邮箱枚举
        domain = _ask_input('prompt.input_demails')
        if domain is None:
            return
        # 子问题:是否含 alive 子域(默认是)
        try:
            inc_ans = input(f"\n {Color.Wh}{t('prompt.demails_subdomains')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            inc_ans = ''
        include_subdomains = inc_ans != '2'
        # v1.6.12:子问题 — 爬取深度(默认标准 200 页)
        try:
            depth_ans = input(f"\n {Color.Wh}{t('prompt.demails_max_pages')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            depth_ans = ''
        # '1' 或空 → 200(默认),'2' → 500(深度),'3' → 50(极速)
        if depth_ans == '2':
            max_pages = 500
        elif depth_ans == '3':
            max_pages = 50
        else:
            max_pages = DOMAIN_EMAIL_DEFAULT_MAX_PAGES  # 200
        # 子问题:是否要模式生成
        try:
            guess_ans = input(f"\n {Color.Wh}{t('prompt.demails_guess')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            guess_ans = ''
        guess_names = guess_ans if guess_ans else None
        # 子问题:是否 SMTP 验证(默认否)
        try:
            verify_ans = input(f"\n {Color.Wh}{t('prompt.demails_verify')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            verify_ans = ''
        verify_smtp = verify_ans == '1'
        result = enumerate_domain_emails(
            domain,
            include_subdomains=include_subdomains,
            max_pages=max_pages,
            guess_names=guess_names,
            verify_smtp=verify_smtp,
        )
        print_domain_emails(result)
        _interactive_save_prompt(f'domain-emails_{domain}', result, save_dir)
    elif choice == 10:
        # v1.7.0:综合调查 (一个域名 → 4 原子 + 2 单向 pivot,出整合报告)
        domain = _ask_input('prompt.input_investigate')
        if domain is None:
            return
        # 询问接力深度(默认 1=带 pivot;2=仅原子)
        try:
            d_ans = input(f"\n {Color.Wh}{t('prompt.investigate_depth')}{Color.Gr}").strip()
        except (EOFError, KeyboardInterrupt):
            d_ans = ''
        depth = 0 if d_ans == '2' else 1
        data = do_investigate(domain, depth=depth)
        print_investigate(data)
        _interactive_save_prompt(f'investigate_{domain}', data, save_dir)
    elif choice == 11:
        # v1.4.0: 切换语言(v1.3.0 是 [9],加 domain-emails 后让位到 [10],加 investigate 后到 [11])
        switch_language_menu()
    elif choice == 12:
        # v1.8.2: 一键升级
        run_upgrade()
    elif choice == 0:
        print(f"\n {Color.Gr}{t('prompt.bye')}{Color.Reset}")
        sys.exit(0)
    else:
        raise ValueError(t('prompt.unknown_option', n=choice))


def _maybe_save(target: Optional[str], prefix: str, data: Any) -> bool:
    """保存查询结果。target 可以是：
       - 目录（如 'out/'）：自动生成 <prefix>_<ts>.json
       - 单文件按后缀分发（v1.2.0 起 8 种格式）：
         .json / .md / .html / .pdf / .txt / .csv / .xmind / .graph.html
       - 单文件无扩展 → JSON
    JSON 输出会自动过滤 _* 私有 key（如 _statuses）保持公开 API 干净。
    所有 IO 错误（PermissionError / OSError）友好提示而非抛 traceback 给用户。
    返回 False 表示没存成(命令行据此以退出码 2 结束)。
    """
    # 拒绝纯空白 target —— ' '/'\t' 是 truthy，会真创建命名为 ' ' 的文件污染 cwd
    target = (target or '').strip()
    if not target:
        return True
    target_lower = target.lower()
    is_md_file = target_lower.endswith('.md')
    is_pdf_file = target_lower.endswith('.pdf')  # v1.1.0
    # v1.2.0：注意 .graph.html 必须先于 .html 判定（else 被泛 .html 抢走）
    is_graph_file = target_lower.endswith('.graph.html')
    is_html_file = target_lower.endswith('.html') and not is_graph_file
    is_txt_file = target_lower.endswith('.txt')
    is_csv_file = target_lower.endswith('.csv')
    is_xmind_file = target_lower.endswith('.xmind')
    # 以 '/' 结尾在所有平台都视为目录(Windows 上 os.sep 是 '\\',
    # 之前 `--save out/` 在 Windows 上会被当成文件名)
    is_dir = (target.endswith(('/', os.sep))
              or (os.path.exists(target) and os.path.isdir(target)))
    # 仅 username 扫描结果需要剥 _statuses 等私有 key；
    # 批量 mx/whois 的 key 是用户传入的域名（含合法 _dmarc.example.com 等
    # 以 _ 开头的子域），不能无脑过滤 —— 之前会导致这些子域结果被静默删掉。
    json_data = _username_json_view(data) if prefix.startswith('username_') else data
    try:
        if is_dir:
            os.makedirs(target, exist_ok=True)
            safe_prefix = re.sub(r'[^\w.+-]', '_', prefix)
            ts = time.strftime('%Y%m%d-%H%M%S')
            path = os.path.join(target, f'{safe_prefix}_{ts}.json')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(json_data, f, ensure_ascii=False, indent=2, default=str)
        else:
            parent = os.path.dirname(target)
            if parent:
                os.makedirs(parent, exist_ok=True)
            if is_md_file:
                with open(target, 'w', encoding='utf-8') as f:
                    f.write(_to_markdown(prefix, data))
            elif is_pdf_file:
                err = _to_pdf(prefix, data, target)
                if err:
                    sys.stderr.write(f"\n {Color.Re}[error] {err}{Color.Reset}\n")
                    return False
            elif is_graph_file:
                with open(target, 'w', encoding='utf-8') as f:
                    f.write(_to_graph_html(prefix, data))
            elif is_html_file:
                with open(target, 'w', encoding='utf-8') as f:
                    f.write(_to_html(prefix, data))
            elif is_txt_file:
                with open(target, 'w', encoding='utf-8') as f:
                    f.write(_to_txt(prefix, data))
            elif is_csv_file:
                # newline='' 让 csv 模块自己控行尾，避免 Windows 多余 \r
                # v1.6.13:'utf-8-sig' 写 BOM,Excel/Numbers 才会按 UTF-8 解析中文
                # (v1.8.0 曾误回退成 'utf-8' 导致乱码复发,已有回归测试守护)
                with open(target, 'w', encoding='utf-8-sig', newline='') as f:
                    f.write(_to_csv(prefix, data))
            elif is_xmind_file:
                err = _to_xmind(prefix, data, target)
                if err:
                    sys.stderr.write(f"\n {Color.Re}[error] {err}{Color.Reset}\n")
                    return False
            else:
                with open(target, 'w', encoding='utf-8') as f:
                    json.dump(json_data, f, ensure_ascii=False, indent=2, default=str)
            path = target
    except OSError as e:
        # 包含 PermissionError / FileNotFoundError / NotADirectoryError 等
        sys.stderr.write(f"\n {Color.Re}[error] {t('err.save_failed', target=target, err=e)}{Color.Reset}\n")
        return False
    # 显示绝对路径，方便用户立刻找到文件（解决"我的文件存哪去了"困惑）
    abs_path = os.path.abspath(path)
    print(f"\n {Color.Cy}{t('msg.saved_to', path=abs_path)}{Color.Reset}")
    return True


def _flatten_value(v: Any, _depth: int = 0) -> str:
    """报告「通用 dict」分支共用:把任意嵌套值压成单行可读文本。
    - dict → `k=v; k=v`(跳过 None / 空串)
    - list / tuple / set → `a, b`;元素是 dict 时每项加括号 `(k=v; k=v), (...)`
    - 嵌套递归展开,深度 >3 兜底 str()
    之前 6 个报告生成器各复制一份"只取一层标量"的逻辑,嵌套 dict/list 被直接丢弃 ——
    批量 `mx a.com b.com --save r.md` 报告里每个域只剩 `domain=…`,records 全丢。"""
    if v is None:
        return ''
    if _depth > 3:
        return str(v)
    if isinstance(v, dict):
        return '; '.join(f'{k}={_flatten_value(x, _depth + 1)}'
                         for k, x in v.items() if x is not None and x != '')
    if isinstance(v, (list, tuple, set)):
        if any(isinstance(x, dict) for x in v):
            return ', '.join(f'({_flatten_value(x, _depth + 1)})' for x in v)
        return ', '.join(_flatten_value(x, _depth + 1) for x in v)
    return str(v)


# ====================================================================
# 报告内容块:把「报告里写什么」和「画成什么样」分开
# ====================================================================
# _report_doc() 把查询结果变成下面几种块(文本都是未转义的原文),HTML / PDF / Markdown / TXT / XMind 各自渲染。
# 新增字段或章节只改一处,不会再出现「HTML 有这一节、PDF 没有」。设计见 docs/design/2027-01-01-report-redesign.md
class _Cell(NamedTuple):
    """表格单元格。kind 供渲染器着色:ok / redir / warn / err(HTTP 状态)、code(等宽)。"""
    text: str
    href: str = ''
    kind: str = ''


class _Heading(NamedTuple):
    """note 是标题后面弱化显示的补充,如 '3/40'。level 4 是节内小标题。
    name=True 表示标题本身是查询对象(域名 / 用户名),Markdown 里写成等宽,免得其中的 `_` 被当成斜体。"""
    text: str
    level: int = 3
    note: str = ''
    name: bool = False


class _Para(NamedTuple):
    """kind: lead(概要)/ note(次要说明)/ warn / error"""
    text: str
    kind: str = 'note'


class _TableBlock(NamedTuple):
    """weights 是各列的相对宽度;kv=True 是「字段 / 值」表。
    groups 给出每一行属于哪一类,facets 是这些类的 (键, 名称) —— HTML 据此画占比条和筛选按钮。
    under 是 PDF 里另起一行、占满整页宽度的列:A4 纸放不下五列,IP 和 CNAME 挤在窄列里会断成一长条。"""
    cols: list
    rows: list
    weights: tuple
    kv: bool = False
    groups: tuple = ()
    facets: tuple = ()
    under: tuple = ()


class _ListBlock(NamedTuple):
    """只有名字、没有其它信息的条目(没解析到的子域名、用户名变形)。"""
    items: list


class _Facts(NamedTuple):
    """概览:打开报告第一眼要看到的几件事。items: [(标签, 值), ...]"""
    items: list


class _Lifeline(NamedTuple):
    """域名注册期(日期为 'YYYY-MM-DD')。"""
    start: str
    end: str


class _Report(NamedTuple):
    kind: str          # 「子域名枚举」
    subject: str       # 查的是谁:example.com
    summary: str       # 一句话概要
    blocks: list


_REPORT_KINDS = {
    'ip': 'section.ip', 'myip': 'section.my_ip', 'phone': 'section.phone', 'username': 'report.username_scan',
    'permute': 'report.permute', 'whois': 'report.whois', 'mx': 'section.mx', 'email': 'section.email',
    'subdomain': 'section.subdomain', 'domain-emails': 'section.demails', 'history': 'section.history',
    'investigate': 'section.investigate', 'diff': 'section.diff',
}
# 字段表类命令:结果里的 key → 标签。嵌套对象写成 'connection.asn'。没列出的 key 原样显示,不会丢
_RECORD_LABELS: dict[str, dict[str, str]] = {}
# 接口返回里对读者没有用的 key
_RECORD_SKIP = frozenset({
    'success', 'about_us', 'borders', 'flag.img', 'flag.emoji', 'flag.emoji_unicode', 'region_code_iso', 'continent_code',
    'timezone.is_dst', 'timezone.offset', 'timezone.current_time', 'mx_error', 'registrant_privacy', 'country_name'})


def _report_value(value: Any) -> str:
    """值 → 展示文字:布尔写成「是 / 否」,其余压成一行。"""
    if isinstance(value, bool):
        return t('report.yes') if value else t('report.no')
    return _flatten_value(value)


def _kv_block(pairs) -> _TableBlock:
    """「字段 / 值」表,跳过空值。pairs: [(标签, 值 / _Cell), ...]"""
    rows = [[_Cell(str(label)), value if isinstance(value, _Cell) else _Cell(_report_value(value))]
            for label, value in pairs if value not in (None, '', [], {}, ())]
    return _TableBlock([t('report.field'), t('report.value')], rows, (27, 73), kv=True)


def _section_blocks(sections: list) -> list:
    """[(标题, [(标签, 值), ...]), ...] → 小标题 + 字段表;值是网址的做成链接。"""
    out: list = []
    for title, rows in sections:
        cells = [(label, _Cell(v, href=v) if isinstance(v, str) and v.startswith('https://') else v) for label, v in rows]
        out += [_Heading(title), _kv_block(cells)]
    return out


def _record_pairs(cmd: str, data: dict, skip: frozenset = frozenset()) -> list[tuple[str, Any]]:
    """普通结果 → [(标签, 值)]:先按标签表的顺序列认识的字段,再原样列出其余字段。"""
    labels = _RECORD_LABELS.get(cmd, {})
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, dict) and any(k.startswith(f'{key}.') for k in (*labels, *_RECORD_SKIP)):
            flat.update({f'{key}.{k}': v for k, v in value.items()})
        else:
            flat[str(key)] = value
    known = [(t(label), flat[key]) for key, label in labels.items() if key in flat]
    rest = [(key, value) for key, value in flat.items()
            if key not in labels and key not in _RECORD_SKIP and key not in skip]
    return known + rest


def _first_date(value: Any) -> str:
    """WHOIS / RDAP 的日期(可能是列表)→ 'YYYY-MM-DD';认不出来返回空串。"""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ''
    m = re.match(r'\d{4}-\d\d-\d\d', str(value or ''))
    return m.group(0) if m else ''


def _span_text(days: int) -> str:
    """天数 → 「31 年」/「5 个月」/「12 天」。"""
    if days >= 730:
        return t('span.years', n=days // 365)
    if days >= 60:
        return t('span.months', n=days // 30)
    return t('span.days', n=days)


def _lifeline_parts(line: _Lifeline) -> Optional[tuple[int, str, str, str]]:
    """注册期 → (已过去的百分比, 「已注册 …」, 「还剩 …」, 状态 ok / warn / err)。日期不合理时返回 None。"""
    try:
        start, end = datetime.date.fromisoformat(line.start), datetime.date.fromisoformat(line.end)
    except ValueError:
        return None
    today = datetime.date.today()
    if end <= start or start > today:
        return None
    left = (end - today).days
    age = t('life.age', span=_span_text((today - start).days))
    if left < 0:
        return 100, age, t('life.expired', span=_span_text(-left)), 'err'
    percent = round(100 * (today - start).days / (end - start).days)
    return percent, age, t('life.left', span=_span_text(left)), 'warn' if left < 60 else 'ok'


def _whois_overview(data: dict) -> list:
    """域名概览:注册期 + 谁在提供服务。"""
    out: list = []
    line = _Lifeline(_first_date(data.get('creation_date')), _first_date(data.get('expiration_date')))
    if _lifeline_parts(line):
        out.append(line)
    owner = ((t('field.whois_org'), data['org']) if data.get('org')
             else (t('field.registrant'), _whois_value(data, 'registrant')))
    first_server = next(iter(_dict_items(data.get('servers'))), {})
    facts = [(t('field.registrar'), data.get('registrar')), owner,
             (t('field.servers'), first_server.get('provider')), (t('field.cdn'), data.get('cdn')),
             (t('field.dns_provider'), data.get('dns_provider')), (t('field.mail_provider'), data.get('mail_provider'))]
    items = [(label, _flatten_value(value)) for label, value in facts if value]
    if len(items) > 1:
        out.append(_Facts(items))
    return out


def _place_text(info: dict) -> str:
    """国家和城市,按界面语言的习惯写:「美国 San Francisco」/ "San Francisco, United States"。"""
    country, city = str(info.get('country') or ''), str(info.get('city') or '')
    if get_lang() == 'zh':
        return f"{country_zh(info.get('country_code'), country)} {city}".strip()
    return ', '.join(x for x in (city, country) if x)


def _servers_block(servers: Any) -> Optional[_TableBlock]:
    rows = [[_Cell(str(s.get('ip') or ''), kind='code'), _Cell(str(s.get('provider') or '')),
             _Cell(f"AS{s['asn']}" if s.get('asn') else ''),
             _Cell(_place_text(s))] for s in _dict_items(servers)]
    return _TableBlock([t('subdomain.col_ip'), t('report.provider'), 'ASN', t('report.place')], rows,
                       (26, 36, 12, 26)) if rows else None


def _whois_blocks(data: dict, *, headings: bool = False) -> list:
    """域名注册信息 + 供应商。headings=True 时(单独的 whois 报告)两部分各成一节,否则供应商部分是节内的小标题。"""
    out: list = []
    if '_error' in data:
        out.append(_Para(str(data['_error']), 'error'))
    else:
        keys = tuple(k for k, _, _ in _WHOIS_FIELDS if k not in _WHOIS_INFRA_KEYS)
        known = {k for k, _, _ in _WHOIS_FIELDS} | _RECORD_SKIP
        rows = _whois_rows(data, keys) + [(str(k), v) for k, v in data.items() if k not in known]
        if headings:
            out.append(_Heading(t('report.registration')))
        out.append(_kv_block((label, '; '.join(v) if isinstance(v, list) else v) for label, v in rows))
    infra = [(label, v) for label, v in _whois_rows(data, tuple(k for k in _WHOIS_INFRA_KEYS if k != 'servers')) if v]
    table = _servers_block(data.get('servers'))
    if infra or table:
        out.append(_Heading(t('whois.section_infra'), 3 if headings else 4))
    if infra:
        out.append(_kv_block(infra))
    if table:
        out.append(table)
    return out


def _mx_blocks(data: dict) -> list:
    if '_error' in data:
        return [_Para(str(data['_error']), 'error')]
    rows = [[_Cell(str(r.get('exchange', '')), kind='code'), _Cell(str(r.get('preference', '')))]
            for r in _dict_items(data.get('records'))]
    lead = [_Para(f"{t('field.mail_provider')}: {data['provider']}", 'lead')] if data.get('provider') else []
    return [*lead, _TableBlock([t('report.mail_server'), t('report.priority')], rows, (80, 20))]


def _mx_batch_blocks(data: dict) -> list:
    """批量 MX:一行一个域名,方便对比。"""
    rows = []
    for name, res in data.items():
        if '_error' in res:
            rows.append([_Cell(name, kind='code'), _Cell(str(res['_error']), kind='err'), _Cell('')])
            continue
        servers = sorted(_dict_items(res.get('records')), key=lambda r: r.get('preference') or 0)
        rows.append([_Cell(name, kind='code'), _Cell(str(res.get('provider') or '')),
                     _Cell(', '.join(f"{r.get('exchange', '')} ({r.get('preference', '')})" for r in servers))])
    return [_TableBlock([t('field.domain'), t('field.mail_provider'), f"{t('report.mail_server')} ({t('report.priority')})"],
                        rows, (24, 26, 50))]


def _whois_batch_blocks(data: dict) -> list:
    """批量 WHOIS:先一张总表,再逐个列详情。"""
    rows = []
    for name, res in data.items():
        line = _lifeline_parts(_Lifeline(_first_date(res.get('creation_date')), _first_date(res.get('expiration_date'))))
        expires = _first_date(res.get('expiration_date'))
        provider = next(iter(_dict_items(res.get('servers'))), {}).get('provider') or ''
        rows.append([_Cell(name, kind='code'),
                     _Cell(str(res['_error']), kind='err') if '_error' in res else _Cell(str(res.get('registrar') or '')),
                     _Cell(f'{expires} ({line[2]})' if line else expires, kind=line[3] if line and line[3] != 'ok' else ''),
                     _Cell(str(provider)), _Cell(str(res.get('dns_provider') or ''))])
    out: list = [_Heading(t('whois.batch_overview')),
                 _TableBlock([t('field.domain'), t('field.registrar'), t('field.expiration_date'), t('field.servers'),
                              t('field.dns_provider')], rows, (20, 26, 22, 16, 16))]
    for name, res in data.items():
        if set(res) - {'_error', '_error_kind'}:
            out += [_Heading(name, name=True), *_whois_blocks(res)]
    return out


def _status_group(sub: dict) -> str:
    """活跃子域名属于哪一类(按 HTTP 状态)。"""
    status = sub.get('http_status')
    if not isinstance(status, int):
        return 'noweb'
    return 'ok' if 200 <= status < 300 else 'redir' if 300 <= status < 400 else 'warn' if 400 <= status < 500 else 'err'


def _host_cell(sub: dict) -> _Cell:
    host = str(sub.get('host') or '')
    return _Cell(host, href=f"{sub.get('scheme') or 'https'}://{host}/")


def _subdomain_table(subs: list) -> _TableBlock:
    """活跃子域名表。全都没有的列(没做 HTTP 探测时的状态和标题、没有 CNAME)不显示。"""
    probed = any(isinstance(s.get('http_status'), int) for s in subs)
    columns: list = [
        (t('subdomain.col_host'), 30, _host_cell),
        (t('subdomain.col_ip'), 24, lambda s: _Cell(', '.join((s.get('a') or []) + (s.get('aaaa') or [])), kind='code'))]
    if any(s.get('cname') for s in subs):
        columns.append((t('subdomain.col_cname'), 20, lambda s: _Cell(s.get('cname') or '')))
    if probed:
        columns.append((t('subdomain.col_status'), 8, lambda s: _Cell(str(s.get('http_status') or ''), kind=_status_group(s))))
    if any(s.get('title') for s in subs):
        columns.append((t('subdomain.col_title'), 22, lambda s: _Cell(s.get('title') or '')))
    facets = tuple((k, t(f'facet.{k}')) for k in ('ok', 'redir', 'warn', 'err', 'noweb')) if probed else ()
    return _TableBlock([c[0] for c in columns], [[c[2](s) for c in columns] for s in subs], tuple(c[1] for c in columns),
                       groups=tuple(_status_group(s) for s in subs) if probed else (), facets=facets,
                       under=tuple(i for i, c in enumerate(columns) if c[0] in (t('subdomain.col_ip'), t('subdomain.col_cname')))
                       if len(columns) > 3 else ())


def _subdomain_notes(data: dict) -> list:
    """影响结果完整性的提示:数据源状态、通配符、没验证完的候选。"""
    stats = data.get('_stats') or {}
    out: list = []
    if data.get('wildcard_suspect'):
        out.append(_Para(t('subdomain.wildcard_warn'), 'warn'))
    if stats.get('truncated'):
        out.append(_Para(t('subdomain.truncated', skipped=stats['truncated'],
                           limit=stats.get('max_hosts', stats.get('total', 0))), 'warn'))
    breakdown = _format_source_breakdown(data)
    if breakdown:
        breakdown = ' · '.join(map(_keep_together, breakdown.split(' · ')))
        out.append(_Para(t('subdomain.source_breakdown', breakdown=breakdown)))
    return out


def _subdomain_blocks(data: dict) -> list:
    subs = _dict_items(data.get('subdomains'))
    alive, dead = [s for s in subs if s.get('alive')], [s for s in subs if not s.get('alive')]
    out = _subdomain_notes(data)
    if not subs:
        out.append(_Para(t('subdomain.no_results')))
    if alive:
        out += [_Heading(t('subdomain.alive_section'), note=str(len(alive))), _subdomain_table(alive)]
    if dead:
        out += [_Heading(t('subdomain.dead_section'), note=str(len(dead))), _ListBlock([_host_cell(s) for s in dead])]
    return out


def _email_notes(stats: dict) -> list:
    out: list = []
    failed = _format_source_errors(stats.get('errors'))
    if failed:
        out.append(_Para(failed, 'warn'))
    if stats.get('targets_skipped'):
        out.append(_Para(t('demails.targets_capped', skipped=stats['targets_skipped'])))
    if not stats.get('pages_crawled') and stats.get('robots_skipped'):
        out.append(_Para(t('demails.robots_blocked'), 'warn'))
    return out


def _email_table(emails: list) -> _TableBlock:
    def _mark(e: dict) -> _Cell:
        if e.get('verified') is True:
            return _Cell('✓', kind='ok')
        return _Cell(f"✗ {e.get('verify_reason') or ''}".strip(), kind='err') if e.get('verified') is False else _Cell('')

    columns: list = [
        (t('demails.col_address'), 34, lambda e: _Cell(e.get('address', ''), href=f"mailto:{e.get('address', '')}")),
        (t('demails.col_sources'), 18, lambda e: _Cell(', '.join(map(_source_name, e.get('sources') or []))))]
    if any(e.get('page') for e in emails):
        columns.append((t('demails.col_page'), 48, lambda e: _Cell(e.get('page') or '', href=e.get('page') or '')))
    if any(e.get('verified') is not None for e in emails):
        columns.append((t('demails.col_verified'), 12, _mark))
    return _TableBlock([c[0] for c in columns], [[c[2](e) for c in columns] for e in emails], tuple(c[1] for c in columns))


def _domain_emails_blocks(data: dict) -> list:
    emails = _dict_items(data.get('emails'))
    out = _email_notes(data.get('_stats') or {})
    if not emails:
        out.append(_Para(t('demails.no_results')))
    for group in ('crawl', 'passive', 'pattern'):
        found = [e for e in emails if _email_source_group(e.get('sources', [])) == group]
        if found:
            out += [_Heading(t(f'demails.section_{group}'), note=str(len(found))), _email_table(found)]
    return out


def _platform_hits_block(result: dict) -> _TableBlock:
    rows = [[_Cell(name), _Cell(str(url), href=str(url))] for name, url in _platform_only(result).items() if url]
    return _TableBlock([t('report.platform'), t('report.url')], rows, (27, 73))


def _hits_by_category(result: dict) -> list[tuple[str, int, dict]]:
    """扫描结果按分类整理:[(分类, 扫了几个, {平台: 地址}), …],只含有命中的分类。平台库里已经没有的名字归入 other。"""
    plat = _platform_only(result)
    category = {p.name: p.category for p in _get_platforms()}
    ordered = [n for n in category if n in plat] + [n for n in plat if n not in category]
    groups: dict[str, list[str]] = {}
    for name in ordered:
        groups.setdefault(category.get(name, 'other'), []).append(name)
    return [(cat, len(groups[cat]), hits) for cat in CATEGORY_ORDER
            if cat in groups and (hits := {n: plat[n] for n in groups[cat] if plat[n]})]


def _same_person_text(data: dict) -> str:
    """命中代表什么、不代表什么。没有命中时返回空串。"""
    plat = _platform_only(data)
    found = sum(1 for url in plat.values() if url)
    return ('' if not found else t('username.common_name', found=found, total=len(plat)) if _is_common_name(data)
            else t('username.same_person'))


def _username_notes(data: dict) -> list:
    """没查出结论的平台有多少(被拦截、无法确认、网络错误)—— 命中数少不等于账号少。"""
    statuses = data.get('_statuses')
    counts = Counter(statuses.values()) if isinstance(statuses, dict) else Counter()
    notes = [t(f'username.{key}', n=counts[status]) for status, key in (
        (STATUS_WAF, 'note_waf'), (STATUS_UNVERIFIABLE, 'note_unverifiable'),
        (STATUS_INVALID_USERNAME, 'note_skipped'), (STATUS_NETWORK_ERROR, 'note_neterr')) if counts.get(status)]
    out = [_Para(f"{t('username.note_label')}: {' · '.join(notes)}")] if notes else []
    out.append(_Para(_same_person_text(data)))
    return [p for p in out if p.text]


def _username_blocks(data: dict) -> list:
    out = _username_notes(data)
    for cat, scanned, hits in _hits_by_category(data):
        out += [_Heading(t(f'cat.{cat}'), note=f'{len(hits)}/{scanned}'), _platform_hits_block(hits)]
    unanswered = _unanswered_platforms(data)
    if unanswered:
        out += [_Heading(t('username.unanswered')), _Para(t('username.unanswered_hint')),
                _TableBlock([t('report.platform'), t('report.url'), t('username.reason')],
                            [[_Cell(name), _Cell(url, href=url), _Cell(t(f'username.reason_{status}'))]
                             for name, url, status in unanswered], (22, 48, 30))]
    return out + _recursive_blocks(data)


def _recursive_blocks(data: dict) -> list:
    """递归扫描里顺藤摸瓜找到的用户名,每个一节(第 0 层就是用户查的那个,不在这里)。"""
    out: list = []
    recursive = data.get('_recursive')
    for level in _dict_items(recursive.get('levels') if isinstance(recursive, dict) else None):
        if not level.get('depth'):
            continue
        out.append(_Heading(t('report.related_user', name=level.get('username', ''))))
        if 'error' in level:
            out.append(_Para(str(level['error']), 'error'))
            continue
        hits_block = _platform_hits_block(level.get('platforms') or {})
        out.append(hits_block if hits_block.rows else _Para(t('investigate.no_data')))
    return out


def _permute_scan_blocks(data: dict) -> list:
    """先一张总览表(每个变形命中几个),再逐个列出有命中的变形。"""
    scans = {name: scan for name, scan in data.items() if isinstance(scan, dict)}
    hits = {name: _platform_hits_block(scan) for name, scan in scans.items()}
    out: list = []
    if len(scans) > 1:
        header = [t('permute.col_variation'), t('permute.col_found')]
        widths: tuple[int, ...] = (60, 40)
        rows = [[_Cell(name), _Cell('' if '_error' in scan else f'{len(hits[name].rows)}/{len(_platform_only(scan))}')]
                for name, scan in scans.items()]
        notes = [_variation_note(scan) for scan in scans.values()]
        if any(notes):
            header, widths = [*header, t('report.note')], (36, 16, 48)
            rows = [[*row, _Cell(note)] for row, note in zip(rows, notes)]
        out += [_Heading(t('permute.overview')), _TableBlock(header, rows, widths)]
    for name, scan in scans.items():
        if '_error' in scan and len(scans) == 1:
            out.append(_Para(str(scan['_error']), 'error'))
        elif hits[name].rows:
            out += [_Heading(name, name=True, note=f'{len(hits[name].rows)}/{len(_platform_only(scan))}'), hits[name]]
    return out


def _diff_blocks(data: dict) -> list:
    out: list = [_Para(line, 'warn') for line in _diff_warnings(data)]
    for key in ('added', 'removed'):
        subs = sorted(_dict_items(data.get(key)), key=lambda s: not s.get('alive'))
        if subs:
            out += [_Heading(t(f'diff.section_{key}'), note=str(len(subs))), _subdomain_table(subs)]
    changed = _dict_items(data.get('changed'))
    if changed:
        rows = [[_Cell(str(c.get('host') or '')), *map(_Cell, change)] for c in changed for change in _diff_changes(c)]
        out += [_Heading(t('diff.section_changed'), note=str(len(changed))),
                _TableBlock([t('subdomain.col_host'), t('report.field'), t('report.before'), t('report.after')], rows,
                            (30, 14, 28, 28))]
    if not any(data.get(key) for key in ('added', 'removed', 'changed')):
        out.append(_Para(t('diff.no_changes')))
    return out


def _investigate_blocks(data: dict) -> list:
    """综合调查:概览 → WHOIS → MX → 子域名 → IP → 邮箱 → 用户名足迹。某个任务失败只影响它自己那一节。"""
    stats = data.get('_stats') or {}
    tasks = data.get('tasks') or {}
    pivots = data.get('pivots') or {}
    whois_data = tasks.get('whois')
    out = _whois_overview(whois_data) if isinstance(whois_data, dict) else []
    if stats.get('budget_exceeded'):
        out.append(_Para(t('investigate.budget_exceeded'), 'warn'))
    out += [_Para(line) for line in _investigate_limits(stats)]

    def _task(name: str) -> tuple[dict, list]:
        """返回 (任务结果, 出错时要显示的块)。"""
        res = tasks.get(name)
        if not isinstance(res, dict) or not res:
            return {}, [_Para(t('investigate.no_data'))]
        if '_error' in res:
            return {}, [_Para(str(res['_error']), 'error')]
        return res, []

    out.append(_Heading(t('investigate.section_whois')))
    res, err = _task('whois')
    out += _whois_blocks(whois_data) if isinstance(whois_data, dict) and whois_data else err

    out.append(_Heading(t('investigate.section_mx')))
    res, err = _task('mx')
    out += err or _mx_blocks(res)

    out.append(_Heading(t('investigate.section_subdomain')))
    res, err = _task('subdomain')
    out += err
    if res:
        alive = [s for s in _dict_items(res.get('subdomains')) if s.get('alive')]
        out.append(_Para(t('investigate.subdomain_summary', alive=len(alive),
                           total=(res.get('_stats') or {}).get('total', 0)), 'lead'))
        out += _subdomain_notes(res)
        if alive:
            out.append(_subdomain_table(alive))

    out.append(_Heading(t('investigate.section_ip_pivot')))
    rows = []
    for ip, info in (pivots.get('ips') or {}).items():
        if not isinstance(info, dict):
            continue
        if '_error' in info:
            rows.append([_Cell(ip, kind='code'), _Cell(f"✗ {info['_error']}", kind='err'), _Cell(''), _Cell('')])
            continue
        raw_conn = info.get('connection')
        conn: dict = raw_conn if isinstance(raw_conn, dict) else {}
        asn = conn.get('asn')
        rows.append([_Cell(ip, kind='code'),
                     _Cell(localized_country(info.get('country_code'), info.get('country') or '') or '-'),
                     _Cell(str(conn.get('org') or info.get('org') or '-')), _Cell(f'AS{asn}' if asn else '')])
    out.append(_TableBlock(['IP', t('field.country'), t('field.org'), 'ASN'], rows, (28, 20, 38, 14))
               if rows else _Para(t('investigate.no_data')))

    out.append(_Heading(t('investigate.section_emails')))
    res, err = _task('emails')
    out += err
    if res:
        e_stats = res.get('_stats') or {}
        out.append(_Para(t('investigate.email_summary', total=e_stats.get('total', 0),
                           pages=e_stats.get('pages_crawled', 0)), 'lead'))
        out += _email_notes(e_stats)
        emails = _dict_items(res.get('emails'))
        if emails:
            out.append(_email_table(emails))

    out.append(_Heading(t('investigate.section_user_pivot')))
    users = {a: u for a, u in (pivots.get('users') or {}).items() if isinstance(u, dict)}
    if not users:
        out.append(_Para(t('investigate.no_data')))
    for addr, user in users.items():
        out.append(_Heading(f"{addr} ({user.get('local_part', '')})", 4))
        if '_error' in user:
            out.append(_Para(str(user['_error']), 'error'))
            continue
        result = user.get('result') or {}
        hits = _platform_hits_block(result)
        if _is_common_name(result):
            out.append(_Para(t('investigate.common_name', name=user.get('local_part', ''), found=len(hits.rows),
                               total=len(_platform_only(result)))))
        else:
            out.append(hits if hits.rows else _Para(t('investigate.no_data')))
    return out


def _email_blocks(data: dict) -> list:
    """单个邮箱的有效性:结论 → 类型、供应商 → 邮件服务器。"""
    if not data.get('syntax_valid'):
        return [_Para(str(data.get('_error') or ''), 'error')]
    ok = data.get('mx_valid')
    out: list = [_Para(t('email.ok') if ok else str(data.get('mx_error_msg') or data.get('mx_error') or ''),
                       'lead' if ok else 'error')]
    out.append(_kv_block([(t('field.email'), data.get('email')), (t('field.domain'), data.get('domain')),
                          (t('email.kind'), t(f"email.kind_{data['kind']}") if data.get('kind') else ''),
                          (t('field.mail_provider'), data.get('provider'))]))
    if data.get('mx_records'):
        out.append(_mx_blocks({'records': data['mx_records']})[-1])
    return out


def _history_result(entry: dict) -> str:
    """一条历史记录的结果,一句话。没记的就不写。"""
    parts = []
    if entry.get('ok') is not None:
        parts.append(t('history.ok' if entry['ok'] else 'history.bad_number' if entry.get('cmd') == 'phone' else 'history.failed'))
    if entry.get('variations'):
        parts.append(t('history.variations', n=entry['variations']))
    if entry.get('found') is not None:
        parts.append(t('history.found', found=entry['found'], scanned=entry['scanned']) if entry.get('scanned')
                     else t('msg.hits', n=entry['found']))
    if entry.get('mx_valid') is not None:
        parts.append(t('history.mail_ok' if entry['mx_valid'] else 'history.mail_no'))
    if entry.get('total') is not None:
        parts.append(t('history.alive', total=entry['total'], alive=entry['alive']) if entry.get('alive') is not None
                     else t('history.emails', n=entry['total']))
    if entry.get('wildcard'):
        parts.append(t('history.wildcard'))
    if entry.get('tasks_failed'):
        parts.append(t('investigate.tasks_failed', n=entry['tasks_failed']))
    if entry.get('elapsed'):
        parts.append(t('investigate.took', n=round(entry['elapsed'])))
    return ' · '.join(parts)


def _history_row(entry: dict) -> list[str]:
    """历史记录 → [时间, 命令, 查询内容, 结果],终端和报告共用。字段可能缺失或是 null(手工改过的文件)。"""
    return [str(entry.get('ts') or '?')[:19].replace('T', ' '), str(entry.get('cmd') or '?'),
            str(entry.get('query') or ''), _history_result(entry)]


def _history_table(entries: list) -> _TableBlock:
    return _TableBlock([t(f'history.{col}') for col in ('time', 'command', 'query', 'result')],
                       [[_Cell(text) for text in _history_row(e)] for e in entries], (22, 16, 32, 30))


def _is_batch(cmd: str, data: Any) -> bool:
    """批量 whois / mx:{域名: 结果, ...}。"""
    return cmd in ('whois', 'mx') and isinstance(data, dict) and bool(data) and all(isinstance(v, dict) for v in data.values())


def _report_doc(prefix: str, data: Any) -> _Report:
    """查询结果 → 与格式无关的报告内容。"""
    cmd, _, query = prefix.partition('_')
    kind = t(_REPORT_KINDS[cmd]) if cmd in _REPORT_KINDS else (cmd or '?')
    subject, summary = query or kind, ''
    if not isinstance(data, dict):
        items = _dict_items(data)
        if items and isinstance(data, list) and len(items) == len(data):
            return _Report(kind, t('history.entries', n=len(items)), '', [_history_table(items)])
        return _Report(kind, subject, '', [_Para(json.dumps(data, ensure_ascii=False, indent=2, default=str))])
    stats = data.get('_stats') if isinstance(data.get('_stats'), dict) else {}
    assert stats is not None
    if _is_batch(cmd, data):
        names = list(data)
        subject = ', '.join(names[:3]) + (' …' if len(names) > 3 else '')
        blocks: list = _whois_batch_blocks(data) if cmd == 'whois' else _mx_batch_blocks(data)
    elif cmd == 'whois':
        subject = query if '_error' in data or not isinstance(data.get('domain'), str) else data['domain'].lower()
        blocks = _whois_overview(data) + _whois_blocks(data, headings=True)
    elif '_error' in data:
        blocks = [_Para(str(data['_error']), 'error')]
    elif cmd == 'email' and 'syntax_valid' in data:
        subject, blocks = str(data.get('email') or query), _email_blocks(data)
    elif cmd == 'username':
        plat = _platform_only(data)
        summary = t('report.scan_summary', total=len(plat), found=sum(1 for v in plat.values() if v))
        blocks = _username_blocks(data)
    elif cmd == 'permute' and _is_permute_only(data):
        subject = str(data.get('name', query))
        blocks = [_ListBlock([_Cell(str(v)) for v in data['permutations']])]
    elif cmd == 'permute' and _is_permute_scan(data):
        summary, blocks = t('report.variations_scanned', n=len(data)), _permute_scan_blocks(data)
    elif cmd == 'myip' and 'proxied' in data:
        subject = str(data.get('ip') or kind)
        level, text = _myip_verdict(data)
        blocks = [_Para(text, 'warn' if level == 'warn' else 'lead')]
        blocks += _section_blocks(_myip_sections(data))
    elif cmd == 'mx' and 'records' in data:
        subject, blocks = str(data.get('domain', query)), _mx_blocks(data)
    elif cmd == 'domain-emails' and 'emails' in data:
        subject = str(data.get('domain', query))
        summary = t('demails.summary', total=stats.get('total', 0), pages=stats.get('pages_crawled', 0))
        blocks = _domain_emails_blocks(data)
    elif cmd == 'subdomain' and 'subdomains' in data:
        subject = str(data.get('domain', query))
        summary = t('subdomain.summary', total=stats.get('total', 0), alive=stats.get('alive', 0),
                    sources=sum(1 for v in (data.get('sources') or {}).values() if v > 0))
        blocks = _subdomain_blocks(data)
    elif cmd == 'diff' and ('added' in data or 'changed' in data):
        subject = str(data.get('domain') or query)
        summary = t('diff.summary', **{k: stats.get(k, 0) for k in ('added', 'removed', 'changed', 'unchanged')})
        blocks = _diff_blocks(data)
    elif cmd == 'investigate' and 'tasks' in data:
        subject = str(data.get('target', query))
        summary = _investigate_summary(data)
        blocks = _investigate_blocks(data)
    elif cmd == 'phone':
        valid = data.get('is_valid')
        blocks = [_Para(t('phone.valid' if valid else 'phone.invalid'), 'lead' if valid else 'warn')] if valid is not None else []
        blocks += _section_blocks(_phone_sections(data))
        blocks += [_Para(text, 'warn' if level == 'error' else 'note') for level, text in _phone_notes(data)]
    else:
        blocks = _section_blocks(_ip_sections(data)) if cmd == 'ip' else [_kv_block(_record_pairs(cmd, data))]
        if cmd == 'ip':
            raw = data.get('connection')
            conn: dict = raw if isinstance(raw, dict) else {}
            facts = [(t('report.place'), _place_text(data)), (t('report.provider'), conn.get('org') or conn.get('isp') or ''),
                     ('ASN', f"AS{conn['asn']}" if conn.get('asn') else '')]
            if all(value for _, value in facts):
                blocks.insert(0, _Facts(facts))
    return _Report(kind, subject, summary, blocks)


def _md_single_line(s: Any) -> str:
    """转义 markdown 表格 cell：
    - `|`：表格列分隔符
    - `\\r` `\\n`：避免注入伪标题
    - U+0085 NEL / U+2028 LINE SEP / U+2029 PARAGRAPH SEP：
      str.splitlines() 视其为换行 → markdown 渲染按换行处理 → 注入伪标题
    - `` ` ``：避免破坏 inline code 围栏，让用户输入跳出 code span 注入任意 markdown
      （security: 用户可控字段如 username/ip/domain 会进 markdown 报告）
    """
    if s is None:
        return ''
    return (str(s)
            .replace('|', '\\|')
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\x85', ' ')
            .replace('\u2028', ' ')
            .replace('\u2029', ' ')
            .replace('`', '\\`')
            .strip())


def _md_escape(s: Any) -> str:
    """Markdown 报告里的不可信文本:_md_single_line + 把 `<` `>` 写成实体。
    Markdown 允许内嵌 HTML,渲染器(GitHub / Obsidian / Jekyll / markdown-it)会把 `<script>`、
    `<img onerror=…>` 当成真标签输出 —— 而 WHOIS 的注册组织、网页标题、平台名都是对方可控的。
    (PDF 走 _pdf_esc,它自己处理尖括号,不能先变成实体。)"""
    return _md_single_line(s).replace('<', '&lt;').replace('>', '&gt;')


def _life_text(line: _Lifeline) -> str:
    """注册期的一行文字(纯文本格式用)。"""
    parts = _lifeline_parts(line)
    return f'{line.start} → {line.end} ({parts[1]} · {parts[2]})' if parts else ''


def _md_cell(cell: _Cell) -> str:
    text = _md_escape(cell.text)
    if not text:
        return ''
    if cell.href and cell.href == cell.text:           # 网址:可点的尖括号写法;javascript: 之类只当文字
        return f'<{text}>' if _safe_href(cell.text) else text
    return f'`{text}`' if cell.href or cell.kind == 'code' else text


def _md_render_blocks(blocks: list) -> list[str]:
    """内容块 → Markdown 行。_Facts 不输出:它的内容在下面的字段表里都有。"""
    lines: list[str] = []
    for block in blocks:
        if isinstance(block, _Heading):
            note = f' ({block.note})' if block.note else ''
            text = f'`{_md_escape(block.text)}`' if block.name else _md_escape(block.text)
            lines += [f"{'#' * max(2, block.level - 1)} {text}{note}", '']
        elif isinstance(block, _Para):
            text = _md_escape(block.text.replace('\u00a0', ' '))
            lines += [{'lead': f'**{text}**', 'warn': f'> ⚠ {text}', 'error': f'> ❌ {text}'}.get(block.kind, text), '']
        elif isinstance(block, _Lifeline):
            if _life_text(block):
                lines += [_life_text(block), '']
        elif isinstance(block, _ListBlock):            # 放进代码块:一行一个、可以整段复制,几百个也不占地方
            lines += ['```text', *(_md_single_line(c.text).replace('\\`', "'") for c in block.items), '```', '']
        elif isinstance(block, _TableBlock) and block.rows:
            lines += ['| ' + ' | '.join(_md_escape(c) for c in block.cols) + ' |', '|' + '---|' * len(block.cols)]
            lines += ['| ' + ' | '.join(_md_cell(c) for c in row) + ' |' for row in block.rows]
            lines.append('')
        elif isinstance(block, _TableBlock):
            lines += [_md_escape(t('investigate.no_data')), '']
    return lines


def _made_by() -> str:
    """报告落款。"""
    return t('report.made_by', version=__version__, ts=time.strftime('%Y-%m-%d %H:%M:%S'))


def _yaml_str(text: Any) -> str:
    """YAML 双引号字符串。换行、引号、尖括号都写成转义,查询内容没法给文件头多塞一行。"""
    return json.dumps(_md_single_line(text).replace('\\|', '|').replace('\\`', '`'), ensure_ascii=False).replace('<', '\\u003c')


def _to_markdown(prefix: str, data: Any) -> str:
    """Markdown 报告。所有来自外部的文本(查询 / 字段名 / 值)都要转义,
    防止换行注入伪标题、`|` 破坏表格列数。"""
    report = _report_doc(prefix, data)
    # YAML 文件头:Jekyll / Hugo / Obsidian 会读
    lines = ['---', f"title: {_yaml_str(f'{report.kind} — {report.subject}')}", f"command: {_yaml_str(prefix.partition('_')[0])}",
             f'query: {_yaml_str(report.subject)}', f"generated: {time.strftime('%Y-%m-%d %H:%M:%S')}", 'tool: SpyEyes', '---', '',
             f'# {_md_escape(report.kind)}: `{_md_escape(report.subject)}`', '']
    if report.summary:
        lines += [f'**{_md_escape(report.summary)}**', '']
    return '\n'.join([*lines, *_md_render_blocks(report.blocks), '---', '', f'_{_made_by()}_', ''])


# 已注册的 PDF 中文字体(reportlab 默认的 Helvetica / Times 没有中文字形,会显示成 □)
_PDF_FONT: Optional[str] = None


def _import_reportlab() -> bool:
    """首次生成 PDF 时才真正导入 reportlab,填充模块级 `_rl_*` 符号(供 `_pdf_*` / `_to_pdf` 使用)。
    find_spec 找得到、但导入失败(装坏了)→ 返回 False,调用方按"未安装"处理。"""
    global _rl_colors, _rl_a4, _rl_styles, _rl_hr
    global _rl_paragraph, _rl_doc, _rl_spacer, _rl_table, _rl_table_style, _rl_cond_break
    if _rl_paragraph is not None:
        return True
    try:
        from reportlab.lib import colors  # type: ignore
        from reportlab.lib.pagesizes import A4  # type: ignore
        from reportlab.lib.styles import getSampleStyleSheet  # type: ignore
        from reportlab.platypus import (  # type: ignore
            CondPageBreak,
            HRFlowable,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError:
        return False
    _rl_colors, _rl_a4, _rl_styles = colors, A4, getSampleStyleSheet
    _rl_hr, _rl_doc, _rl_spacer, _rl_cond_break = HRFlowable, SimpleDocTemplate, Spacer, CondPageBreak
    _rl_table, _rl_table_style = Table, TableStyle
    _rl_paragraph = Paragraph  # 最后赋值:它是"已加载"的判据
    return True


# 系统自带的黑体:(常规字重, 粗体),每项是 (文件, 字体集合里的序号)。reportlab 只认 TrueType 轮廓的字体,
# 苹方、思源黑体(Noto Sans CJK)是另一种格式,用不了。找到就把用到的字嵌进 PDF,换台电脑看也一样;
# 一个都没有时退回 reportlab 内置的宋体(不嵌入、没有粗体,由看 PDF 的软件自己找字体代替)。
_PDF_SYSTEM_FONTS = (
    (('/System/Library/Fonts/STHeiti Light.ttc', 1), ('/System/Library/Fonts/STHeiti Medium.ttc', 1)),
    (('C:\\Windows\\Fonts\\msyh.ttc', 0), ('C:\\Windows\\Fonts\\msyhbd.ttc', 0)),
    (('C:\\Windows\\Fonts\\simhei.ttf', 0), ('C:\\Windows\\Fonts\\simhei.ttf', 0)),
    (('/usr/share/fonts/truetype/wqy/wqy-microhei.ttc', 0), ('/usr/share/fonts/truetype/wqy/wqy-microhei.ttc', 0)),
    (('/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf', 0), ('/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf', 0)),
)
_PDF_FONT_BOLD = ''            # 中文粗体的字体名;空串 = 没有粗体
_PDF_GLYPHS: Any = None        # 嵌入字体里有哪些字符;None = 用的是内置宋体,查不到


def _register_pdf_cjk_font() -> str:
    """注册 PDF 用的中文字体,返回字体名。一次注册全局生效;全都失败时回退 Helvetica(英文仍可用)。"""
    global _PDF_FONT, _PDF_FONT_BOLD, _PDF_GLYPHS
    if _PDF_FONT is not None:
        return _PDF_FONT
    _PDF_FONT = 'Helvetica'
    if not HAS_REPORTLAB:
        return _PDF_FONT
    from reportlab.pdfbase import pdfmetrics  # type: ignore
    from reportlab.pdfbase.ttfonts import TTFont  # type: ignore
    for regular, bold in _PDF_SYSTEM_FONTS:
        if not os.path.isfile(regular[0]) or not os.path.isfile(bold[0]):
            continue
        try:
            font = TTFont('SpyEyesCJK', regular[0], subfontIndex=regular[1])
            pdfmetrics.registerFont(font)
            pdfmetrics.registerFont(TTFont('SpyEyesCJK-Bold', bold[0], subfontIndex=bold[1]))
            glyphs = font.face.charToGlyph
        except Exception:      # 字体文件损坏或格式不支持:试下一个
            continue
        _PDF_FONT, _PDF_FONT_BOLD, _PDF_GLYPHS = 'SpyEyesCJK', 'SpyEyesCJK-Bold', glyphs
        return _PDF_FONT
    try:
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont  # type: ignore
        pdfmetrics.registerFont(UnicodeCIDFont('STSong-Light'))
        _PDF_FONT = 'STSong-Light'
    except Exception:
        _PDF_FONT = 'Helvetica'
    return _PDF_FONT


_PDF_MARGIN = 36
_PDF_USABLE_WIDTH = 511  # A4 宽 595,减两侧边距和 reportlab 版心自带的 6pt 内边距 —— 表格才能和正文左右对齐

# v1.3.1:连续 ASCII 可打印字符段切换到 Helvetica 字体,避免 STSong-Light
# 把英文/数字字符宽度压得太紧贴(中文字体下 Latin advance 偏窄)
# v1.6.10:扩展到 Latin-1 Supplement (U+00A0-U+00FF),覆盖西/法/德/葡/意全部带变音符
# Latin 字母(í/ñ/é/ü/ç/á/à/è/ò/ó/ú/â/î/ô/ê/û 等)。之前 í 等会 fall through 到
# STSong-Light(中文字体不含这些字形)→ 字体回退插诡异空格,如
# "Comparador de Envíos" 渲染成 "Comparador de Enví os"。
# Helvetica 的 WinAnsi 编码完整覆盖 0xA0-0xFF Latin-1 Supplement 区。
# 加 ‐-―(各种 dash)+ ‘-”(smart quotes)+ …(…)
# 提升西文标点支持,这些在 Helvetica 也可用。
_PDF_LATIN_RUN_RE = re.compile(r'[\x20-\x7E -ÿ‐-―‘-”…]+')


# 私用区占位符:标记「这是用户文本里的尖括号,不是内联标签」。
# _pdf_story 的模板把开发者写的 <b> / <font> 标签和用户文本拼在一个字符串里,
# _pdf_inline_html 靠正则 <...> 认标签 —— 用户文本里的 `<b>x` 会被当成没闭合的标签,
# reportlab 直接解析失败,整份 PDF 生成不出来。
_PDF_LT, _PDF_GT = '\ue000', '\ue001'


def _pdf_esc(s: Any) -> str:
    """要拼进 _pdf_story 模板的用户文本:单行化(同 _md_single_line)+ 尖括号换成占位符,
    交给 _pdf_para_text 还原成 `&lt;` / `&gt;`。表格单元格走 _pdf_para,不需要这个。"""
    return _md_single_line(s).replace('<', _PDF_LT).replace('>', _PDF_GT)


# 内置的中文字体里没有这几个符号(会画成方框),换成字形相近的
_PDF_DINGBATS = {'✓': '<font name="ZapfDingbats">✓</font>', '✗': '<font name="ZapfDingbats">✗</font>'}  # PDF 标准字体,不用内嵌
_PDF_SYMBOLS = str.maketrans({'⚠': '!', _PDF_LT: '<', _PDF_GT: '>', '\r': ' ', '\n': ' '})


def _pdf_para_text(raw: Any, bold: bool = False) -> str:
    """任意文本 → reportlab Paragraph 的输入:转义 `& < >`,英文数字换成 Helvetica
    (中文字体里的英文挤在一起),中文用嵌入的黑体。粗体要直接指定粗体字体,外层的 <b> 管不到换过字体的部分。"""
    s = ('' if raw is None else str(raw)).translate(_PDF_SYMBOLS)
    if _PDF_GLYPHS is not None:          # 字体里没有的字(网页标题里的表情符号)画出来是方框,去掉
        drawable = ''.join(c for c in s if c in _PDF_DINGBATS or _PDF_LATIN_RUN_RE.match(c) or ord(c) in _PDF_GLYPHS)
        s = s if drawable == s else drawable.strip(' ')
    s = s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    font = 'Helvetica-Bold' if bold else 'Helvetica'
    s = _PDF_LATIN_RUN_RE.sub(lambda m: f'<font name="{font}">{m.group(0)}</font>', s)
    for symbol, markup in _PDF_DINGBATS.items():
        s = s.replace(symbol, markup)
    return f'<font name="{_PDF_FONT_BOLD}">{s}</font>' if bold and _PDF_FONT_BOLD and s else s


def _pdf_para(raw: Any, style, bold: bool = False) -> Any:
    """生成自动换行的表格单元格 Paragraph。raw 是任意用户文本,函数内 XML escape +
    中英字体回退。bold=True 时用粗体(退回内置宋体时中文没有粗体)。"""
    if raw is None or raw == '':
        return ''
    return _rl_paragraph(_pdf_para_text(raw, bold), style)


# 匹配 reportlab inline 标签(<b>、</b>、<font ...>、<br/> 等)
_PDF_INLINE_TAG_RE = re.compile(r'<[^>]+>')


def _pdf_inline_html(prepared: str) -> str:
    """开发者书写的含 inline 标签的字符串(如 `<b>命令</b>: ip`),把标签**之间**的纯文本
    段做 XML escape + 中英字体回退,标签本身原样保留。
    Caller 写 inline 标签时不需要在内容里手动 escape `& < >`,本函数会处理。"""
    if not prepared:
        return ''
    out: list = []
    last, bold = 0, False
    for m in _PDF_INLINE_TAG_RE.finditer(prepared):
        out.append(_pdf_para_text(prepared[last:m.start()], bold))
        tag, last = m.group(0), m.end()
        if tag in ('<b>', '</b>'):      # 粗体由 _pdf_para_text 换字体实现
            bold = tag == '<b>'
        else:
            out.append(tag)
    out.append(_pdf_para_text(prepared[last:], bold))
    return ''.join(out)


def _pdf_story(prepared: str, style) -> Any:
    """story 段 Paragraph 工厂(支持 <b>/<i>/<br/> 等内联标签 + 自动中英字体回退)。
    用于标题、heading、元数据等"非表格单元格"位置。"""
    return _rl_paragraph(_pdf_inline_html(prepared), style)


_PDF_CELL_CHUNK = 900  # 单元格每段最多这么多字符(最窄的列里也排得进一页)


def _pdf_split_long_row(texts: list) -> list:
    """把超长单元格拆成几行续行:reportlab 的一行不能跨页,一格放不进一页时整份 PDF 都会生成失败。
    尽量在分隔符后面断开;续行里其它列留空。"""
    columns = []
    for text in texts:
        text = str(text or '')
        chunks = []
        while len(text) > _PDF_CELL_CHUNK:
            cut = max(text.rfind(sep, 0, _PDF_CELL_CHUNK) + len(sep) for sep in (', ', '; ', ' '))
            if cut < _PDF_CELL_CHUNK // 2:
                cut = _PDF_CELL_CHUNK
            chunks.append(text[:cut].rstrip())
            text = text[cut:]
        chunks.append(text)
        columns.append(chunks)
    height = max(len(c) for c in columns)
    return [[c[i] if i < len(c) else '' for c in columns] for i in range(height)]


# PDF 配色与 HTML 报告相同
_PDF_INK, _PDF_MUTED, _PDF_LINE, _PDF_ACCENT = '#14212b', '#55656f', '#dbe3e6', '#0b7a70'
_PDF_KIND_COLORS = {'ok': '#0b7a70', 'redir': '#3c6eb4', 'warn': '#a86a00', 'err': '#b3261e', 'noweb': '#6d7e88'}


def _pdf_plain_table(rows: list, widths: list, extra: Optional[list] = None) -> Any:
    """没有线和底色的表格:只用来把内容排成几栏。"""
    table = _rl_table(rows, colWidths=widths)
    table.setStyle(_rl_table_style([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 2), ('BOTTOMPADDING', (0, 0), (-1, -1), 4), *(extra or [])]))
    return table


def _pdf_bar(parts: list) -> Any:
    """横条。parts: [(份额, 颜色), ...]"""
    total = sum(n for n, _ in parts)
    table = _rl_table([[''] * len(parts)], colWidths=[_PDF_USABLE_WIDTH * n / total for n, _ in parts], rowHeights=[7])
    table.setStyle(_rl_table_style([('BACKGROUND', (i, 0), (i, 0), _rl_colors.HexColor(color))
                                    for i, (_, color) in enumerate(parts)]))
    return table


def _pdf_cell(cell: _Cell, text: str, style, bold: bool = False) -> Any:
    """表格单元格:状态用颜色区分,网址可以点。"""
    if not text:
        return ''
    color = _PDF_KIND_COLORS.get(cell.kind)
    markup = _pdf_para_text(text, bold=bold or bool(color))
    if style.wordWrap and text.isascii():
        style = style.clone('latin', wordWrap=None)     # 中文换行规则会在任意字符处断开,把域名和 IP 拦腰截断
    href = _safe_href(cell.href)
    if href and not re.search(r'[\s"<>]', href):
        return _rl_paragraph(f'<a href="{_html_escape(href)}" color="{_PDF_ACCENT}">{markup}</a>', style)
    return _rl_paragraph(f'<font color="{color}">{markup}</font>' if color else markup, style)


def _pdf_full_width(para: Any) -> Any:
    """放在第一列、但按整页宽度排版的段落。不用 reportlab 的合并单元格:每多一处合并,拆页都要重算一遍,3000 行要两三分钟。"""
    wrap = para.wrap
    para.wrap = lambda width, height: (width, wrap(_PDF_USABLE_WIDTH - 8, height)[1])
    return para


def _pdf_data_table(block: _TableBlock, style) -> list:
    """表格块 → flowables:分类占比条(有分类时)+ 表格。"""
    out: list = []
    counts = Counter(block.groups)
    if len(counts) > 1:
        used = [(key, name) for key, name in block.facets if counts[key]]
        out.append(_pdf_bar([(counts[key], _PDF_KIND_COLORS[key]) for key, _ in used]))
        legend = '　'.join(f'<font color="{_PDF_KIND_COLORS[key]}">■</font> {_pdf_esc(name)} <b>{counts[key]}</b>'
                          for key, name in used)
        out += [_rl_spacer(1, 4), _pdf_story(legend, style), _rl_spacer(1, 6)]
    main = [i for i in range(len(block.cols)) if i not in block.under]
    total = sum(block.weights[i] for i in main)
    widths = [_PDF_USABLE_WIDTH * block.weights[i] / total for i in main]
    small = style.clone('small', fontSize=8, leading=11.5, wordWrap=None)
    rows = [] if block.kv else [[_pdf_para(block.cols[i], style, bold=True) for i in main]]
    for row in block.rows:
        for part in _pdf_split_long_row([cell.text for cell in row]):
            cells = [_pdf_cell(row[i], part[i], style, bold=bool(block.under) and i == 0) for i in main]
            extra = '<br/>'.join(f'<font color="{_PDF_MUTED}">{_pdf_para_text(block.cols[i])}</font>  {_pdf_para_text(part[i])}'
                                 for i in block.under if part[i])
            if extra:
                heights = [c.wrap(w - 8, 0)[1] if c else 0 for c, w in zip(cells, widths)]
                cells[0] = [*([cells[0]] if cells[0] else []), _rl_spacer(1, max(heights) - heights[0] + 1),
                            _pdf_full_width(_rl_paragraph(extra, small))]
            rows.append(cells)
    table = _rl_table(rows, colWidths=widths, repeatRows=0 if block.kv else 1)
    line = _rl_colors.HexColor(_PDF_LINE)
    table.setStyle(_rl_table_style([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LINEBELOW', (0, 0), (-1, -1), 0.5, line),
        ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        *([] if block.kv else [('LINEBELOW', (0, 0), (-1, 0), 1, _rl_colors.HexColor(_PDF_INK))])]))
    return [*out, table, _rl_spacer(1, 10)]


def _pdf_lifeline(line: _Lifeline, style) -> list:
    parts = _lifeline_parts(line)
    if parts is None:
        return []
    percent, age, left, state = parts
    color = _PDF_KIND_COLORS[state]
    passed = min(max(percent, 1), 100)

    def _end(label: str, day: str, text: str, text_color: str, align: str) -> Any:
        return _pdf_story(f'<para alignment="{align}"><font color="{_PDF_MUTED}">{_pdf_esc(label)}</font> <b>{day}</b><br/>'
                          f'<font color="{text_color}">{_pdf_esc(text)}</font></para>', style)
    return [
        _pdf_bar([(passed, color)] + ([(100 - passed, '#dce6e7')] if passed < 100 else [])), _rl_spacer(1, 4),
        _pdf_plain_table([[_end(t('field.creation_date'), line.start, age, _PDF_MUTED, 'left'),
                           _end(t('field.expiration_date'), line.end, left, color, 'right')]],
                         [_PDF_USABLE_WIDTH / 2] * 2, [('RIGHTPADDING', (1, 0), (1, 0), 0)]), _rl_spacer(1, 8)]


def _pdf_render_blocks(blocks: list, styles) -> list:
    """内容块 → reportlab flowables。"""
    normal = styles['Normal']
    story: list = []
    for block in blocks:
        if isinstance(block, _Heading):
            note = f' <font color="{_PDF_MUTED}">{_pdf_esc(block.note)}</font>' if block.note else ''
            # 标题后面至少还放得下几行才留在这一页。不用 keepWithNext:它会带着整张表一起跳到下一页,留下大片空白
            story.append(_rl_cond_break(90 if block.level <= 3 else 64))
            story.append(_pdf_story(f'<b>{_pdf_esc(block.text)}</b>{note}', styles['Heading3' if block.level <= 3 else 'Heading4']))
        elif isinstance(block, _Para):
            text = _pdf_esc(block.text)
            if block.kind in ('warn', 'error'):
                text = f'<font color="{_PDF_KIND_COLORS["warn" if block.kind == "warn" else "err"]}"><b>{text}</b></font>'
            elif block.kind == 'lead':
                text = f'<b>{text}</b>'
            else:
                text = f'<font color="{_PDF_MUTED}">{text}</font>'
            story += [_pdf_story(text, normal), _rl_spacer(1, 6)]
        elif isinstance(block, _Lifeline):
            story += _pdf_lifeline(block, normal)
        elif isinstance(block, _Facts):
            cells = [_pdf_story(f'<font color="{_PDF_MUTED}">{_pdf_esc(label)}</font><br/><b>{_pdf_esc(value)}</b>', normal)
                     for label, value in block.items]
            story += [_pdf_plain_table([(cells[i:i + 3] + ['', ''])[:3] for i in range(0, len(cells), 3)],
                                       [_PDF_USABLE_WIDTH / 3] * 3), _rl_spacer(1, 6)]
        elif isinstance(block, _ListBlock):
            cells = [_pdf_para(c.text, normal) for c in block.items]
            story += [_pdf_plain_table([(cells[i:i + 3] + ['', ''])[:3] for i in range(0, len(cells), 3)],
                                       [_PDF_USABLE_WIDTH / 3] * 3), _rl_spacer(1, 6)]
        elif block.rows:
            story += _pdf_data_table(block, normal)
        else:
            story += [_pdf_story(_pdf_esc(t('investigate.no_data')), normal), _rl_spacer(1, 6)]
    return story


def _pdf_install_command() -> str:
    """装 reportlab 的命令,要装进 SpyEyes 所在的环境:只写 `pip install reportlab` 的话,pipx 安装会装错地方,
    Homebrew / 系统 Python 会直接拒绝。"""
    if _detect_install_mode() == 'packaged-pipx':
        return 'pipx inject spyeyes reportlab'
    python = f'"{sys.executable}"' if ' ' in sys.executable else sys.executable
    flags = ' --break-system-packages' if _is_externally_managed() else ''
    if _is_user_site_install():
        flags += ' --user'
    return f'{python} -m pip install{flags} reportlab'


def _pdf_unavailable(target: Optional[str]) -> bool:
    """要存 PDF 但没装 reportlab 时报错并返回 True。查询前就检查,免得等完整个扫描才发现存不了。"""
    if not (target or '').strip().lower().endswith('.pdf') or os.path.isdir(target or '') or HAS_REPORTLAB:
        return False
    sys.stderr.write(f"\n {Color.Re}[error] {t('err.no_pdf', cmd=_pdf_install_command())}{Color.Reset}\n")
    return True


def _to_pdf(prefix: str, data: Any, out_path: str) -> Optional[str]:
    """生成 PDF 报告,需要 reportlab(pip install spyeyes[pdf])。返回错误文字,成功时返回 None。"""
    if not HAS_REPORTLAB or not _import_reportlab():
        return t('err.no_pdf', cmd=_pdf_install_command())
    try:
        report = _report_doc(prefix, data)
        # reportlab 自带的 Helvetica / Times 没有中文字形,会画成方框
        font_name = _register_pdf_cjk_font()
        styles = _rl_styles()
        for name, size, leading, before, after in (
                ('Normal', 9, 13, 0, 0), ('Title', 22 if display_width(report.subject) <= 40 else 15, 28, 0, 2),
                ('Heading3', 12.5, 17, 14, 6), ('Heading4', 9.5, 14, 8, 4)):
            style = styles[name]
            style.fontName, style.fontSize, style.leading = font_name, size, leading
            style.spaceBefore, style.spaceAfter, style.textColor = before, after, _rl_colors.HexColor(_PDF_INK)
        styles['Title'].alignment = 0
        normal = styles['Normal']
        normal.wordWrap = 'CJK' if get_lang() == 'zh' else None
        about = ' '.join(x for x in (f'<b>{_pdf_esc(report.kind)}</b>', _pdf_esc(report.summary)) if x)
        made = _pdf_esc(_made_by())
        story = [
            _pdf_story(f'<b>{_pdf_esc(report.subject)}</b>', styles['Title']), _pdf_story(about, normal),
            _pdf_story(f'<font color="{_PDF_MUTED}">{made}</font>', normal),
            _rl_hr(width='100%', thickness=2, color=_rl_colors.HexColor(_PDF_ACCENT), spaceBefore=8, spaceAfter=12),
            *_pdf_render_blocks(report.blocks, styles)]
        running = f'{report.kind}: {report.subject}'[:80]
        edge = (_rl_a4[0] - _PDF_USABLE_WIDTH) / 2

        def _draw_page(canvas, doc):
            canvas.saveState()
            # 明确画上白底:不画的话页面是透明的,转成图片或在深色预览器里会变成黑底黑字
            canvas.setFillColor(_rl_colors.white)
            canvas.rect(0, 0, *_rl_a4, stroke=0, fill=1)
            canvas.setFillColor(_rl_colors.HexColor(_PDF_MUTED))
            canvas.setFont('Helvetica' if running.isascii() else font_name, 7.5)
            canvas.drawString(edge, 20, running)
            canvas.setFont('Helvetica', 7.5)
            canvas.drawRightString(_rl_a4[0] - edge, 20, str(doc.page))
            canvas.restoreState()

        doc = _rl_doc(out_path, pagesize=_rl_a4, leftMargin=_PDF_MARGIN, rightMargin=_PDF_MARGIN, topMargin=_PDF_MARGIN,
                      bottomMargin=_PDF_MARGIN + 6, title=f"{t('report.title')} — {report.subject}", author='SpyEyes')
        doc.build(story, onFirstPage=_draw_page, onLaterPages=_draw_page)
        return None
    except Exception as e:
        return t('err.pdf_failed', e=e)


# ====================================================================
# 转义与结果形态判断(各格式共用)
# ====================================================================
def _html_escape(s: Any) -> str:
    """HTML/XML escape：防 `<script>` 注入、`"` 跳出属性值。
    用于 _to_html / _to_graph_html / _to_xmind。"""
    if s is None:
        return ''
    return (str(s)
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace("'", '&#39;'))


def _is_permute_scan(data: Any) -> bool:
    """v1.2.1 P1-2：检测 permute_scan 数据形态 `{variation: track_result_dict, ...}`。
    permute_scan 来自 handle_choice(4) 的"变形+批量扫描"分支。
    与 permute_only 区分（后者是 `{'name': ..., 'permutations': [...]}`）。"""
    if not isinstance(data, dict) or '_error' in data or not data:
        return False
    # 排除「仅生成变形」的形态。按形状判断(permutations 是列表),不能看到 name / permutations
    # 这两个 key 就排除 —— 变形本身可以叫 name(`permute "Name Smith" --scan`),
    # 那样报告会退化成通用字段表,还把 _statuses 带出来
    if _is_permute_only(data):
        return False
    # 所有 value 必须是 dict（track_username 结果），且至少一个含真实数据或出错原因
    return (all(isinstance(v, dict) for v in data.values())
            and any('_error' in v or _platform_only(v) for v in data.values()))


def _is_permute_only(data: Any) -> bool:
    """检测 permute_only 形态 `{'name': ..., 'permutations': [...]}`。"""
    return (isinstance(data, dict) and 'permutations' in data
            and isinstance(data.get('permutations'), list))


def _csv_safe(v: Any) -> str:
    """CSV injection 防护：单元格首字符为 = + - @ \\t \\r 时前置 ' 防 Excel/Sheets 执行公式。
    `csv` 模块已处理 | / , / \\n 转义，但对公式注入不防御。"""
    s = '' if v is None else str(v)
    if s and s[0] in ('=', '+', '-', '@', '\t', '\r') and not re.fullmatch(r'-\d+(\.\d+)?', s):   # 负数(经度)不是公式
        return "'" + s
    return s


# ====================================================================
# HTML 报告与关系图
# ====================================================================
# 两种页面都是单个独立文件,不加载任何外部资源:打开报告不该让第三方知道,断网也要能看。
# 只有浅色(用户明确不要深色)。颜色与文档站 docs/assets/css/site.css 一致。
_REPORT_CSS = '''
:root {
  --ink: #14212b; --muted: #55656f; --line: #dbe3e6; --rail: #f0f5f5; --accent: #0b7a70;
  --ok: #0b7a70; --redir: #3c6eb4; --warn: #a86a00; --err: #b3261e; --noweb: #6d7e88;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei",
          "Noto Sans CJK SC", sans-serif;
  --mono: ui-monospace, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; scroll-behavior: smooth; }
body { margin: 0; background: #fff; color: var(--ink); font: 15px/1.6 var(--sans); }
a { color: var(--accent); text-decoration-thickness: 1px; text-underline-offset: 3px; }
a:hover { text-decoration-thickness: 2px; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px; }
.head { padding: 40px clamp(18px, 4vw, 52px) 26px; border-bottom: 1px solid var(--line); }
.head h1 { margin: 0; font-size: clamp(1.9rem, 1.1rem + 3vw, 3.3rem); line-height: 1.12; letter-spacing: -.025em;
           font-weight: 750; overflow-wrap: anywhere; }
.head p { margin: 10px 0 0; color: var(--muted); font-size: 1.05rem; max-width: 76ch; }
.head p b { color: var(--ink); font-weight: 650; }
.cols { display: grid; grid-template-columns: 264px minmax(0, 1fr); }
.rail { background: var(--rail); border-right: 1px solid var(--line); }
.rail-in { position: sticky; top: 0; max-height: 100vh; overflow-y: auto; padding: 24px 18px 28px clamp(18px, 2.6vw, 36px); }
.find { display: block; margin-bottom: 8px; font-size: .87rem; color: var(--muted); }
.find input { display: block; width: 100%; margin-top: 5px; padding: 8px 11px; font: inherit; font-size: .95rem; color: var(--ink);
              background: #fff; border: 1px solid #b9c6cb; border-radius: 6px; }
.find [role=status] { display: block; min-height: 1.5em; margin-top: 4px; }
.toc { list-style: none; margin: 0; padding: 0; }
.toc a { display: grid; grid-template-columns: 1fr auto; gap: 2px 10px; padding: 7px 0; color: var(--ink); text-decoration: none;
         line-height: 1.35; }
.toc a:hover .name { text-decoration: underline; text-underline-offset: 3px; }
.toc .n { color: var(--muted); font-variant-numeric: tabular-nums; }
.toc .bar { grid-column: 1 / -1; height: 4px; background: #dce6e7; border-radius: 2px; }
.toc .bar i { display: block; width: var(--w); height: 100%; background: var(--accent); border-radius: 2px; }
.toc .none { opacity: .45; }
main { min-width: 0; padding: 8px clamp(18px, 4vw, 52px) 56px clamp(18px, 3vw, 40px); max-width: 1320px; }
.solo .cols { display: block; }
.solo .rail { background: none; border: 0; }
.solo .rail-in { position: static; max-height: none; padding: 22px clamp(18px, 4vw, 52px) 0; }
.solo .find { max-width: 420px; margin: 0; }
.solo main { padding-left: clamp(18px, 4vw, 52px); }
section { position: relative; padding-top: 26px; }
h2 { margin: 0 0 12px; font-size: 1.32rem; line-height: 1.3; letter-spacing: -.01em; font-weight: 680; overflow-wrap: anywhere; }
h2 small { margin-left: .5em; font-size: .78em; font-weight: 400; color: var(--muted); font-variant-numeric: tabular-nums; }
h3 { margin: 24px 0 8px; font-size: 1.03rem; font-weight: 650; overflow-wrap: anywhere; }
p.lead { margin: 0 0 12px; font-weight: 600; }
p.note { margin: 0 0 12px; color: var(--muted); max-width: 90ch; }
p.warn, p.error { margin: 0 0 14px; padding: 9px 14px; border-left: 4px solid var(--warn); background: #fdf6e7; max-width: 90ch;
                  overflow-wrap: anywhere; }
p.error { border-color: var(--err); background: #fcefee; }
table { width: 100%; margin: 0 0 22px; border-collapse: collapse; table-layout: fixed; }
th, td { padding: 8px 14px 8px 0; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
thead th { position: sticky; top: 0; z-index: 1; background: #fff; border-bottom: 2px solid var(--ink); font-size: .87rem;
           font-weight: 600; line-height: 1.35; }
tbody tr { border-bottom: 1px solid var(--line); }
tbody tr:hover { background: #f5f9f9; }
tbody th { font-weight: 400; color: var(--muted); }
td.code, td:first-child a[href^=http] { font-family: var(--mono); font-size: .9em; }
td.code { line-height: 1.78; }
td details > summary { width: fit-content; padding: 0 7px; color: var(--accent); background: var(--rail); border-radius: 5px;
                       list-style: none; cursor: pointer; } td summary::-webkit-details-marker { display: none; }
td summary:hover { text-decoration: underline; text-underline-offset: 3px; }
td.ok { color: var(--ok); font-weight: 650; } td.redir { color: var(--redir); font-weight: 650; }
td.warn { color: var(--warn); font-weight: 650; } td.err { color: var(--err); font-weight: 650; }
th button { all: unset; cursor: pointer; } th button:focus-visible { outline: 2px solid var(--accent); }
th button::after { content: " ↕"; color: #a3b1b8; } th[aria-sort=ascending] button::after { content: " ↑"; color: var(--accent); }
th[aria-sort=descending] button::after { content: " ↓"; color: var(--accent); }
.tools { position: absolute; right: 0; margin-top: -42px; }          /* 放在上一行(小节标题)的右端 */
.bare .tools { position: static; margin: 0 0 8px; text-align: right; }
.tools button { font: inherit; font-size: .87rem; padding: 3px 11px; color: var(--accent); background: #fff; border: 1px solid #b9c6cb;
                border-radius: 6px; cursor: pointer; }
.tools button:hover { border-color: var(--accent); }
.strip { display: flex; gap: 2px; height: 10px; margin: 2px 0 9px; }
.strip i { flex: var(--n) 1 0; min-width: 3px; background: var(--c); cursor: pointer; }
.facets { display: flex; flex-wrap: wrap; gap: 6px 10px; margin: 0 0 16px; }
.facets > * { padding: 2px 9px 2px 0; font: inherit; font-size: .9rem; color: var(--ink); background: none; border: 0; border-radius: 5px; }
.facets > *::before { content: ""; display: inline-block; width: 10px; height: 10px; margin-right: 7px; background: var(--c); }
.facets button { cursor: pointer; }
.facets button:hover { text-decoration: underline; text-underline-offset: 3px; }
.facets b { font-variant-numeric: tabular-nums; }
.facets [aria-pressed=true] { padding-left: 9px; background: color-mix(in srgb, var(--c) 15%, #fff); }
.off { opacity: .4; }
.f-ok { --c: var(--ok); } .f-redir { --c: var(--redir); } .f-warn { --c: var(--warn); } .f-err { --c: var(--err); } .f-noweb { --c: #a9b8bf; }
ul.names { list-style: none; margin: 0 0 22px; padding: 0; columns: 15rem; column-gap: 28px; font: .9em/1.75 var(--mono); }
ul.names li { break-inside: avoid; overflow-wrap: anywhere; }
ul.names a { color: var(--muted); text-decoration: none; } ul.names a:hover { text-decoration: underline; }
.facts { display: grid; grid-template-columns: repeat(var(--k), minmax(0, 1fr)); gap: 20px 28px; margin: 0 0 18px; }
.facts dt { color: var(--muted); font-size: .9rem; }
.facts dd { margin: 1px 0 0; font-size: 1.1rem; line-height: 1.4; font-weight: 620; overflow-wrap: anywhere; }
.life { --c: var(--ok); margin: 4px 0 28px; } .life.warn { --c: var(--warn); } .life.err { --c: var(--err); }
.life .track { position: relative; height: 12px; background: #dce6e7; border-radius: 6px; }
.life .track i { position: absolute; inset: 0 auto 0 0; width: var(--w); background: var(--c); border-radius: 6px; }
.life .track i::after { content: ""; position: absolute; right: -3px; top: -6px; width: 4px; height: 24px; background: var(--ink); border-radius: 2px; }
.life figcaption { display: flex; justify-content: space-between; gap: 20px; margin-top: 12px; line-height: 1.4; }
.life figcaption span:last-child { text-align: right; }
.life b { display: block; font-size: 1.1rem; font-weight: 650; font-variant-numeric: tabular-nums; }
.life span { color: var(--muted); } .life b { color: var(--ink); } .life.warn .left, .life.err .left { color: var(--c); font-weight: 650; }
footer { padding: 18px clamp(18px, 4vw, 52px) 30px; border-top: 1px solid var(--line); color: var(--muted); font-size: .9rem; }
[hidden] { display: none !important; }
@media (max-width: 860px) {
  .cols { display: block; }
  .rail { border-right: 0; border-bottom: 1px solid var(--line); }
  .rail-in { position: static; max-height: none; padding: 18px; }
  .toc { display: flex; gap: 20px; overflow-x: auto; padding-bottom: 4px; } .toc li { flex: none; max-width: 15rem; }
  main { padding: 0 18px 40px; }
  .facts { grid-template-columns: 1fr 1fr; }
}
@media (max-width: 640px) {
  .head { padding-top: 26px; }
  .data, .data tbody, .data tr, .data td, .kv, .kv tbody, .kv tr, .kv th, .kv td { display: block; width: auto; }
  .data thead, colgroup { display: none; }
  .data tr { padding: 11px 0; } .data td { padding: 1px 0; } .data td:first-child { font-weight: 600; }
  .data td:not(:first-child):not(:empty)::before { content: attr(data-l) "  "; color: var(--muted); font: 400 .87rem var(--sans); }
  .data td:empty { display: none; }
  .kv tr { padding: 8px 0; } .kv th, .kv td { padding: 0; } .kv th { font-size: .87rem; }
}
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }
@media print {
  .rail, .tools, footer a { display: none; } .cols { display: block; } main { max-width: none; padding: 0; }
  .head, footer { padding-left: 0; padding-right: 0; } thead th { position: static; } tr { break-inside: avoid; }
  a { color: inherit; text-decoration: none; } th button::after { content: none; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
'''

# 筛选(搜索框 + 占比条)、点表头排序、复制一列。没有脚本时报告内容仍然完整可读
_REPORT_JS = '''
(() => {
  const $$ = (q, el = document) => [...el.querySelectorAll(q)];
  const body = document.body, find = document.querySelector('.find');
  const rows = $$('main tbody tr, main ul.names li').map(el => ({
    el, text: el.textContent.toLowerCase(), group: el.dataset.f || '', home: el.closest('section'), box: el.closest('table, ul') }));
  const picked = new Map(), extras = new Map();       // 表格 → 选中的分类 / 跟着它一起收起的占比条和按钮
  const input = find && find.querySelector('input'), status = find && find.querySelector('[role=status]');

  function apply() {
    const words = input ? input.value.toLowerCase().split(/\\s+/).filter(Boolean) : [];
    const shown = new Map();
    let total = 0;
    for (const r of rows) {
      const on = words.every(w => r.text.includes(w)) && (!picked.get(r.box) || picked.get(r.box) === r.group);
      r.el.hidden = !on;
      if (on) { total++; shown.set(r.home, (shown.get(r.home) || 0) + 1); shown.set(r.box, 1); }
    }
    for (const key of ['box', 'home']) for (const el of new Set(rows.map(r => r[key]))) {
      for (const x of [el, ...(extras.get(el) || [])]) x.hidden = words.length > 0 && !shown.get(el);
    }
    for (const a of $$('.toc a')) {
      const home = document.getElementById(a.hash.slice(1)), n = a.querySelector('.n');
      if (!n || !n.dataset.n) continue;
      const count = shown.get(home) || 0;
      n.textContent = count === +n.dataset.n ? n.dataset.n : count + '/' + n.dataset.n;
      a.classList.toggle('none', !count);
    }
    if (status) status.textContent = !words.length ? '' : total ? body.dataset.matches.replace('{n}', total) : body.dataset.none;
  }

  addEventListener('beforeprint', () => { for (const d of $$('details')) d.open = true; });

  if (find) {
    find.hidden = false;
    input.addEventListener('input', apply);
    input.addEventListener('keydown', e => { if (e.key === 'Escape') { input.value = ''; apply(); } });
  }
  for (const bar of $$('.facets')) {
    const table = bar.nextElementSibling, strip = bar.previousElementSibling;
    extras.set(table, [strip, bar]);
    for (const el of $$('span', bar)) {
      const btn = document.createElement('button');
      btn.type = 'button'; btn.className = el.className; btn.append(...el.childNodes);
      btn.setAttribute('aria-pressed', 'false');
      btn.addEventListener('click', () => {
        const key = el.dataset.f;
        picked.set(table, picked.get(table) === key ? '' : key);
        for (const b of $$('button', bar)) {
          b.setAttribute('aria-pressed', String(b === btn && !!picked.get(table)));
          b.classList.toggle('off', !!picked.get(table) && b !== btn);
        }
        for (const part of strip.children) part.classList.toggle('off', !!picked.get(table) && part.dataset.f !== picked.get(table));
        apply();
      });
      el.replaceWith(btn);
      [...strip.children].find(part => part.dataset.f === el.dataset.f).addEventListener('click', () => btn.click());
    }
  }

  const ip = s => (/^\\d+(\\.\\d+){3}/.test(s) ? s.split(/[.,]/).slice(0, 4).map(x => x.trim().padStart(3, '0')).join('.') : s);
  const order = new Intl.Collator(document.documentElement.lang, { numeric: true, sensitivity: 'base' });
  for (const table of $$('table.data')) {
    const part = table.tBodies[0];
    if (part.rows.length < 2) continue;
    $$('thead th', table).forEach((th, i) => {
      const btn = document.createElement('button');
      btn.type = 'button'; btn.append(...th.childNodes); th.append(btn);
      btn.addEventListener('click', () => {
        const dir = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
        for (const x of $$('thead th', table)) x.removeAttribute('aria-sort');
        th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending');
        const key = tr => ip(tr.cells[i].textContent.trim());
        part.append(...[...part.rows].sort((a, b) => {
          const x = key(a), y = key(b);
          return !x || !y ? (!x) - (!y) : dir * order.compare(x, y);       // 空值总排在最后
        }));
      });
    });
    if (!table.dataset.copy) continue;
    const column = +table.dataset.col, tools = document.createElement('div'), copy = document.createElement('button');
    tools.className = 'tools'; copy.type = 'button'; copy.textContent = table.dataset.copy; tools.append(copy);
    const above = extras.get(table) || [];
    (above[0] || table).before(tools);
    extras.set(table, [...above, tools]);
    copy.addEventListener('click', async () => {
      const list = [...part.rows].filter(tr => !tr.hidden).map(tr => tr.cells[column].textContent.trim()).filter(Boolean);
      const text = list.join('\\n');
      try { await navigator.clipboard.writeText(text); } catch {
        const box = document.createElement('textarea');
        box.value = text; body.append(box); box.select(); document.execCommand('copy'); box.remove();
      }
      copy.textContent = body.dataset.copied.replace('{n}', list.length);
      setTimeout(() => { copy.textContent = table.dataset.copy; }, 1800);
    });
  }
})();
'''

_GRAPH_CSS = '''
.head { padding-bottom: 18px; }
.bar { display: flex; flex-wrap: wrap; align-items: end; gap: 14px 30px; padding: 16px clamp(18px, 4vw, 52px); background: var(--rail);
       border-bottom: 1px solid var(--line); }
.bar .find { margin: 0; width: 260px; } .bar .find [role=status] { display: none; }
.legend { display: flex; flex-wrap: wrap; gap: 6px 20px; list-style: none; margin: 0; padding: 0 0 8px; }
.legend i { display: inline-block; width: 11px; height: 11px; margin-right: 7px; border-radius: 3px; background: var(--c); }
.legend b { font-weight: 400; color: var(--muted); font-variant-numeric: tabular-nums; }
.sheet { overflow-x: auto; padding: 26px clamp(18px, 4vw, 52px) 40px; }
svg { display: block; font: 12.5px var(--sans); }
.e { fill: none; stroke: #b5c4ca; stroke-width: 1.3; }
.n rect { fill: color-mix(in srgb, var(--c) 9%, #fff); stroke: color-mix(in srgb, var(--c) 45%, #fff); }
.n .tab { fill: var(--c); stroke: none; }
.n text { fill: var(--ink); dominant-baseline: central; }
.n a:hover text { text-decoration: underline; }
.k-root rect { fill: var(--ink); stroke: var(--ink); } .k-root text { fill: #fff; font-weight: 650; }
.focus .n:not(.on), .focus .e:not(.on) { opacity: .16; }
.focus .e.on { stroke: var(--accent); stroke-width: 2; }
.k-root { --c: var(--ink); } .k-group, .k-username { --c: #55656f; } .k-subdomain { --c: #0b7a70; } .k-ip { --c: #3c6eb4; }
.k-mx, .k-mail { --c: #7a4fa3; } .k-email { --c: #a86a00; } .k-guess { --c: #93a2aa; } .k-platform { --c: #2f7d3b; }
.k-registrar { --c: #55656f; } .k-server { --c: #a86a00; } .k-dns { --c: #b04a7a; } .k-error { --c: #b3261e; }
@media (max-width: 640px) { .bar .find { width: 100%; } }
@media print { .bar .find { display: none !important; } .sheet { padding: 12px 0; overflow: visible; } svg { max-width: 100%; height: auto; } }
'''

_GRAPH_JS = '''
(() => {
  const svg = document.querySelector('svg'), input = document.querySelector('.find input');
  if (!svg) return;
  const nodes = [...svg.querySelectorAll('.n')], edges = [...svg.querySelectorAll('.e')];
  const up = new Map(), down = new Map();
  for (const e of edges) {
    const { s, t } = e.dataset;
    (down.get(s) || down.set(s, []).get(s)).push([t, e]);
    (up.get(t) || up.set(t, []).get(t)).push([s, e]);
  }
  function light(starts) {
    svg.classList.toggle('focus', !!starts);
    for (const el of [...nodes, ...edges]) el.classList.remove('on');
    if (!starts) return;
    const ids = new Set(starts);
    for (const way of [up, down]) {
      const queue = [...starts], seen = new Set(queue);
      while (queue.length) for (const [next, edge] of way.get(queue.pop()) || []) {
        edge.classList.add('on'); ids.add(next);
        if (!seen.has(next)) { seen.add(next); queue.push(next); }
      }
    }
    for (const n of nodes) n.classList.toggle('on', ids.has(n.dataset.i));
  }
  const search = () => {
    const word = input.value.trim().toLowerCase();
    light(word ? nodes.filter(n => n.textContent.toLowerCase().includes(word)).map(n => n.dataset.i) : null);
  };
  document.querySelector('.find').hidden = false;
  input.addEventListener('input', search);
  for (const n of nodes) {
    for (const on of ['pointerenter', 'focusin']) n.addEventListener(on, () => light([n.dataset.i]));
    for (const off of ['pointerleave', 'focusout']) n.addEventListener(off, search);
  }
})();
'''


def _html_page(title: str, body: str, css: str, script: str, body_attrs: str = '') -> str:
    """完整页面。报告里全是别人网站上的内容:CSP 只放行本页这一段脚本(按哈希),
    其它脚本即使因为某处漏了转义混进来,浏览器也不会执行。"""
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    policy = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; "
              f"script-src 'sha256-{digest}'")
    return (f'<!DOCTYPE html>\n<html lang="{get_lang()}">\n<head>\n<meta charset="utf-8">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta name="referrer" content="no-referrer">\n<meta name="robots" content="noindex">\n'
            f'<title>{_html_escape(title)}</title>\n<style>{css}</style>\n</head>\n'
            f'<body{body_attrs}>\n{body}\n<script>{script}</script>\n</body>\n</html>\n')


def _html_head(report: _Report) -> str:
    summary = f' {_html_escape(report.summary)}' if report.summary else ''
    return (f'<header class="head">\n<h1>{_html_escape(report.subject)}</h1>\n'
            f'<p><b>{_html_escape(report.kind)}</b>{summary}</p>\n</header>')


def _html_footer() -> str:
    link = ('<a href="https://github.com/Akxan/SpyEyes" target="_blank" rel="noopener noreferrer">SpyEyes</a>')
    made = _html_escape(_made_by())
    return f'<footer>{made.replace("SpyEyes", link, 1)}</footer>'


def _safe_href(url: Any) -> str:
    """可以做成链接的地址;不是 http(s) / mailto 的返回空串(javascript: 之类,或根本不是网址)。"""
    return str(url) if re.match(r'(?:https?://|mailto:)\S', str(url or ''), re.I) else ''


def _html_breaks(text: Any) -> str:
    """转义,并让很长的域名 / 网址只在分隔符后面换行(不加的话会断在单词中间)。<wbr> 不影响复制和搜索。"""
    return ' '.join(_html_escape(re.sub(r'(?<=[.\-/_@?&=])(?=\w)', '\0', word)).replace('\0', '<wbr>') if len(word) > 24
                    else _html_escape(word) for word in str(text or '').split(' '))


def _html_link(text: str, href: str) -> str:
    href = _safe_href(href)
    return (f'<a href="{_html_escape(href)}" target="_blank" rel="noopener noreferrer">{_html_breaks(text)}</a>'
            if href and text else _html_breaks(text))


_HTML_IPS_SHOWN = 3


def _html_ips(text: str) -> str:
    """一格里的 IP:每个占一行;太多时先显示前几个,其余点开看(CDN 后面的域名动辄八个,会把表格撑得很长)。"""
    ips = [_html_escape(ip) for ip in text.split(', ')]
    if len(ips) <= _HTML_IPS_SHOWN + 1:
        return ', '.join(ips)
    return (', '.join(ips[:_HTML_IPS_SHOWN]) + f'<details><summary>+{len(ips) - _HTML_IPS_SHOWN}</summary>'
            + ', '.join(ips[_HTML_IPS_SHOWN:]) + '</details>')


def _html_block(block: Any) -> str:
    if isinstance(block, _Heading):
        return f'<h3>{_html_escape(block.text)}</h3>'
    if isinstance(block, _Para):
        role = ' role="alert"' if block.kind == 'error' else ''
        return f'<p class="{block.kind}"{role}>{_html_escape(block.text)}</p>'
    if isinstance(block, _ListBlock):
        return '<ul class="names">' + ''.join(f'<li>{_html_link(c.text, c.href)}</li>' for c in block.items) + '</ul>'
    if isinstance(block, _Facts):
        per_row = len(block.items) if len(block.items) <= 5 else (len(block.items) + 1) // 2
        return f'<dl class="facts" style="--k:{per_row}">' + ''.join(
            f'<div><dt>{_html_escape(k)}</dt><dd>{_html_escape(v)}</dd></div>' for k, v in block.items) + '</dl>'
    if isinstance(block, _Lifeline):
        parts = _lifeline_parts(block)
        if parts is None:
            return ''
        percent, age, left, state = parts
        return (f'<figure class="life {state}" style="--w:{percent}%"><div class="track"><i></i></div><figcaption>'
                f'<span>{_html_escape(t("field.creation_date"))}<b>{block.start}</b>{_html_escape(age)}</span>'
                f'<span>{_html_escape(t("field.expiration_date"))}<b>{block.end}</b>'
                f'<span class="left">{_html_escape(left)}</span></span></figcaption></figure>')
    if not block.rows:
        return f'<p class="note">{_html_escape(t("investigate.no_data"))}</p>'
    if block.kv:
        return '<table class="kv"><colgroup><col style="width:27%"><col></colgroup><tbody>' + ''.join(
            f'<tr><th scope="row">{_html_escape(label.text)}</th><td>{_html_link(value.text, value.href or value.text)}</td></tr>'
            for label, value in block.rows) + '</tbody></table>'
    out = []
    if len(set(block.groups)) > 1:
        counts = Counter(block.groups)
        used = [(key, name) for key, name in block.facets if counts[key]]
        out.append('<div class="strip" aria-hidden="true">' + ''.join(
            f'<i class="f-{key}" data-f="{key}" style="--n:{counts[key]}"></i>' for key, _ in used) + '</div>')
        out.append('<div class="facets" role="group">' + ''.join(
            f'<span class="f-{key}" data-f="{key}">{_html_escape(name)} <b>{counts[key]}</b></span>' for key, name in used) + '</div>')
    total = sum(block.weights)
    # 值得整列复制的:主机名 / 邮箱 / 主页地址 / 邮件服务器
    col_no = next((i for i, c in enumerate(block.rows[0]) if c.href or c.kind == 'code'), None)
    copy = '' if col_no is None else f' data-col="{col_no}" data-copy="{_html_escape(t("report.copy", col=block.cols[col_no]))}"'
    out.append(f'<table class="data"{copy}><colgroup>'
               + ''.join(f'<col style="width:{100 * w / total:.1f}%">' for w in block.weights) + '</colgroup><thead><tr>'
               + ''.join(f'<th scope="col">{_html_escape(c)}</th>' for c in block.cols) + '</tr></thead><tbody>')
    for i, row in enumerate(block.rows):
        group = f' data-f="{block.groups[i]}"' if block.groups else ''
        cells = ''.join('<td' + (f' class="{c.kind}"' if c.kind else '') + f' data-l="{_html_escape(col)}">'
                        f'{_html_ips(c.text) if c.kind == "code" and not c.href else _html_link(c.text, c.href)}</td>'
                        for col, c in zip(block.cols, row))
        out.append(f'<tr{group}>{cells}</tr>')
    return ''.join(out) + '</tbody></table>'


def _section_size(blocks: list) -> int:
    """一节里有多少条结果,显示在目录上。以字段表为主的小节(注册信息)没有「多少条」可言,算 0。"""
    if any(isinstance(b, _TableBlock) and b.kv for b in blocks):
        return 0
    return sum(len(b.items) if isinstance(b, _ListBlock) else len(b.rows) if isinstance(b, _TableBlock) else 0 for b in blocks)


def _to_html(prefix: str, data: Any) -> str:
    """独立的 HTML 报告。设计与取舍见 docs/design/2027-01-01-report-redesign.md。"""
    report = _report_doc(prefix, data)
    sections: list[tuple[Optional[_Heading], list]] = [(None, [])]
    for block in report.blocks:
        if isinstance(block, _Heading) and block.level <= 3:
            sections.append((block, []))
        else:
            sections[-1][1].append(block)
    named = [(f's{i}', head, blocks, _section_size(blocks))
             for i, (head, blocks) in enumerate(s for s in sections if s[0] or s[1])]
    items = sum(n for *_, n in named)
    most = max((n for *_, n in named), default=0)
    toc = ''.join(
        f'<li><a href="#{sid}"><span class="name">{_html_escape(head.text)}</span>'
        + (f'<span class="n" data-n="{n}">{n}</span><span class="bar"><i style="--w:{max(2, round(100 * n / most))}%"></i></span>'
           if n else '') + '</a></li>' for sid, head, _, n in named if head)
    titled = sum(1 for _, head, *_ in named if head)
    solo = titled < (2 if items else 4)          # 小节太少、又没有数量可看时,目录栏是多余的
    search = (f'<label class="find" hidden>{_html_escape(t("report.filter"))}<input type="search" '
              f'placeholder="{_html_escape(t("report.filter_hint"))}" autocomplete="off" spellcheck="false">'
              '<span role="status"></span></label>') if items >= 8 else ''
    rail = (f'<nav class="rail" aria-label="{_html_escape(t("report.contents"))}"><div class="rail-in">{search}'
            + (f'<ul class="toc">{toc}</ul>' if not solo else '') + '</div></nav>') if search or not solo else ''
    main = []
    for sid, head, blocks, _ in named:
        note = f'<small>{_html_escape(head.note)}</small>' if head and head.note else ''
        title = f'<h2>{_html_escape(head.text)}{note}</h2>' if head else ''
        bare = '' if head else ' class="bare"'
        main.append(f'<section id="{sid}"{bare}>{title}' + '\n'.join(map(_html_block, blocks)) + '</section>')
    attrs = (f' class="{"solo" if solo else "full"}" data-matches="{_html_escape(t("report.matches", n="{n}"))}"'
             f' data-none="{_html_escape(t("report.no_match"))}" data-copied="{_html_escape(t("report.copied", n="{n}"))}"')
    body = '\n'.join([_html_head(report), '<div class="cols">', rail, '<main>', *main, '</main>', '</div>', _html_footer()])
    return _html_page(f"{t('report.title')} — {report.subject}", body, _REPORT_CSS, _REPORT_JS, attrs)


# 关系图:从左到右分列(对象 → 直接相关的东西 → 更下一层)。位置在这里算好、输出静态 SVG。
# 没有用力导向布局:绝大多数结果是「一个中心 + 几百个叶子」,力导向只会排成一团看不清的毛球。
_GRAPH_MAX_ROWS = 400          # 每列最多画多少个
_GRAPH_ROW, _GRAPH_BOX, _GRAPH_GAP = 30, 24, 76      # 行距、方框高、列间距
_GRAPH_MAX_LABEL = 46          # 方框里最多显示多宽(超出截断,完整内容在悬停提示里)


def _graph_data(prefix: str, data: Any) -> tuple[list[dict], list[tuple[str, str]], int]:
    """查询结果 → (节点, 边, 没画出来的未解析子域名数)。节点: {id, kind, name, url};第一列是 kind='root'。"""
    report = _report_doc(prefix, data)
    cmd, root = prefix.partition('_')[0], report.subject
    nodes: dict[str, dict] = {'': {'id': '', 'kind': 'root', 'name': root, 'url': ''}}
    links: dict[tuple[str, str], None] = {}

    def _add(parent: str, nid: str, kind: str, name: str = '', url: str = '') -> str:
        nodes.setdefault(nid, {'id': nid, 'kind': kind, 'name': name or nid, 'url': _safe_href(url)})
        links.setdefault((parent, nid))
        return nid

    def _hits(parent: str, result: dict, scope: str = '') -> None:
        for name, url in _platform_only(result).items():
            if url:
                _add(parent, f'platform:{scope}:{name}', 'platform', name, str(url))

    unresolved = 0
    if not isinstance(data, dict) or ('_error' in data and cmd != 'whois'):
        if isinstance(data, dict):
            _add('', 'error', 'error', str(data['_error']))
    elif cmd == 'username':
        for cat, _, hits in _hits_by_category(data):
            _hits(_add('', f'group:{cat}', 'group', t(f'cat.{cat}')), hits)
    elif cmd == 'permute' and _is_permute_scan(data):
        for name, scan in data.items():
            if isinstance(scan, dict) and '_error' not in scan and any(_platform_only(scan).values()):
                _hits(_add('', f'username:{name}', 'username', name), scan, name)
    elif cmd == 'permute' and _is_permute_only(data):
        for name in data['permutations']:
            _add('', f'username:{name}', 'username', str(name))
    elif cmd == 'domain-emails' and 'emails' in data:
        for e in _dict_items(data['emails']):
            addr = str(e.get('address') or '')
            kind = 'guess' if _email_source_group(e.get('sources', [])) == 'pattern' else 'email'
            for source in e.get('sources') or ['?'] if addr else []:
                _add(_add('', f'source:{source}', 'group', _source_name(source)), f'email:{addr}', kind, addr, f'mailto:{addr}')
    elif cmd == 'subdomain' and 'subdomains' in data:
        for s in _dict_items(data['subdomains']):
            if not s.get('alive'):
                unresolved += 1
                continue
            host = _host_cell(s)
            _add('', f'host:{host.text}', 'subdomain', host.text, host.href)
            for ip in (s.get('a') or []) + (s.get('aaaa') or []):
                _add(f'host:{host.text}', f'ip:{ip}', 'ip', ip)
    elif cmd == 'mx' and 'records' in data:
        for r in _dict_items(data['records']):
            _add('', f"mx:{r.get('exchange')}", 'mx', str(r.get('exchange') or ''))
    elif cmd == 'whois' and not _is_batch(cmd, data):
        if data.get('registrar'):
            _add('', 'registrar', 'registrar', _flatten_value(data['registrar']))
        for provider, kind, hosts in (('dns_provider', 'dns', 'name_servers'), ('mail_provider', 'mail', 'mail_servers')):
            names = data.get(hosts) or []
            if names:
                parent = _add('', provider, kind, _flatten_value(data.get(provider) or t(f'field.{provider}')))
                for name in names if isinstance(names, list) else [names]:
                    _add(parent, f'{hosts}:{name}', kind, str(name).lower())
        for s in _dict_items(data.get('servers')):
            company = str(s.get('provider') or t('field.servers'))
            _add(_add('', f'server:{company}', 'server', company), f"ip:{s.get('ip')}", 'ip', str(s.get('ip')))
    elif cmd == 'investigate' and isinstance(data.get('graph'), dict):
        # do_investigate 已经算好了节点和边;平台主页的地址要到 pivots.users 里取
        urls = {f'platform:{name}:{addr}': url for addr, user in ((data.get('pivots') or {}).get('users') or {}).items()
                for name, url in _platform_only((user.get('result') or {}) if isinstance(user, dict) else {}).items() if url}
        known = {n['id']: n for n in _dict_items(data['graph'].get('nodes')) if n.get('id')}
        ids = {nid: '' if n.get('type') == 'domain' else nid for nid, n in known.items()}
        for edge in _dict_items(data['graph'].get('edges')):
            src, dst = str(edge.get('src') or ''), str(edge.get('dst') or '')
            if src not in known or dst not in known:
                continue
            kind = known[dst].get('type') or 'group'
            url = f'https://{dst}/' if kind == 'subdomain' else f'mailto:{dst}' if kind == 'email' else urls.get(dst, '')
            parent = ids[src]
            if kind == 'ip' and not parent:         # 域名本身也是一台主机:和子域名排在同一列
                parent = _add('', f'host:{root}', 'subdomain', root, f'https://{root}/')
            _add(parent, ids[dst], kind, str(known[dst].get('label') or dst), url)
    return *_graph_merge_ips(list(nodes.values()), [(s, d) for s, d in links if s != d]), unresolved


def _graph_merge_ips(nodes: list[dict], links: list[tuple[str, str]]) -> tuple[list[dict], list[tuple[str, str]]]:
    """几个主机用的是完全相同的一组 IP(CDN 常常一次给 8 个)时,把这组 IP 合成一个节点「151.101.0.223 +7」。
    不合并的话 13 个主机 × 8 个 IP 要画 104 条交叉的线,反而看不出它们放在一起。"""
    parents: dict[str, list[str]] = {n['id']: [] for n in nodes if n['kind'] == 'ip'}
    for s, d in links:
        if d in parents:
            parents[d].append(s)
    groups: dict[tuple, list[dict]] = {}
    for n in nodes:
        if len(parents.get(n['id'], ())) > 1:
            groups.setdefault(tuple(sorted(parents[n['id']])), []).append(n)
    merged: set[str] = set()
    for group in groups.values():
        if len(group) > 1:
            group[0].update(name=', '.join(n['name'] for n in group), count=len(group),
                            short=f"{group[0]['name']} +{len(group) - 1}")
            merged.update(n['id'] for n in group[1:])
    return [n for n in nodes if n['id'] not in merged], [(s, d) for s, d in links if d not in merged]


def _graph_layout(nodes: list[dict], links: list[tuple[str, str]]) -> tuple[list[dict], list[tuple[str, str]], int, int, int]:
    """给节点加上 x / y / w / label,返回 (画出来的节点, 边, 宽, 高, 因每列上限没画的数量)。"""
    children: dict[str, list[str]] = {}
    parents: dict[str, list[str]] = {}
    for s, d in links:
        children.setdefault(s, []).append(d)
        parents.setdefault(d, []).append(s)
    by_id = {n['id']: n for n in nodes}
    # 所在的列 = 离中心最远的那条路有几步,这样连线永远从左往右。层数有上限,数据里万一有环也会停
    depth = {n['id']: 0 for n in nodes if n['kind'] == 'root'}
    for level in range(6):
        for nid in [nid for nid, d in depth.items() if d == level]:
            depth.update({nxt: level + 1 for nxt in children.get(nid, []) if by_id[nxt]['kind'] != 'root'})
    columns: list[list[str]] = [[] for _ in range(max(depth.values(), default=0) + 1)]
    for n in nodes:
        if n['id'] in depth:
            columns[depth[n['id']]].append(n['id'])

    # 列内顺序:跟着上一列的顺序走;同一类放一起;指向同一个下级(同一个 IP)的挨着,线才不会乱
    rank: dict[str, float] = {}
    kind_order = {k: i for i, k in enumerate(dict.fromkeys(n['kind'] for n in nodes))}
    first_seen = {n['id']: i for i, n in enumerate(nodes)}
    for i, column in enumerate(columns):
        def _key(nid: str) -> tuple:
            above = [rank[p] for p in parents.get(nid, []) if p in rank]
            target = min((first_seen[c] for c in children.get(nid, [])), default=first_seen[nid])
            return sum(above) / len(above) if above else 0, kind_order[by_id[nid]['kind']], target, first_seen[nid]
        column = [nid for nid in column if i == 0 or any(p in rank for p in parents.get(nid, []))]
        column.sort(key=_key)
        columns[i] = column[:_GRAPH_MAX_ROWS]
        rank.update({nid: j for j, nid in enumerate(columns[i])})
    links = [(s, d) for s, d in links if s in rank and d in rank and depth[s] < depth[d]]

    # 最长的一列等距排开,其余列向两边逐列对齐到相连节点的中间,再推开重叠的
    widest = max(range(len(columns)), key=lambda i: len(columns[i]))
    height = len(columns[widest]) * _GRAPH_ROW
    y: dict[str, float] = {nid: j * _GRAPH_ROW for j, nid in enumerate(columns[widest])}
    for step, neighbours in ((-1, children), (1, parents)):
        i = widest + step
        while 0 <= i < len(columns):
            wanted = {}
            for nid in columns[i]:
                near = [y[x] for x in neighbours.get(nid, []) if x in y]
                wanted[nid] = sum(near) / len(near) if near else 0.0
            if step > 0:
                columns[i].sort(key=lambda nid: wanted[nid])
            floor = 0.0
            for nid in columns[i]:
                y[nid] = floor = max(wanted[nid], floor)
                floor += _GRAPH_ROW
            ceiling = float(height - _GRAPH_ROW)
            for nid in reversed(columns[i]):
                y[nid] = ceiling = min(y[nid], ceiling)
                ceiling -= _GRAPH_ROW
            i += step
    if len(columns[0]) == 1 and len(columns) > 1:      # 很长的图:中心放在靠上的位置,打开就能看到
        y[columns[0][0]] = min(y[columns[0][0]], 240.0)

    x, placed = 0, []
    for column in columns:
        width = 0
        for nid in column:
            node = by_id[nid]
            node['label'] = label = _clip(str(node.get('short') or node['name'])[:200], _GRAPH_MAX_LABEL)
            width = max(width, round(display_width(label) * 7.3) + 30)
        for nid in column:
            by_id[nid].update(x=x, y=round(y[nid], 1), w=width)
            placed.append(by_id[nid])
        x += width + _GRAPH_GAP
    return placed, links, x - _GRAPH_GAP, height, len(depth) - len(placed)


def _graph_edge_path(src: dict, dst: dict, shared: bool) -> str:
    """从左边方框的右侧连到右边方框的左侧。一对多用直角折线(像目录树);多对一用曲线,交叉时也分得清。"""
    x1, x2 = src['x'] + src['w'], dst['x']
    y1, y2 = src['y'] + _GRAPH_BOX / 2, dst['y'] + _GRAPH_BOX / 2
    if abs(y1 - y2) < 1:
        return f'M{x1} {y1}H{x2}'
    mid = (x1 + x2) / 2
    if shared:
        return f'M{x1} {y1}C{mid} {y1} {mid} {y2} {x2} {y2}'
    r = min(8.0, abs(y2 - y1) / 2)
    sign = 1 if y2 > y1 else -1
    return f'M{x1} {y1}H{mid - r}Q{mid} {y1} {mid} {y1 + sign * r}V{y2 - sign * r}Q{mid} {y2} {mid + r} {y2}H{x2}'


def _to_graph_html(prefix: str, data: Any) -> str:
    """关系图:独立的 HTML(静态 SVG,不依赖任何外部脚本)。"""
    report = _report_doc(prefix, data)
    nodes, links, unresolved = _graph_data(prefix, data)
    kinds: Counter = Counter()
    for n in nodes:
        if n['kind'] != 'root':
            kinds[n['kind']] += n.get('count', 1)
    nodes, links, width, height, dropped = _graph_layout(nodes, links)
    index = {n['id']: i for i, n in enumerate(nodes)}
    incoming = Counter(d for _, d in links)
    notes = []
    if dropped:
        notes.append(_Para(t('graph.dropped', n=dropped, limit=_GRAPH_MAX_ROWS), 'warn'))
    if unresolved:
        notes.append(_Para(t('graph.unresolved', n=unresolved)))
    if len(nodes) == 1:
        notes.append(_Para(t('graph.empty')))
    svg = [f'<svg width="{width + 2}" height="{height + 2}" viewBox="-1 -1 {width + 2} {height + 2}" role="img" '
           f'aria-label="{_html_escape(t("graph.title"))}">']
    for s, d in links:
        src, dst = nodes[index[s]], nodes[index[d]]
        svg.append(f'<path class="e" data-s="{index[s]}" data-t="{index[d]}" d="{_graph_edge_path(src, dst, incoming[d] > 1)}"/>')
    for i, n in enumerate(nodes):
        inner = (f'<title>{_html_escape(n["name"])}</title><rect width="{n["w"]}" height="{_GRAPH_BOX}" rx="4"/>'
                 f'<rect class="tab" width="5" height="{_GRAPH_BOX}"/>'
                 f'<text x="15" y="{_GRAPH_BOX / 2}">{_html_escape(n["label"])}</text>')
        if n['url']:
            inner = f'<a href="{_html_escape(n["url"])}" target="_blank" rel="noopener noreferrer">{inner}</a>'
        svg.append(f'<g class="n k-{n["kind"]}" data-i="{i}" transform="translate({n["x"]} {n["y"]})">{inner}</g>')
    svg.append('</svg>')
    legend = ''.join(f'<li class="k-{kind}"><i></i>{_html_escape(t(f"graph.kind.{kind}"))} <b>{n}</b></li>' for kind, n in kinds.items())
    search = (f'<label class="find" hidden>{_html_escape(t("graph.find"))}<input type="search" autocomplete="off" '
              f'spellcheck="false" placeholder="{_html_escape(t("graph.filter_hint"))}"><span role="status"></span></label>')
    body = '\n'.join([
        _html_head(report),
        f'<div class="bar">{search}<ul class="legend">{legend}</ul></div>' if len(nodes) > 1 else '',
        '<div class="sheet">', *map(_html_block, notes), *svg, '</div>', _html_footer()])
    return _html_page(f"{t('graph.title')} — {report.subject}", body, _REPORT_CSS + _GRAPH_CSS, _GRAPH_JS)


def _pad(text: str, width: int) -> str:
    """补空格到指定显示宽度(中文字符占两格)。"""
    return text + ' ' * max(0, width - display_width(text))


_TXT_WIDTH = 100


def _txt_wrap(text: str, indent: str = '', width: int = _TXT_WIDTH) -> list[str]:
    """折行并缩进:后续行与第一行对齐。网址、主机名不会被拆开。"""
    return [indent + line for line in _wrap_words(text, max(20, width - display_width(indent)))]


def _txt_table(block: _TableBlock) -> list[str]:
    """表格 → 按显示宽度对齐的几列。block.under 里的列(IP、CNAME)太宽,另起一行缩进写在下面。"""
    main = [i for i in range(len(block.cols)) if i not in block.under]
    rows = [[re.sub(r'\s+', ' ', c.text) for c in row] for row in block.rows]
    # 每列按最宽的一格对齐,个别特别长的不撑开整列;最后一列不补空格
    widths = [min(48, max(display_width(r[i]) for r in [list(map(str, block.cols)), *rows])) for i in main]

    def _line(cells: list) -> str:
        return ('  ' + '  '.join([_pad(c, w) for c, w in zip(cells[:-1], widths)] + cells[-1:])).rstrip()

    lines = []
    # 「平台 + 网址」这种两列表一看就懂,不写表头
    if not (len(main) == 2 and all(row[main[1]].href for row in block.rows)):
        lines += [_line([str(block.cols[i]) for i in main]), '  ' + '-' * min(_TXT_WIDTH - 2, sum(widths) + 2 * len(widths) - 2)]
    label_width = max((display_width(str(block.cols[i])) for i in block.under), default=0)
    for row in rows:
        lines.append(_line([row[i] for i in main]))
        for i in block.under:
            if row[i]:
                head = f'      {_pad(str(block.cols[i]), label_width)}  '
                first, *rest = _txt_wrap(row[i], ' ' * display_width(head))
                lines += [head + first.lstrip(), *rest]
    return lines


def _txt_names(names: list[str], line_width: int = _TXT_WIDTH) -> list[str]:
    """一长串名字 → 像 ls 那样排成几列(先竖着往下读)。"""
    if not names:
        return []
    width = max(map(display_width, names)) + 2
    columns = max(1, (line_width - 2) // width) if len(names) > 12 else 1
    height = -(-len(names) // columns)
    return [('  ' + ''.join(_pad(n, width) for n in names[i::height])).rstrip() for i in range(height)]


def _txt_render_blocks(blocks: list) -> list[str]:
    """内容块 → 纯文本行。_Facts 不输出:它的内容在下面的字段表里都有。"""
    lines: list[str] = []
    for previous, block in zip([None, *blocks], blocks):
        part: list[str] = []
        if isinstance(block, _Heading):
            note = f' ({block.note})' if block.note else ''
            part = [f'── {block.text}{note} ──' if block.level <= 3 else f'  [ {block.text}{note} ]']
        elif isinstance(block, _Para):
            part = _txt_wrap({'warn': '⚠ ', 'error': '✗ '}.get(block.kind, '') + block.text)
        elif isinstance(block, _Lifeline):
            part = [_life_text(block)] if _life_text(block) else []
        elif isinstance(block, _ListBlock):
            part = _txt_names([c.text for c in block.items])
        elif isinstance(block, _TableBlock) and block.kv:
            width = max((display_width(row[0].text) for row in block.rows), default=0)
            for label, value in block.rows:
                head = f'  {_pad(label.text, width)}: '
                first, *rest = _txt_wrap(re.sub(r'\s+', ' ', value.text), ' ' * display_width(head))
                part += [(head + first.lstrip()).rstrip(), *rest]
        elif isinstance(block, _TableBlock):
            part = _txt_table(block) if block.rows else [f"  ({t('investigate.no_data')})"]
        # 标题前空一行;正文和表格之间空一行;标题紧挨着它下面的内容,连续几段说明也挨在一起
        if part and lines and (isinstance(block, _Heading) or not isinstance(previous, _Heading)
                               and not (isinstance(block, _Para) and isinstance(previous, _Para))):
            lines.append('')
        lines += part
    return lines


def _to_txt(prefix: str, data: Any) -> str:
    """纯文本报告(没有颜色、没有 Markdown),适合贴进工单 / issue / 邮件。"""
    report = _report_doc(prefix, data)
    title = f'{report.kind}: {report.subject}'
    lines = [title, '=' * min(_TXT_WIDTH, display_width(title)), *([report.summary] if report.summary else [])]
    body = _txt_render_blocks(report.blocks)
    return '\n'.join([*lines, '', *body, '', '-' * 40, _made_by()]) + '\n'


def _csv_username_rows(username: str, result: dict) -> list[list]:
    """一个用户名的扫描结果:命中的在前,没有回答的知名平台在后。"""
    label = t('username.reason_found')
    rows = [[username, t(f'cat.{cat}'), name, url, label]
            for cat, _, hits in _hits_by_category(result) for name, url in hits.items()]
    category = {p.name: p.category for p in _CURATED_PLATFORMS}
    return rows + [[username, t(f'cat.{category[name]}'), name, url, t(f'username.reason_{status}')]
                   for name, url, status in _unanswered_platforms(result)]


def _csv_long_rows(blocks: list) -> list[list]:
    """内容块 → [章节, 条目, 字段, 值]。不是一张整齐表格的结果(WHOIS、综合调查)都这样铺开,在表格软件里能直接筛选。"""
    rows: list[list] = []
    section = sub = ''
    for block in blocks:
        where = f'{section} / {sub}' if sub else section
        if isinstance(block, _Heading):
            section, sub = (block.text, '') if block.level <= 3 else (section, block.text)
        elif isinstance(block, _Para):
            rows.append([where, '', t('report.error' if block.kind == 'error' else 'report.note'),
                         block.text.replace('\u00a0', ' ')])
        elif isinstance(block, _ListBlock):
            rows += [[where, c.text, '', ''] for c in block.items]
        elif isinstance(block, _TableBlock) and block.kv:
            rows += [[where, '', label.text, value.text] for label, value in block.rows]
        elif isinstance(block, _TableBlock):
            for row in block.rows:
                cells = [(col, c.text) for col, c in zip(block.cols[1:], row[1:]) if c.text]
                rows += [[where, row[0].text, col, text] for col, text in cells] or [[where, row[0].text, '', '']]
    return rows


def _csv_rows(prefix: str, data: Any) -> list[list]:
    """CSV 的全部行,第一行是表头。一条记录一行;凑不成整齐表格的结果按「章节 / 条目 / 字段 / 值」铺开。"""
    cmd, _, query = prefix.partition('_')
    yes_no = {True: t('report.yes'), False: t('report.no')}
    if isinstance(data, dict) and '_error' not in data:
        if cmd == 'username' or (cmd == 'permute' and _is_permute_scan(data)):
            header = [t('report.username'), t('report.category'), t('report.platform'), t('report.url'), t('report.status')]
            if cmd == 'permute':
                rows: list[list] = []
                for name, scan in data.items():
                    rows += ([[name, '', '', '', str(scan['_error'])]] if '_error' in scan else _csv_username_rows(name, scan))
                return [header, *rows]
            rows = _csv_username_rows(str(data.get('_username') or query), data)
            recursive = data.get('_recursive')
            for level in _dict_items(recursive.get('levels') if isinstance(recursive, dict) else None):
                if level.get('depth') and 'error' not in level:
                    rows += _csv_username_rows(level.get('username', ''), level.get('platforms') or {})
            return [header, *rows]
        if cmd == 'permute' and _is_permute_only(data):
            return [[t('report.username')], *([v] for v in data['permutations'])]
        if cmd == 'mx' and ('records' in data or _is_batch(cmd, data)):
            batch = {str(data.get('domain', query)): data} if 'records' in data else data
            rows = [[t('field.domain'), t('report.mail_server'), t('report.priority'), t('field.mail_provider'), t('report.error')]]
            for name, res in batch.items():
                rows += ([[name, '', '', '', res['_error']]] if '_error' in res else
                         [[name, r.get('exchange', ''), r.get('preference', ''), res.get('provider') or '', '']
                          for r in _dict_items(res.get('records'))])
            return rows
        if _is_batch(cmd, data):                       # 批量 WHOIS:一个域名一行,列是查到过的字段
            table = [{t('field.domain'): name, **({t('report.error'): res['_error']} if '_error' in res else {}),
                      **{label: '; '.join(v) if isinstance(v, list) else v for label, v in _whois_rows(
                          res, tuple(k for k, _, _ in _WHOIS_FIELDS if k != 'domain')) if v}} for name, res in data.items()]
            order = [t('field.domain'), *(t(label) for key, label, _ in _WHOIS_FIELDS if key != 'domain'), t('report.error')]
            header = [col for col in order if any(col in row for row in table)]
            return [header, *([row.get(col, '') for col in header] for row in table)]
        if cmd == 'domain-emails' and 'emails' in data:
            return [[t('demails.col_address'), t('demails.col_sources'), t('demails.col_page'), t('demails.col_verified')],
                    *([e.get('address', ''), ', '.join(map(_source_name, e.get('sources') or [])), e.get('page') or '',
                       yes_no.get(bool(e['verified']), '') if e.get('verified') is not None else ''] for e in _dict_items(data['emails']))]
        if cmd == 'subdomain' and 'subdomains' in data:
            subs = sorted(_dict_items(data['subdomains']), key=lambda s: not s.get('alive'))
            return [[t('subdomain.col_host'), t('subdomain.col_alive'), 'IPv4', 'IPv6', t('subdomain.col_cname'),
                     t('subdomain.col_status'), t('subdomain.col_title')],
                    *([s.get('host', ''), yes_no[bool(s.get('alive'))], ', '.join(s.get('a') or []), ', '.join(s.get('aaaa') or []),
                       s.get('cname') or '', '' if s.get('http_status') is None else s['http_status'], s.get('title') or '']
                      for s in subs)]
    blocks = _report_doc(prefix, data).blocks
    if len(blocks) == 1 and isinstance(blocks[0], _TableBlock) and not blocks[0].kv:      # 查询历史:本来就是一张表
        return [blocks[0].cols, *([c.text for c in row] for row in blocks[0].rows)]
    rows = _csv_long_rows(blocks)
    header = [t('report.section'), t('report.item'), t('report.field'), t('report.value')]
    keep = [i for i in range(4) if i > 1 or any(row[i] for row in rows)]                   # 全空的列不写
    return [[header[i] for i in keep], *([row[i] for i in keep] for row in rows)]


def _to_csv(prefix: str, data: Any) -> str:
    """CSV 报告:给表格软件看的,表头和内容都跟随界面语言;要给脚本用请导出 JSON。
    每一格都过 _csv_safe,防止对方可控的内容被表格软件当成公式执行。"""
    buf = _io.StringIO()
    writer = _csv.writer(buf, lineterminator='\n', quoting=_csv.QUOTE_MINIMAL)
    writer.writerows([_csv_safe(cell) for cell in row] for row in _csv_rows(prefix, data))
    return buf.getvalue()


def _to_xmind(prefix: str, data: Any, out_path: str) -> Optional[str]:
    """XMind 8 文件(zip 含 content.xml + meta.xml + manifest.xml),纯标准库实现。
    无新依赖;XMind 8 可直接打开。返回错误字符串(成功时返回 None)。
    v1.4.2:加 marker-refs(XMind 内置图标)让节点视觉分级清晰 + emoji prefix。"""
    try:
        cmd = prefix.partition('_')[0]
        # 单元格的性质 → 节点图标:打开导图就能看出哪些正常、哪些有问题
        status_marks = {'ok': 'task-done', 'redir': 'task-3quar', 'warn': 'flag-orange', 'err': 'flag-red'}

        def _topic(title: str, children: Optional[list] = None,
                   href: Optional[str] = None,
                   markers: Optional[list] = None) -> str:
            """生成 XMind topic XML。markers 是 XMind 内置 marker ID 列表
            (如 'task-done' / 'flag-red' / 'symbol-warning' 等),
            会渲染为节点旁的彩色图标。"""
            tid = _uuid.uuid4().hex
            href_attr = f' xlink:href="{_html_escape(href)}"' if href else ''
            inner = f'<title>{_html_escape(title)}</title>'
            if markers:
                refs = ''.join(f'<marker-ref marker-id="{_html_escape(m)}"/>'
                               for m in markers)
                inner += f'<marker-refs>{refs}</marker-refs>'
            if children:
                kids = ''.join(children)
                inner += f'<children><topics type="attached">{kids}</topics></children>'
            return f'<topic id="{tid}"{href_attr}>{inner}</topic>'

        def _block_topics(blocks: list) -> list[str]:
            """内容块 → 节点。标题下面的内容收成它的子节点。_Facts 不输出(字段表里都有)。"""
            topics: list[str] = []
            i = 0
            while i < len(blocks):
                block = blocks[i]
                i += 1
                if isinstance(block, _Heading):
                    end = next((j for j in range(i, len(blocks)) if isinstance(blocks[j], _Heading)
                                and blocks[j].level <= block.level), len(blocks))
                    note = f' ({block.note})' if block.note else ''
                    topics.append(_topic(block.text + note, _block_topics(blocks[i:end]), markers=['flag-blue']))
                    i = end
                elif isinstance(block, _Para):
                    topics.append(_topic(block.text.replace('\u00a0', ' '), markers=['flag-red' if block.kind == 'error' else
                                                              'symbol-warning' if block.kind == 'warn' else 'symbol-info']))
                elif isinstance(block, _Lifeline):
                    topics += [_topic(_life_text(block), markers=['symbol-info'])] if _life_text(block) else []
                elif isinstance(block, _ListBlock):
                    topics += [_topic(c.text) for c in block.items]
                elif isinstance(block, _TableBlock) and block.kv:
                    topics += [_topic(f'{label.text}: {value.text}', href=_safe_href(value.text)) for label, value in block.rows]
                elif isinstance(block, _TableBlock):
                    for row in block.rows:
                        # 第一列是节点名;整格都是网址的列变成节点的链接,其余各列是子节点
                        link = row[0].href or next((c.text for c in row[1:] if c.href and c.href == c.text), '')
                        kids = [_topic(f'{col}: {c.text}') for col, c in zip(block.cols[1:], row[1:]) if c.text and c.text != link]
                        mark = next((status_marks[c.kind] for c in row if c.kind in status_marks), '')
                        topics.append(_topic(row[0].text, kids, href=_safe_href(link), markers=[mark] if mark else None))
            return topics

        report = _report_doc(prefix, data)
        sub_topics = [*([_topic(report.summary, markers=['symbol-info'])] if report.summary else []),
                      *_block_topics(report.blocks), _topic(_made_by())]

        root_id = _uuid.uuid4().hex
        kids_xml = ''.join(sub_topics)
        children_xml = (f'<children><topics type="attached">{kids_xml}</topics></children>'
                       if sub_topics else '')

        # v1.4.2:每个 cmd 类型有独立 emoji,让 root 节点视觉识别度高
        _XMIND_CMD_EMOJI = {
            'ip': '🌐', 'myip': '📡', 'phone': '📱', 'username': '👤',
            'permute': '🧬', 'whois': '🔍', 'mx': '📧', 'email': '✉️',
            'subdomain': '🌐', 'domain-emails': '📧', 'history': '🕐',
            'investigate': '🕵', 'diff': '🔀',
        }
        emoji = _XMIND_CMD_EMOJI.get(cmd, '🔎')
        root_title = f'{emoji} {report.kind}: {report.subject}'
        # 根节点也加 marker(star-red 强调)
        root_markers_xml = '<marker-refs><marker-ref marker-id="star-red"/></marker-refs>'
        sheet_title = f'{report.kind} — {report.subject}'

        content_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n'
            '<xmap-content xmlns="urn:xmind:xmap:xmlns:content:2.0" '
            'xmlns:xlink="http://www.w3.org/1999/xlink" '
            f'version="2.0" timestamp="{int(time.time() * 1000)}">'
            '<sheet id="sheet1">'
            f'<title>{_html_escape(sheet_title)}</title>'
            f'<topic id="{root_id}">'
            f'<title>{_html_escape(root_title)}</title>'
            f'{root_markers_xml}'
            f'{children_xml}'
            '</topic>'
            '</sheet>'
            '</xmap-content>'
        )
        manifest_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n'
            '<manifest xmlns="urn:xmind:xmap:xmlns:manifest:1.0">'
            '<file-entry full-path="content.xml" media-type="text/xml"/>'
            '<file-entry full-path="META-INF/manifest.xml" media-type="text/xml"/>'
            '</manifest>'
        )
        meta_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n'
            '<meta xmlns="urn:xmind:xmap:xmlns:meta:2.0">'
            '<Creator><Name>SpyEyes</Name></Creator>'
            '</meta>'
        )

        with _zipfile.ZipFile(out_path, 'w', _zipfile.ZIP_DEFLATED) as zf:
            # v1.2.1 P2-11：XMind 8 spec 推荐 mimetype 作为第一个 zip 条目（uncompressed），
            # 类似 EPUB；提升与不同 XMind 版本的兼容性
            mimetype_info = _zipfile.ZipInfo('mimetype')
            mimetype_info.compress_type = _zipfile.ZIP_STORED
            zf.writestr(mimetype_info, 'application/vnd.xmind.workbook')
            zf.writestr('content.xml', content_xml)
            zf.writestr('meta.xml', meta_xml)
            zf.writestr('META-INF/manifest.xml', manifest_xml)
        return None
    except Exception as e:
        return f'XMind generation failed: {e}'


# pip / pipx / brew / uv / conda 等安装方式都会把包放在含 site-packages/dist-packages 的路径下;
# editable install (pip install -e .) 不会(__file__ 直接指向源码),所以源码运行能正确识别
_PACKAGED_INSTALL_MARKERS = ('site-packages', 'dist-packages')


def _is_packaged_install() -> bool:
    """判断当前是否为打包安装(pip/pipx/brew/conda 等),还是从源码直接运行。"""
    pkg_dir = os.path.dirname(os.path.realpath(__file__))
    return any(marker in pkg_dir for marker in _PACKAGED_INSTALL_MARKERS)


def _detect_install_mode() -> str:
    """识别 SpyEyes 是怎么装的,返回 'source' / 'packaged-pip' / 'packaged-pipx'。

    'source':        git clone + pip install -e .  → 不自动跑升级,只显示命令
    'packaged-pip':  pip install git+URL           → subprocess 跑 pip install --upgrade
    'packaged-pipx': pipx install git+URL          → subprocess 跑 pipx upgrade spyeyes

    pipx 装的包,__file__ 路径含 `pipx/venvs` (POSIX) 或 `pipx\\venvs` (Windows)。
    """
    if not _is_packaged_install():
        return 'source'
    real = os.path.realpath(__file__)
    # 跨平台:同时查正反斜杠两种分隔
    if 'pipx' + os.sep + 'venvs' in real or 'pipx/venvs' in real or 'pipx\\venvs' in real:
        return 'packaged-pipx'
    return 'packaged-pip'


def _externally_managed_at(stdlib_dir: Optional[str], in_venv: bool) -> bool:
    """PEP 668 判定的纯逻辑部分(便于测试):venv 里永远不是;否则看 stdlib 目录下
    有没有 EXTERNALLY-MANAGED 标记文件(Homebrew / Debian / Ubuntu 的系统 Python 都带)。"""
    if in_venv or not stdlib_dir:
        return False
    return os.path.isfile(os.path.join(stdlib_dir, 'EXTERNALLY-MANAGED'))


def _is_externally_managed() -> bool:
    """当前解释器是否为 PEP 668「外部管理环境」—— 是的话 pip 默认拒绝安装 / 升级任何包。"""
    try:
        stdlib_dir = sysconfig.get_path('stdlib')
    except KeyError:
        return False
    return _externally_managed_at(stdlib_dir, sys.prefix != sys.base_prefix)


def _is_user_site_install() -> bool:
    """SpyEyes 是否装在用户目录(`pip install --user`)。是的话升级也必须带 --user:
    否则新版装进系统 site-packages,而用户目录里的旧副本在 sys.path 中排得更靠前,继续生效。"""
    try:
        user_site = site.getusersitepackages()
    except (AttributeError, OSError):
        return False
    if not user_site:
        return False
    return os.path.realpath(__file__).startswith(os.path.realpath(user_site) + os.sep)


_UPGRADE_GIT_URL = 'git+https://github.com/Akxan/SpyEyes.git'
# release tag 白名单:v1.2.3 / 1.2.3 / v1.2.3-rc1 —— tag 来自网络,拼进 pip 参数前先校验
_RELEASE_TAG_RE = re.compile(r'^[vV]?\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.]+)?$')


def _build_upgrade_command(mode: str, tag: Optional[str] = None, *,
                           break_system: bool = False, user: bool = False) -> Optional[list[str]]:
    """按 mode 返回 subprocess 命令列表,源码模式返回 None。

    使用 sys.executable -m pip 而非 'pip',避 PATH 缺失 (Windows 上 pip.exe 可能不在 PATH)。
    使用 list 形式 (非 shell 字符串) 避跨平台 shell quoting 差异。
    tag:pip 模式下钉到该 release tag(`git+URL@v1.8.3`),装的正是提示里宣布的版本;
    不传 / 格式不合法时退回 main 分支 HEAD(旧行为)。
    break_system:追加 --break-system-packages(PEP 668 环境,须用户明确同意后才传)。
    user:追加 --user(SpyEyes 装在用户目录时)。
    """
    if mode == 'source':
        return None
    if mode == 'packaged-pipx':
        return ['pipx', 'upgrade', 'spyeyes']
    if mode == 'packaged-pip':
        url = _UPGRADE_GIT_URL
        if tag and _RELEASE_TAG_RE.match(tag):
            url = f'{url}@{tag}'
        # --no-input (pip 21.1+, Python 3.10+ 自带兼容) 防止 pip 边界场景下
        # prompt 用户导致 subprocess 在我们父进程里 hang。
        cmd = [sys.executable, '-m', 'pip', 'install', '--upgrade', '--no-input']
        if user:
            cmd.append('--user')
        if break_system:
            cmd.append('--break-system-packages')
        cmd.append(url)
        return cmd
    return None


def _prompt_yes_no(question: str, default_yes: bool = True) -> bool:
    """TTY 安全的 Y/N prompt。

    非 TTY 直接返回 default_yes(管道、cron 等场景不交互)。
    TTY 上 'y'/'yes' → True,'n'/'no' → False,**空或其他不识别输入 → default_yes**。
    EOFError (stdin 关闭) → default_yes。
    Ctrl-C 透传给上层 (run_upgrade 会捕获)。
    """
    if not sys.stdin.isatty():
        return default_yes
    try:
        answer = input(question + ' ').strip().lower()
    except EOFError:
        return default_yes
    if answer in ('y', 'yes'):
        return True
    if answer in ('n', 'no'):
        return False
    return default_yes  # 空输入或不识别 → 用 default


def run_upgrade(yes: bool = False, check_only: bool = False,
                break_system_packages: bool = False) -> int:
    """v1.8.2 一键升级主流程。

    break_system_packages:PEP 668 环境(Homebrew / 系统 Python)下允许带
    --break-system-packages 原地升级(CLI `--break-system-packages`)。不传时在 TTY 里
    单独问一次 [y/N](默认否),非 TTY 直接给出替代方案并返回 2。

    流程:
      1. 强刷 update cache (绕过 24h)
      2. 拿 _get_cached_update_info(),无新版 → 显示 '✓ Already on latest' return 0
      3. 显示当前/最新版本对比 + release notes URL
      4. check_only → return 0 (不 prompt 不 subprocess)
      5. mode = _detect_install_mode()
         - source → 显示 git pull 命令 → return 0 (不 subprocess)
         - packaged-pipx 但找不到 pipx → 降级显示 pip 命令 → return 1
      6. 非 yes 且非 TTY → return 2 (no_tty 错误)
      7. 非 yes 但 TTY → prompt Y/N,N → 显示 'Cancelled' return 0
      8. subprocess.run 跑命令 (流式输出走子进程的 stdout/stderr 继承)
      9. 成功 → 显示 '✓ Upgraded. Please re-run.' return 0
         失败 → 显示 '✗ Upgrade failed. Manual: ...' return 子进程 exit code

    Return code 约定:
      0  成功 / 已是最新 / 用户取消 / check-only / 源码模式
      1  网络错 / pipx 找不到
      2  非 TTY 缺 --yes / PEP 668 环境非 TTY 且未给 --break-system-packages
      130 Ctrl-C
      其他 透传 subprocess exit code
    """
    print(f" {Color.Cy}{t('upgrade.checking')}{Color.Reset}")
    # v1.8.2: force=True 绕过 SPYEYES_NO_UPDATE_CHECK env var
    # (用户 explicit consent 要 upgrade,env 不应静默抑制)
    try:
        fetched_ok = refresh_update_cache_sync(force=True)
    except Exception:
        fetched_ok = False
    if not fetched_ok:
        # 网络错 / GitHub 502 / API 限速 — 显示明确错误而非误导性"已是最新"
        print(f" {Color.Re}{t('upgrade.network_error')}{Color.Reset}")
        return 1

    info = _get_cached_update_info(force=True)
    if not info:
        print(f" {Color.Gr}{t('upgrade.already_latest', current=__version__)}{Color.Reset}")
        return 0

    latest = info['latest']
    current = info['current']
    url = info.get('url', '')

    print(f" {Color.Wh}{t('upgrade.found_new', current=current, latest=latest)}{Color.Reset}")
    if url:
        print(f" {Color.Cy}{t('upgrade.release_notes', url=url)}{Color.Reset}")

    if check_only:
        return 0

    mode = _detect_install_mode()
    if mode == 'source':
        print(f" {Color.Ye}{t('upgrade.source_install_hint')}{Color.Reset}")
        return 0

    if mode == 'packaged-pip':
        break_system = False
        if _is_externally_managed():
            # PEP 668:Homebrew / Debian 等系统 Python 拒绝 pip 安装。SpyEyes 能装在这里,
            # 说明当初就绕过了保护;原地升级必须同样带 --break-system-packages,
            # 否则 pip 直接报 externally-managed-environment(v1.8.2 用户实际踩到的坑)。
            # 绕过保护是有风险的动作 → 必须显式同意:CLI flag,或 TTY 下单独的 [y/N](默认否)。
            print(f" {Color.Ye}{t('upgrade.pep668_detected')}{Color.Reset}")
            if not break_system_packages:
                options = t('upgrade.pep668_options', py=sys.executable)
                if not sys.stdin.isatty():
                    print(f" {Color.Wh}{options}{Color.Reset}")
                    return 2
                try:
                    agreed = _prompt_yes_no(t('upgrade.pep668_confirm'), default_yes=False)
                except KeyboardInterrupt:
                    print(f"\n {Color.Wh}{t('upgrade.cancelled')}{Color.Reset}")
                    return 130
                if not agreed:
                    print(f" {Color.Wh}{options}{Color.Reset}")
                    return 0
                yes = True  # 已就这个更具体的风险单独确认过,不再追问通用的 [Y/n]
            break_system = True
        cmd = _build_upgrade_command(mode, latest, break_system=break_system,
                                     user=_is_user_site_install())
    else:
        cmd = _build_upgrade_command(mode, latest)
    if mode == 'packaged-pipx':
        # v1.8.2: 用绝对路径调 pipx (Windows 上 subprocess + 无扩展名相对命令的
        # PATH 解析有 edge case; 绝对路径 robust)。同时 which 还能检测 pipx 缺失。
        pipx_path = shutil.which('pipx')
        if pipx_path is None:
            pip_cmd = _build_upgrade_command('packaged-pip', latest) or []
            pip_str = ' '.join(pip_cmd)
            print(f" {Color.Re}{t('upgrade.pipx_missing', pip_cmd=pip_str)}{Color.Reset}")
            return 1
        if cmd is not None:
            cmd[0] = pipx_path

    if cmd is None:
        return 1

    if not yes:
        if not sys.stdin.isatty():
            print(f" {Color.Re}{t('upgrade.no_tty')}{Color.Reset}")
            return 2
        try:
            if not _prompt_yes_no(t('upgrade.confirm'), default_yes=True):
                print(f" {Color.Wh}{t('upgrade.cancelled')}{Color.Reset}")
                return 0
        except KeyboardInterrupt:
            print(f"\n {Color.Wh}{t('upgrade.cancelled')}{Color.Reset}")
            return 130

    cmd_str = ' '.join(cmd)
    print(f"\n {Color.Cy}{t('upgrade.running_cmd', cmd=cmd_str)}{Color.Reset}\n")
    try:
        completed = subprocess.run(cmd)  # 流式继承当前进程 stdout/stderr
    except (OSError, FileNotFoundError) as e:
        print(f" {Color.Re}{t('upgrade.failed', code=str(e), cmd=cmd_str)}{Color.Reset}")
        return 1

    if completed.returncode == 0:
        print(f"\n {Color.Gr}{t('upgrade.success', latest=latest)}{Color.Reset}")
        # v1.8.2 fix: subprocess 真跑了 + 成功 → 必须立即 sys.exit(0)。
        # 否则当 caller 是菜单 [12] 入口时,handle_choice 返回 → menu_loop 继续 →
        # 但当前 Python 进程已 import 了**旧版** spyeyes 模块,新装的 .py 不会被
        # 重新加载,用户后续菜单操作走的全是旧代码。让此函数自己 exit,所有
        # 调用方 (menu_loop / handle_choice / CLI dispatch) 行为一致。
        sys.exit(0)
    else:
        print(f"\n {Color.Re}{t('upgrade.failed', code=completed.returncode, cmd=cmd_str)}{Color.Reset}")
        return completed.returncode


def _default_report_dir() -> str:
    """智能默认报告目录,按安装方式自适应。

    优先级:
    1. SPYEYES_REPORTS_DIR — 用户显式覆盖(服务器场景常用 /var/log/spyeyes 等)
    2. 源码运行(git clone / pip install -e .) → <项目根>/Downloads/
       用户能在仓库根目录直接看到报告,所见即所得
    3. 打包安装(pip/pipx/brew/conda) → ~/Downloads/spyeyes/
       绝不写入 site-packages(权限/污染问题),用户惯用的 Downloads 下建子文件夹
    4. 兜底: <cwd>/Downloads/, 最后 cwd

    历史:
    - v1.2.0: ~/Downloads(Linux 服务器无桌面常无此目录)
    - v1.6.4: <cwd>/Downloads/(所见即所得,但 spyeyes 被加到 PATH 后用户在 / 下跑会污染根目录)
    - v1.8.0: 智能路由 — 源码用户回归项目目录,打包用户回归 ~/Downloads/spyeyes/

    不缓存:每次重新计算,支持交互菜单内 cd 切换的场景。"""
    custom = (os.environ.get('SPYEYES_REPORTS_DIR') or '').strip()
    if custom:
        try:
            os.makedirs(custom, exist_ok=True)
            return custom
        except OSError:
            pass

    if _is_packaged_install():
        # 打包安装:绝不写 site-packages,落到用户 home 的 Downloads/spyeyes/
        target = os.path.join(os.path.expanduser('~'), 'Downloads', 'spyeyes')
    else:
        # 源码运行:落到项目根 (spyeyes/__init__.py 上一层) 的 Downloads/
        project_root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        target = os.path.join(project_root, 'Downloads')

    try:
        os.makedirs(target, exist_ok=True)
        return target
    except OSError:
        # 目标不可写(权限/只读 FS),退到 cwd/Downloads/
        fallback = os.path.join(os.getcwd(), 'Downloads')
        try:
            os.makedirs(fallback, exist_ok=True)
            return fallback
        except OSError:
            return os.getcwd()


def _menu_startup_upgrade_prompt() -> None:
    """菜单启动时检测缓存的新版本,有则 prompt Y/N。仅 TTY 触发。"""
    if not sys.stdin.isatty():
        return
    info = _get_cached_update_info()
    if not info:
        return
    msg = t('upgrade.prompt_menu_start',
            latest=info['latest'], current=info['current'])
    try:
        if not _prompt_yes_no(f"\n {Color.Ye}{msg}{Color.Reset}", default_yes=True):
            return  # 选 N → 继续菜单(下次启动仍会提示)
        # 升级成功时 run_upgrade 自己 sys.exit(0)(旧模块已加载,必须重启)。
        # 能走到下一行说明没升成:源码安装只给 git pull 提示 / 网络错 / pipx 缺失 / 子进程失败。
        # 之前这里无条件 sys.exit(rc) —— 用户选 Y 却被直接踢出菜单,什么也没升级。
        # 现在停一下让用户看清提示,再进主菜单(菜单首屏会 clear_screen)。
        run_upgrade(yes=True)
        input(f"\n{Color.Wh}[ {Color.Gr}+ {Color.Wh}] {Color.Gr}{t('prompt.press_enter')}{Color.Reset}")
    except EOFError:
        return
    except KeyboardInterrupt:
        sys.exit(130)


def menu_loop(save_dir: Optional[str] = None) -> None:
    # v1.8.2: 启动时如有缓存的新版 + TTY → prompt Y/N 升级。选 N 跳过本次。
    _menu_startup_upgrade_prompt()
    while True:
        clear_screen()
        show_menu()
        try:
            raw = input(f"\n {Color.Wh}[ + ] {Color.Gr}{t('prompt.select_option')}{Color.Wh}").strip()
            choice = int(raw)
        except ValueError:
            print(f"\n {Color.Re}{t('prompt.input_number')}{Color.Reset}")
            time.sleep(1)
            continue
        except (EOFError, KeyboardInterrupt):
            # stdin 关闭（管道末尾、Ctrl+D）→ 正常退出而非 traceback
            print()
            return
        try:
            handle_choice(choice, save_dir=save_dir)
        except ValueError as e:
            print(f"\n {Color.Re}{e}{Color.Reset}")
            time.sleep(1)
            continue
        except KeyboardInterrupt:
            print(f"\n {Color.Re}{t('prompt.interrupted')}{Color.Reset}")
            continue
        except EOFError:
            print()
            return
        if choice != 0:
            try:
                input(f"\n{Color.Wh}[ {Color.Gr}+ {Color.Wh}] {Color.Gr}{t('prompt.press_enter')}{Color.Reset}")
            except (EOFError, KeyboardInterrupt):
                return


# ====================================================================
# CLI
# ====================================================================
def _int_range(lo: int, hi: int):
    """argparse 校验器工厂：仅接受 lo..hi 的整数。"""
    def _check(value: str) -> int:
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(f"expected integer, got {value!r}")
        if n < lo:
            raise argparse.ArgumentTypeError(f"must be >= {lo}, got {n}")
        if n > hi:
            raise argparse.ArgumentTypeError(f"must be <= {hi} (avoid system overload), got {n}")
        return n
    return _check


# 并发线程数 / 历史条数等:1..200
_positive_int = _int_range(1, 200)
# domain-emails --max-pages:默认 200,交互菜单「深度」档是 500 →
# 上限不能沿用 200(之前 CLI `--max-pages 500` 直接被 argparse 拒绝,与菜单/文档矛盾)
_max_pages_int = _int_range(1, DOMAIN_EMAIL_MAX_PAGES_LIMIT)
_max_hosts_int = _int_range(1, SUBDOMAIN_MAX_HOSTS_LIMIT)


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--json', action='store_const', const=True,
                        default=argparse.SUPPRESS, help='JSON output / 输出原始 JSON')
    common.add_argument('--save', metavar='DIR',
                        default=argparse.SUPPRESS, help='Save results to DIR / 保存到指定目录')
    common.add_argument('--no-color', action='store_const', const=True,
                        default=argparse.SUPPRESS, help='Disable color / 禁用颜色')
    common.add_argument('--lang', choices=['zh', 'en'],
                        default=argparse.SUPPRESS, help='UI language: zh or en / 界面语言')
    common.add_argument('--no-update-check', action='store_const', const=True,
                        default=argparse.SUPPRESS,
                        help='Skip GitHub update check / 跳过 GitHub 版本检查')
    common.add_argument('--version', action='version',
                        version=f'%(prog)s {__version__}')

    parser = argparse.ArgumentParser(
        prog='spyeyes',
        parents=[common],
        description=f'SpyEyes {__version__} —— OSINT toolkit (bilingual: zh/en)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples / 示例 (after `pip install .` use `spyeyes ...` directly):
  spyeyes                                         # Interactive menu / 交互菜单
  spyeyes --lang en ip 8.8.8.8                    # Force English UI / 强制英文界面
  spyeyes myip --json                             # Public IP as JSON
  spyeyes phone +12025550100                      # Phone parse (offline)
  spyeyes user torvalds                           # Username scan (2795 platforms, 150 workers)
  spyeyes user torvalds --quick --recursive       # 700 best-known sites + recursive follow-up
  spyeyes permute "John Doe" --scan --quick       # Username variations + scan each
  spyeyes whois example.com example.org           # WHOIS (batch)
  spyeyes mx gmail.com                            # MX records
  spyeyes email a@b.com                           # Email syntax + MX check
  spyeyes subdomain example.com --alive-only      # Subdomain enum (6 passive sources + DNS + HTTP)
  spyeyes subdomain --batch domains.txt --batch-save-dir reports/
  spyeyes diff monday.json friday.json            # Compare two subdomain scans
  spyeyes domain-emails example.com --guess "John Doe"   # Email harvest (6 free sources + crawl)
  spyeyes investigate example.com --save dossier.html    # One-shot multi-source dossier
  spyeyes history --search torvalds               # Query history
  spyeyes upgrade --check                         # Check for a newer release
  spyeyes user torvalds --save out/               # Save to dir (auto JSON, timestamped)
  spyeyes user torvalds --save r.html             # Report format by extension:
                                                  #   .json .md .html .pdf .txt .csv .xmind .graph.html
""",
    )

    sub = parser.add_subparsers(dest='command')

    sp = sub.add_parser('ip', parents=[common], help='IP lookup / IP 查询')
    sp.add_argument('target', help='IPv4 / IPv6 address')

    sp = sub.add_parser('myip', parents=[common], help='Show your public IP, and the real one behind a proxy / 本机 IP(开代理时同时显示真实 IP)')
    sp.add_argument('--no-direct', action='store_true', dest='no_direct',
                    help='Do not look up the real IP outside the proxy / 不绕过代理查询真实 IP')

    sp = sub.add_parser('phone', parents=[common], help='Parse phone number / 电话号码解析')
    sp.add_argument('number')
    sp.add_argument('--region', default='CN', help='Default region (default: CN)')

    sp = sub.add_parser('user', parents=[common], help='Scan username / 用户名扫描')
    sp.add_argument('username')
    sp.add_argument('--workers', type=_positive_int, default=150,
                    help='Concurrent threads / 并发线程数 (default: 150, max 200)')
    sp.add_argument('--timeout', type=float, default=5.0,
                    help='HTTP timeout per platform in seconds / 单平台超时秒数 (default: 5)')
    sp.add_argument('--all', action='store_true', dest='show_all',
                    help='Show all platforms incl. misses / 显示所有平台（含未命中）')
    sp.add_argument('--quick', action='store_true',
                    help='Only the 700 best-known platforms (of 2795), ~3x faster / 只扫 700 个知名平台')
    sp.add_argument('--category', dest='category_filter',
                    help='Comma-separated categories: code,social,chinese,spanish,... / 用逗号分隔的类别')
    # v1.1.0
    sp.add_argument('--recursive', action='store_true',
                    help='Recursively scan usernames discovered in profile pages')
    sp.add_argument('--depth', type=int, default=2,
                    help=f'Max recursive depth, 0-{RECURSIVE_MAX_DEPTH} (default: 2; only with --recursive)')

    sp = sub.add_parser('permute', parents=[common],
                        help='Generate username permutations / 生成用户名变形')
    sp.add_argument('name', help='Name or text to permute (e.g. "John Doe")')
    sp.add_argument('--method', choices=['strict', 'all'], default='strict',
                    help='Permutation method: strict (default, multi-part perms) '
                         "or 'all' (also adds _prefix / suffix_ variants) — Maigret-style")
    sp.add_argument('--scan', action='store_true',
                    help='Also scan the most likely permutations across platforms / 扫描最可能的几个变形')
    sp.add_argument('--limit', type=_positive_int, default=PERMUTE_SCAN_LIMIT,
                    help=f'How many permutations --scan checks, most likely first (default: {PERMUTE_SCAN_LIMIT}) '
                         '/ 扫描前几个变形')
    sp.add_argument('--workers', type=_positive_int, default=150,
                    help='Concurrent threads if --scan (default: 150)')
    sp.add_argument('--quick', action='store_true',
                    help='If --scan: only the 700 best-known platforms / 只扫 700 个知名平台')

    sp = sub.add_parser('whois', parents=[common], help='WHOIS lookup')
    sp.add_argument('domains', nargs='+', help='One or more domains for batch query')

    sp = sub.add_parser('mx', parents=[common], help='MX records')
    sp.add_argument('domains', nargs='+', help='One or more domains for batch query')

    sp = sub.add_parser('email', parents=[common], help='Email validation / 邮箱验证')
    sp.add_argument('address')

    # v1.3.0: 子域名枚举
    sp = sub.add_parser('subdomain', parents=[common],
                        help='Enumerate subdomains / 子域名枚举')
    # v1.5.0:domain 改 nargs='?',允许只用 --batch 而不传 domain
    sp.add_argument('domain', nargs='?', help='Target domain (e.g. example.com)')
    # v1.5.0:批量域名输入 — 每行一个域名,逐个跑独立报告
    sp.add_argument('--batch', dest='batch_file',
                    help='File with one domain per line (# comments + blank lines ignored).'
                         ' Each domain runs independently; combine with --batch-save-dir'
                         ' to write per-domain reports.')
    sp.add_argument('--batch-save-dir', dest='batch_save_dir',
                    help='Directory to write per-domain reports when --batch is used'
                         ' (extension from --save, e.g. .html). Default: print to stdout only.')
    sp.add_argument('--no-probe', action='store_true', dest='no_probe',
                    help='Skip HTTP probe (faster, only DNS resolution)')
    sp.add_argument('--workers', type=_positive_int, default=SUBDOMAIN_DEFAULT_WORKERS,
                    help=f'DNS / probe concurrency (default: {SUBDOMAIN_DEFAULT_WORKERS}, max 200)')
    sp.add_argument('--timeout', type=float, default=SUBDOMAIN_HTTP_PROBE_TIMEOUT,
                    help=f'HTTP probe timeout per host (default: {SUBDOMAIN_HTTP_PROBE_TIMEOUT}s)')
    sp.add_argument('--alive-only', action='store_true', dest='alive_only',
                    help='Hide dead subdomains in CLI output AND saved reports'
                         ' (HTML/PDF/JSON/CSV/etc.). Useful when bruteforce produces'
                         ' many dead candidates and the report becomes cluttered.')
    # v1.4.9:DNS 字典爆破(opt-in,~220 内置词典 / 用户 SPYEYES_DNS_WORDLIST 覆盖)
    sp.add_argument('--bruteforce', action='store_true', dest='bruteforce',
                    help='Enable DNS dictionary bruteforce (~220 built-in prefixes;'
                         ' set SPYEYES_DNS_WORDLIST=/path to use custom wordlist)')
    # v1.4.9:JS / HTML body host 提取(默认开,几乎免费 — body 已在内存里)
    sp.add_argument('--no-js-extract', action='store_true', dest='no_js_extract',
                    help='Skip JS/HTML body extraction of additional hostnames'
                         ' (default: enabled, scans probe response bodies for *.<domain>)')
    sp.add_argument('--max-hosts', type=_max_hosts_int, default=SUBDOMAIN_MAX_RESULTS, dest='max_hosts',
                    help='Max candidate hostnames to verify via DNS / HTTP'
                         f' (default: {SUBDOMAIN_MAX_RESULTS}, max {SUBDOMAIN_MAX_HOSTS_LIMIT};'
                         ' likely-important names are checked first)')

    # v1.4.0: 域名邮箱枚举(OSINT email harvest)
    sp = sub.add_parser('domain-emails', parents=[common],
                        help='Enumerate emails for a domain / 域名邮箱枚举')
    sp.add_argument('domain', help='Target domain (e.g. example.com)')
    sp.add_argument('--no-crawl', action='store_true', dest='no_crawl',
                    help='Skip the site crawl; passive sources only'
                         ' (crt.sh / WHOIS / Bing / DuckDuckGo / Wayback / GitHub)')
    sp.add_argument('--no-include-subdomains', action='store_true',
                    dest='no_include_subdomains',
                    help='Skip alive subdomains in crawl (main domain only, faster)')
    sp.add_argument('--max-pages', type=_max_pages_int,
                    default=DOMAIN_EMAIL_DEFAULT_MAX_PAGES,
                    help=f'Max pages to crawl (default: {DOMAIN_EMAIL_DEFAULT_MAX_PAGES},'
                         f' max {DOMAIN_EMAIL_MAX_PAGES_LIMIT}; total budget split across crawl targets)')
    sp.add_argument('--crawl-depth', type=int, default=DOMAIN_EMAIL_DEFAULT_DEPTH,
                    help=f'BFS depth limit (default: {DOMAIN_EMAIL_DEFAULT_DEPTH})')
    sp.add_argument('--ignore-robots', action='store_true', dest='ignore_robots',
                    help='Ignore robots.txt Disallow (use carefully)')
    sp.add_argument('--guess', dest='guess_names',
                    help='Generate pattern emails from comma-separated names'
                         ' (e.g. "John Doe,Jane Smith")')
    sp.add_argument('--verify-smtp', action='store_true', dest='verify_smtp',
                    help='SMTP HELO/RCPT verification (HIGH-PROFILE — only for'
                         ' domains you own)')

    sp = sub.add_parser('history', parents=[common], help='Show recent queries / 显示历史查询')
    sp.add_argument('--limit', type=_positive_int, default=20,
                    help='Max entries to show, must be >= 1 (default: 20, max 200)')
    sp.add_argument('--search', help='Filter by query substring')

    # v1.5.0:Diff 模式 — 对比两次子域扫描 JSON
    sp = sub.add_parser('diff', parents=[common],
                        help='Compare two subdomain scan JSON files / 对比两次子域扫描')
    sp.add_argument('old', help='Old scan JSON file (e.g. monday.json)')
    sp.add_argument('new', help='New scan JSON file (e.g. friday.json)')

    # v1.7.0:综合调查 — 一次输入 domain,自动 fan-out + 单向 pivot,出整合报告
    sp = sub.add_parser('investigate', parents=[common],
                        help='Comprehensive multi-source investigation / 综合调查')
    sp.add_argument('target', help='Target domain (v2 will add email/ip/username)')
    sp.add_argument('--depth', type=int, choices=[0, 1], default=1,
                    help='Pivot depth: 0=atomic-only, 1=with pivots (default: 1)')
    # 注意措辞:预算只能约束 pivot 阶段 —— 阶段 1 的 4 个原子任务各有自己的超时,
    # 线程无法被强制取消,总会跑完;超出预算时剩余 pivot 被跳过
    sp.add_argument('--budget', type=float, default=INVESTIGATE_DEFAULT_BUDGET,
                    help='Time budget in seconds; once exceeded, remaining pivots are skipped'
                         ' (phase-1 tasks always finish under their own timeouts). 0=unlimited'
                         f' (default: {INVESTIGATE_DEFAULT_BUDGET})')
    sp.add_argument('--max-pivot-ips', type=_positive_int,
                    default=INVESTIGATE_MAX_PIVOT_IPS, dest='max_pivot_ips',
                    help=f'Cap on subdomain→IP enrichment (default: {INVESTIGATE_MAX_PIVOT_IPS})')
    sp.add_argument('--max-pivot-emails', type=_positive_int,
                    default=INVESTIGATE_MAX_PIVOT_EMAILS, dest='max_pivot_emails',
                    help=f'Cap on email→username pivot (default: {INVESTIGATE_MAX_PIVOT_EMAILS})')
    sp.add_argument('--no-quick', action='store_true', dest='no_quick',
                    help='Scan all platforms in the email pivot, not just the 700 best-known ones / 扫描全部平台')
    sp.add_argument('--no-probe', action='store_true', dest='no_probe',
                    help='Skip HTTP probe in subdomain stage (faster)')

    # v1.8.2: 一键升级
    # parents=[common]:让 `spyeyes upgrade --lang en / --no-color` 与其它子命令一致可用
    p_upgrade = sub.add_parser('upgrade', parents=[common],
                               help='Check & upgrade SpyEyes to latest version / 检查并升级')
    p_upgrade.add_argument('--yes', '-y', action='store_true',
                           help='Skip confirmation prompt')
    p_upgrade.add_argument('--check', action='store_true',
                           help='Check for updates without installing')
    p_upgrade.add_argument('--break-system-packages', action='store_true',
                           dest='break_system_packages',
                           help='Allow an in-place upgrade inside a PEP 668 externally-managed'
                                ' Python (e.g. Homebrew). Moving to pipx is recommended instead.')

    return parser


def _run_subdomain_batch(args: argparse.Namespace) -> int:
    """v1.5.0:批量子域扫描。从 --batch FILE 读 domain 列表,逐个跑独立报告。
    输出:每个 domain 的 _stats 摘要打到 stderr;若 --batch-save-dir 指定,
    每个 domain 单独写报告(扩展名取 --save 的,默认 html);否则只打印进度。
    退出码:全部成功 0;任一域失败 1(与单域 run_cli 语义一致);参数/文件错误、报告没存成 2。"""
    path = args.batch_file
    save_dir = getattr(args, 'batch_save_dir', None)
    save_ext = 'html'  # 默认 HTML 报告
    if args.save:
        # 从 --save 推断扩展名(r.pdf → pdf,r.graph.html → graph.html)
        m = re.search(r'\.([a-z]+(?:\.[a-z]+)?)$', args.save.lower())
        if m:
            save_ext = m.group(1)
        if not save_dir:
            # 之前 --save 在 batch 模式下被静默忽略,用户以为报告写了
            sys.stderr.write(f"{Color.Ye}[warn] {t('batch.save_ignored')}{Color.Reset}\n")
    if save_dir and _pdf_unavailable(f'x.{save_ext}'):
        return 2
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw_lines = f.readlines()
    except OSError as e:
        sys.stderr.write(t('batch.read_failed', path=path, err=e) + '\n')
        return 2
    domains: list[str] = []
    for line in raw_lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        domains.append(line)
    if not domains:
        sys.stderr.write(t('batch.empty', path=path) + '\n')
        return 2
    if save_dir:
        try:
            os.makedirs(save_dir, exist_ok=True)
        except OSError as e:
            sys.stderr.write(t('batch.mkdir_failed', path=save_dir, err=e) + '\n')
            return 2
    sys.stderr.write(f"\n {Color.Cy}{t('batch.header', n=len(domains))}{Color.Reset}\n")
    summary: list = []
    all_saved = True
    probe = not getattr(args, 'no_probe', False)
    for idx, domain in enumerate(domains, 1):
        sys.stderr.write(f"\n {Color.Wh}{t('batch.progress', idx=idx, total=len(domains), domain=domain)}{Color.Reset}\n")
        try:
            data = enumerate_subdomains(
                domain, probe=probe,
                max_workers=args.workers,
                probe_timeout=args.timeout,
                bruteforce=getattr(args, 'bruteforce', False),
                js_extract=not getattr(args, 'no_js_extract', False),
                max_hosts=getattr(args, 'max_hosts', None),
                show_progress=not args.json,
            )
        except KeyboardInterrupt:
            sys.stderr.write(f" {Color.Re}{t('batch.interrupted', done=idx - 1, total=len(domains))}{Color.Reset}\n")
            break
        if getattr(args, 'alive_only', False):
            # v1.6.5:同样用智能过滤(wildcard 时自动严格)
            data = _filter_alive_only(data)
        stats = (data.get('_stats') or {}) if isinstance(data, dict) else {}
        summary.append({
            'domain': domain,
            'total': stats.get('total', 0),
            'alive': stats.get('alive', 0),
            'error': data.get('_error') if isinstance(data, dict) else None,
        })
        # 写文件(若 save_dir 给定);prefix 带上域名,报告里的"查询"字段才不会是空的
        if save_dir and isinstance(data, dict) and not data.get('_error'):
            safe_name = re.sub(r'[^a-zA-Z0-9._-]', '_', domain)
            out_path = os.path.join(save_dir, f'subdomain_{safe_name}.{save_ext}')
            all_saved = _maybe_save(out_path, f'subdomain_{domain}', data) and all_saved
        # 写历史(批量也记录)
        _record_history('subdomain', argparse.Namespace(domain=domain), data)
    # 总结
    sys.stderr.write(f"\n {Color.Cy}{t('batch.done')}{Color.Reset}\n")
    for r in summary:
        marker = f"{Color.Re}✗{Color.Reset}" if r['error'] else f"{Color.Gr}✓{Color.Reset}"
        sys.stderr.write(f"  {marker} {r['domain']:30}  total={r['total']:5}  alive={r['alive']:5}\n")
    if args.json:
        _emit_json({'batch_summary': summary, 'count': len(summary)})
    if any(r['error'] for r in summary):
        return 1
    return 0 if all_saved else 2


def run_cli(args: argparse.Namespace) -> int:
    cmd = args.command
    args.json = getattr(args, 'json', False)
    args.save = getattr(args, 'save', None)
    data: Any = None
    save_prefix = cmd  # 默认；下面各 cmd 会带上 query
    batch = bool(getattr(args, 'batch_file', None))  # 批量扫描的 --save 只决定格式,自己检查
    if not batch and _pdf_unavailable(args.save):
        return 2
    if cmd == 'ip':
        data = track_ip(args.target)
        save_prefix = f'ip_{args.target}'
        if args.json:
            _emit_json(data)
        else:
            print_ip_info(args.target, data)
    elif cmd == 'myip':
        data = lookup_my_ip(direct=not getattr(args, 'no_direct', False))
        # 'myip' (无下划线) 而非 'my_ip' —— 避免报告生成器 partition('_') 误切成
        # cmd='my', query='ip' 输出 "MY 信息: ip"（v1.2.1 P0-4 修复）
        save_prefix = 'myip'
        if args.json:
            _emit_json(data)
        else:
            print_my_ip(data)
    elif cmd == 'phone':
        data = track_phone(args.number, default_region=args.region)
        save_prefix = f'phone_{args.number}'
        if args.json:
            _emit_json(data)
        else:
            print_phone_info(data)
    elif cmd == 'user':
        cats = None
        if getattr(args, 'category_filter', None):
            cats = [c.strip() for c in args.category_filter.split(',') if c.strip()]
            # 同时传 --quick + --category 时警告：--category 优先
            if getattr(args, 'quick', False):
                sys.stderr.write(f"{Color.Ye}[warn] {t('warn.quick_ignored')}{Color.Reset}\n")
        elif getattr(args, 'quick', False):
            cats = [QUICK_CATEGORY]
        if getattr(args, 'recursive', False):
            depth = max(0, min(getattr(args, 'depth', 2), RECURSIVE_MAX_DEPTH))
            data = recursive_track_username(args.username, max_depth=depth,
                                            max_workers=args.workers,
                                            timeout=args.timeout, categories=cats)
        else:
            data = track_username(args.username, max_workers=args.workers,
                                  timeout=args.timeout, categories=cats)
        save_prefix = f'username_{args.username}'
        if args.json:
            # 剥掉私有 _* key（如 _statuses）；递归结果保留 _recursive 层级数据
            _emit_json(_username_json_view(data))
        else:
            if isinstance(data, dict) and '_recursive' in data:
                _print_recursive_summary(data['_recursive'])
            print_username_results(data, show_all=getattr(args, 'show_all', False))
    elif cmd == 'permute':
        method = getattr(args, 'method', 'strict')
        names = permute_username(args.name, method=method)
        if not names:
            data = {'_error': t('err.permute_empty')}
            save_prefix = f'permute_{args.name}'
            if args.json:
                _emit_json(data)
            else:
                print(f" {Color.Re}{data['_error']}{Color.Reset}")
        elif getattr(args, 'scan', False):
            limit = args.limit
            # --json 时标准输出只能有 JSON:之前这两行说明文字照打,`| jq` 直接报错
            if not args.json:
                print(f" {Color.Cy}{t('permute.generated', name=args.name, n=len(names))}{Color.Reset}")
                if limit < len(names):
                    print(f" {Color.Bl}{t('permute.scan_top', limit=limit, n=len(names))}{Color.Reset}")
            scan_results = scan_variations(names[:limit], quiet=args.json, max_workers=args.workers,
                                           categories=[QUICK_CATEGORY] if getattr(args, 'quick', False) else None,
                                           show_progress=not args.json)
            data = scan_results
            save_prefix = f'permute_{args.name}'
            if args.json:
                # 剥每个子结果的 _statuses
                json_data = {n: _platform_only(r) if isinstance(r, dict) and '_error' not in r else r
                             for n, r in scan_results.items()}
                _emit_json(json_data)
        else:
            data = {'name': args.name, 'permutations': names}
            save_prefix = f'permute_{args.name}'
            if args.json:
                _emit_json(data)
            else:
                print(f"\n {Color.Cy}{t('permute.generated', name=args.name, n=len(names))}{Color.Reset}\n")
                for n in names:
                    print(f"  {Color.Gr}•{Color.Reset} {n}")
                print()
    elif cmd == 'whois':
        data = _batch_lookup(whois_lookup, args.domains) if len(args.domains) > 1 else whois_lookup(args.domains[0])
        save_prefix = f'whois_{"_".join(args.domains)[:60]}'
        if args.json:
            _emit_json(data)
        else:
            if isinstance(data, dict) and all(isinstance(v, dict) for v in data.values()):
                # batch
                for domain, d in data.items():
                    print(f"\n {Color.Cy}━━━ {domain} ━━━{Color.Reset}")
                    print_whois(d)
            else:
                print_whois(data)
    elif cmd == 'mx':
        data = _batch_lookup(mx_lookup, args.domains) if len(args.domains) > 1 else mx_lookup(args.domains[0])
        save_prefix = f'mx_{"_".join(args.domains)[:60]}'
        if args.json:
            _emit_json(data)
        else:
            if isinstance(data, dict) and all(isinstance(v, dict) for v in data.values()):
                for domain, d in data.items():
                    print(f"\n {Color.Cy}━━━ {domain} ━━━{Color.Reset}")
                    print_mx(d)
            else:
                print_mx(data)
    elif cmd == 'email':
        data = email_validate(args.address)
        save_prefix = f'email_{args.address}'
        if args.json:
            _emit_json(data)
        else:
            print_email(data)
    elif cmd == 'domain-emails':
        # v1.4.0: 域名邮箱枚举
        data = enumerate_domain_emails(
            args.domain,
            crawl=not getattr(args, 'no_crawl', False),
            include_subdomains=not getattr(args, 'no_include_subdomains', False),
            max_pages=args.max_pages,
            max_depth=args.crawl_depth,
            obey_robots=not getattr(args, 'ignore_robots', False),
            guess_names=getattr(args, 'guess_names', None),
            verify_smtp=getattr(args, 'verify_smtp', False),
            show_progress=not args.json,
        )
        save_prefix = f'domain-emails_{args.domain}'
        if args.json:
            _emit_json(data)
        else:
            print_domain_emails(data)
    elif cmd == 'subdomain':
        # v1.3.0: 子域名枚举
        # v1.5.0:支持 --batch domains.txt 批量
        batch_file = getattr(args, 'batch_file', None)
        if batch_file:
            return _run_subdomain_batch(args)
        if not args.domain:
            sys.stderr.write(t('err.subdomain_need_domain') + "\n")
            return 2
        probe = not getattr(args, 'no_probe', False)
        data = enumerate_subdomains(
            args.domain,
            probe=probe,
            max_workers=args.workers,
            probe_timeout=args.timeout,
            bruteforce=getattr(args, 'bruteforce', False),
            js_extract=not getattr(args, 'no_js_extract', False),
            max_hosts=getattr(args, 'max_hosts', None),
            show_progress=not args.json,
        )
        save_prefix = f'subdomain_{args.domain}'
        # v1.4.10:--alive-only 现在影响 CLI / JSON / 导出报告全部
        # v1.6.5:wildcard 检测时自动用严格过滤(防 DNS 劫持 fake "alive")
        if getattr(args, 'alive_only', False):
            data = _filter_alive_only(data)
        if args.json:
            _emit_json(data)
        else:
            print_subdomains(data)
    elif cmd == 'history':
        entries = read_history(limit=args.limit, search=getattr(args, 'search', None))
        if args.json:
            _emit_json(entries)
        else:
            print_history(entries)
        # `--save` 在 history 子命令也生效（之前早 return 0 静默丢失）
        return 0 if _maybe_save(args.save, 'history', entries) else 2
    elif cmd == 'diff':
        # v1.5.0:对比两次子域扫描 JSON
        try:
            with open(args.old, 'r', encoding='utf-8') as f:
                old = json.load(f)
        except (OSError, ValueError) as e:
            sys.stderr.write(f"{t('diff.err_load', path=args.old)}: {e}\n")
            return 2
        try:
            with open(args.new, 'r', encoding='utf-8') as f:
                new = json.load(f)
        except (OSError, ValueError) as e:
            sys.stderr.write(f"{t('diff.err_load', path=args.new)}: {e}\n")
            return 2
        data = diff_subdomain_results(old, new)
        if isinstance(data, dict) and data.get('_error'):
            sys.stderr.write(f"{t('diff.err_invalid')}\n")
            return 2
        save_prefix = f"diff_{(data.get('domain') or 'subdomain')}"
        if args.json:
            _emit_json(data)
        else:
            print_subdomain_diff(data)
        return 0 if _maybe_save(args.save, 'diff', data) else 2
    elif cmd == 'investigate':
        # v1.7.0:综合调查
        data = do_investigate(
            args.target,
            depth=getattr(args, 'depth', 1),
            budget=getattr(args, 'budget', INVESTIGATE_DEFAULT_BUDGET),
            max_pivot_ips=getattr(args, 'max_pivot_ips', INVESTIGATE_MAX_PIVOT_IPS),
            max_pivot_emails=getattr(args, 'max_pivot_emails', INVESTIGATE_MAX_PIVOT_EMAILS),
            quick=not getattr(args, 'no_quick', False),
            probe=not getattr(args, 'no_probe', False),
            show_progress=not args.json,
        )
        save_prefix = f'investigate_{args.target}'
        if args.json:
            _emit_json(data)
        else:
            print_investigate(data)
    elif cmd == 'upgrade':
        return run_upgrade(yes=args.yes, check_only=args.check,
                           break_system_packages=getattr(args, 'break_system_packages', False))
    else:
        return 2
    # 写历史（仅对实际查询的子命令）
    _record_history(cmd, args, data)
    saved = _maybe_save(args.save, save_prefix, data)
    if isinstance(data, dict) and '_error' in data:
        return 1
    # 批量 whois / mx:错误嵌在每个域的子 dict 里,任一失败也要非 0 退出
    # (之前顶层没有 _error,全失败也 exit 0,`spyeyes mx a b || alert` 永远不触发)
    if (cmd in ('whois', 'mx') and len(getattr(args, 'domains', [])) > 1
            and isinstance(data, dict)
            and any(isinstance(v, dict) and '_error' in v for v in data.values())):
        return 1
    return 0 if saved else 2


def _batch_lookup(fn, items: list, max_workers: int = 10) -> dict:
    """对一组输入并发调用 fn，返回 {item: result}。
    支持 Ctrl+C 中断：cancel_futures=True 立即取消未启动的 worker。"""
    results: dict = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(fn, item): item for item in items}
        try:
            for fut in as_completed(futures):
                item = futures[fut]
                try:
                    results[item] = fut.result()
                except Exception as e:
                    results[item] = {'_error': str(e)}
        except KeyboardInterrupt:
            ex.shutdown(wait=False, cancel_futures=True)
            raise
    return {item: results[item] for item in items if item in results}  # 保持输入顺序


def _record_history(cmd: str, args: argparse.Namespace, data: Any) -> None:
    """记录单次查询到 history.jsonl。仅记摘要不存全量，保护隐私。
    所有 data 访问都防御性地处理 None / 非 dict 情况。"""
    # data=None 或非 dict 视为失败（之前 `'_error' not in {}` 会返回 True 等同成功）
    has_data = isinstance(data, dict) and bool(data)
    if not isinstance(data, dict):
        data = {}
    ok = has_data and '_error' not in data
    summary: dict = {}
    if cmd == 'ip':
        summary = {'target': args.target, 'ok': ok}
    elif cmd == 'myip':
        summary = {'ok': data.get('ip') is not None}
    elif cmd == 'phone':
        # phone 用 is_valid 判定 ok（is_possible=True 但 is_valid=False 的号码
        # 不应记为成功 —— 它解析通过但实际不是真分配的号码段）
        phone_ok = ok and bool(data.get('is_valid', False))
        summary = {'number': args.number, 'ok': phone_ok}
    elif cmd == 'user':
        plat = _platform_only(data)
        found = sum(1 for v in plat.values() if v)
        summary = {'username': args.username, 'scanned': len(plat), 'found': found}
        # 递归扫描时记录层数（让 history 能区分单次 vs 递归）
        if isinstance(data.get('_recursive'), dict):
            summary['recursive'] = data['_recursive'].get('depth_reached', 0) + 1
            summary['found'] = data['_recursive'].get('total_found', found)
    elif cmd == 'permute':
        # data 可能是 {'_error': ...}, {'name': ..., 'permutations': [...]}, 或 {var: results, ...}
        if 'permutations' in data:
            summary = {'name': args.name, 'variations': len(data.get('permutations', []))}
        elif data and '_error' not in data:
            # --scan 模式：data 是每个变形的结果
            total_found = sum(
                sum(1 for v in _platform_only(r).values() if v)
                for r in data.values() if isinstance(r, dict) and '_error' not in r
            )
            summary = {'name': args.name, 'variations': len(data), 'found': total_found}
        else:
            summary = {'name': args.name, 'ok': False}
    elif cmd in ('whois', 'mx'):
        summary = {'domains': args.domains}
    elif cmd == 'email':
        summary = {'address': args.address, 'mx_valid': data.get('mx_valid')}
    elif cmd == 'subdomain':
        # v1.3.0: 记录 domain + 总数 + alive 数(配合 history --search 排查)
        stats = data.get('_stats', {}) or {}
        summary = {'domain': args.domain,
                   'total': stats.get('total', 0),
                   'alive': stats.get('alive', 0),
                   'wildcard': bool(data.get('wildcard_suspect'))}
    elif cmd == 'domain-emails':
        # v1.4.0: 记录 domain + 邮箱总数 + 爬取页数
        stats = data.get('_stats', {}) or {}
        summary = {'domain': args.domain,
                   'total': stats.get('total', 0),
                   'pages_crawled': stats.get('pages_crawled', 0),
                   'verified': stats.get('verified', 0)}
    elif cmd == 'investigate':
        # v1.7.0: 记录 target + 任务/接力计数(不存 emails / users 细节防泄露)
        stats = data.get('_stats', {}) or {}
        summary = {'target': args.target,
                   'tasks_done': stats.get('tasks_done', 0),
                   'tasks_failed': stats.get('tasks_failed', 0),
                   'pivots_done': stats.get('pivots_done', 0),
                   'elapsed': data.get('elapsed', 0)}
    else:
        # 未知 cmd（未来加新子命令但忘了更新这里）→ 不写空 entry 污染历史
        return
    # investigate uses 'target' key — domain is normalized at do_investigate entry; we keep
    # the raw arg for history readability (history is a UI surface, not a re-query key)
    query = summary.get('target') or summary.get('username') or summary.get('address') \
            or (summary.get('domains') and ','.join(summary['domains'])) or summary.get('number') \
            or summary.get('name') or summary.get('domain') or ''
    append_history(cmd, str(query), summary)


def print_history(entries: list) -> None:
    _print_section_header('section.history')
    print()
    if not entries:
        print(f" {Color.Ye}{t('msg.no_history')}{Color.Reset}")
        return
    rows = [_history_row(e) for e in entries]
    widths = [max(display_width(row[i]) for row in rows) for i in range(3)]
    colors = (Color.Bl, Color.Wh, Color.Gr)
    for row in rows:
        cells = [f'{color}{_pad(text, width)}{Color.Reset}' for color, text, width in zip(colors, row, widths)]
        print(f"  {'  '.join(cells)}  {Color.Cy}{row[3]}{Color.Reset}".rstrip())


def resolve_language(args: argparse.Namespace) -> str:
    """优先级：CLI --lang > 配置文件 > 环境变量 > 默认。"""
    cli_lang = getattr(args, 'lang', None)
    if cli_lang:
        return cli_lang
    cfg = load_config()
    if cfg.get('lang') in TRANSLATIONS:
        return cfg['lang']
    return detect_lang()


def main() -> int:
    # Windows cp936 console 默认编码无法显示 emoji（👁国旗）和部分非 CJK Unicode
    # → print() 抛 UnicodeEncodeError 让进程崩。Python 3.7+ 用 reconfigure 强制 utf-8。
    # errors='replace' 保证即使 console 真不支持也不抛异常（用 ? 替代）
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8', errors='replace')  # type: ignore[union-attr]
        except (AttributeError, OSError):
            pass

    parser = build_parser()
    args = parser.parse_args()
    _raise_fd_limit()  # macOS 终端默认只允许 256 个,扫用户名 / 子域名时不够用

    if getattr(args, 'no_color', False):
        Color.disable()

    # CLI 命令显式 --no-update-check 也通过 env var 传给后台线程
    # (后台线程通过 _is_update_check_disabled() 统一判定,避免参数透传)
    if getattr(args, 'no_update_check', False):
        os.environ['SPYEYES_NO_UPDATE_CHECK'] = '1'

    # CLI 模式：直接根据语言优先级选定，不弹首次提示
    if args.command:
        set_lang(resolve_language(args))
        # upgrade 自己会同步强刷 GitHub;再打通知 + 起后台刷新线程既重复又会并发写同一缓存文件
        if args.command != 'upgrade':
            _maybe_show_update_notice()
        return run_cli(args)

    # 交互模式：如果配置中没有 lang 且 CLI 没指定，弹出语言选择并保存
    cfg = load_config()
    cli_lang = getattr(args, 'lang', None)
    if cli_lang:
        set_lang(cli_lang)
    elif cfg.get('lang') in TRANSLATIONS:
        set_lang(cfg['lang'])
    else:
        chosen = prompt_language_select()
        set_lang(chosen)
        save_config({**cfg, 'lang': chosen})

    # 交互 + TTY:菜单启动时的 Y/N 升级提示已包含同样信息,不重复打 stderr 通知
    # (且菜单首屏 clear_screen 会立刻把它清掉);后台刷新照常启动
    _maybe_show_update_notice(show=not sys.stdin.isatty())

    try:
        menu_loop(save_dir=getattr(args, 'save', None))
    except KeyboardInterrupt:
        print(f"\n{Color.Re}{t('prompt.exited')}{Color.Reset}")
    return 0


def _maybe_show_update_notice(show: bool = True) -> None:
    """语言已设定后立刻打提示(若缓存有新版本且 show=True),并在后台刷新缓存。
    分开成函数 — 避免 main() 被 update 逻辑拆得太碎。"""
    info = get_cached_update_info() if show else None
    if info:
        print_update_notice(info)
    _start_background_update_check()


if __name__ == '__main__':
    sys.exit(main())
