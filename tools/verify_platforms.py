#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
平台实测 / Live verification of username platforms.

上游(Maigret / Sherlock / WhatsMyName)的检测规则会随网站改版失效,直接拿来用,真实存在的账号会被说成
「不存在」。这里对每个网站用「真实账号 + 常见名 + 乱码名」各请求一次,选出能区分真假的最简单判定方式:

    状态码  →  上游给的字符串  →  不存在时跳走  →  「不存在」页的标题  →  真实主页里带用户名的片段

选完再用程序运行时的判定函数(spyeyes._check_username)验收一遍。分辨不了真假的、地址或域名失效的都不收;
只是本机网络问不到的(登录墙、反爬、连不上)保留上游规则并标 `"unverified": true`。

由 tools/build_platforms.py 调用,也可以单独检查几个网站:
    python tools/verify_platforms.py github.com scratch.mit.edu
"""

from __future__ import annotations

import os
import re
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from typing import Any
from urllib.parse import unquote, urlparse

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
import spyeyes  # noqa: E402

COMMON_NAMES = ("alex", "john", "mike")          # 几乎每个网站都有人用的名字(不用 admin:常是保留路径)
# 两个带数字、一个纯字母:有的站点看到不合格式的名字就直接 404,只用一种形状会把它误当成「能区分」
FAKE_NAMES = ("zq7f3kd91xw2", "qvx40hzt8mpw", "brundolvikqeth")
BODY_LIMIT = spyeyes.USERNAME_BODY_LIMIT
# 这些状态码是「不让你看」或「出故障了」,即使乱码名稳定返回它们,也不能当成「没有这个用户」
REFUSED = frozenset({401, 402, 403, 405, 406, 407, 408, 418, 425, 429, 451, 468, 502, 503, 504, 999, *range(520, 600)})
RULE_ORDER = {"status": 0, "text": 1, "redirect": 2, "title": 3, "mined": 4}
ABSENT_TITLE = re.compile(
    r"not found|404|n.t exist|no exist|no encontrad|не найден|introuvable|不存在|找不到|nicht gefunden|unavailable", re.I)
# 看起来是编号而不是用户名:纯数字、ORCID、UUID、长十六进制串、id123
# 域名已失效、证书过期或不匹配:换哪个网络都打不开
DEAD_ERROR = re.compile(r"Failed to resolve|nodename nor servname|Name or service not known|certificate verify failed|Hostname mismatch"
                        r"|CERTIFICATE_VERIFY_FAILED")
ID_LIKE = re.compile(r"\d+|[\dx-]{19}|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|(?:id|u_|user)?\d{4,}", re.I)


class Page:
    """一次请求的结果。"""

    def __init__(self, code: int = 0, url: str = "", body: bytes = b"", blocked: bool = False, error: str = ""):
        self.code, self.url, self.body, self.blocked, self.error = code, url, body, blocked, error

    @property
    def ok(self) -> bool:
        return self.code == 200 and not self.blocked

    @property
    def refused(self) -> bool:
        return not self.error and (self.blocked or self.code in REFUSED)

    @property
    def title(self) -> str:
        m = re.search(rb"<title[^>]*>(.*?)</title", self.body, re.S)
        return m.group(1).decode("utf-8", "replace").strip() if m else ""


def fetch_page(url: str, headers: dict, attempts: int = 2) -> Page:
    """请求一个地址,读到 BODY_LIMIT 为止;连接类错误重试一次(本机并发高,偶尔会丢)。"""
    error = ""
    for attempt in range(attempts):
        try:
            resp = spyeyes._get_session().get(url, headers=headers, timeout=(6, 10), stream=True, allow_redirects=True)
            try:
                body = spyeyes._read_body_prefix(resp, BODY_LIMIT).lower()
            finally:
                resp.close()
            blocked = spyeyes._has_waf_headers(resp) or spyeyes._detect_waf(body) or any(
                mark in resp.url for mark in spyeyes._WAF_URL_MARKS)
            return Page(resp.status_code, resp.url, body, blocked)
        except (requests.exceptions.RequestException, OSError, ValueError) as e:
            error = type(e).__name__
            if DEAD_ERROR.search(str(e)):
                return Page(error="dead")
        if attempt + 1 < attempts:
            time.sleep(1)
    return Page(error=error or "error")


def _fill(pattern: str, name: str) -> bytes:
    return pattern.replace("{username}", name).encode("utf-8").lower()      # 与运行时 _clean_patterns 同一口径


def _contexts(page: Page, name: str, width: int = 14) -> dict[bytes, int]:
    """页面里出现用户名的地方:{前后文(用户名换成 {username}): 首次出现的位置}。"""
    out: dict[bytes, int] = {}
    key = name.encode("utf-8").lower()
    for m in re.finditer(re.escape(key), page.body):
        before = page.body[max(0, m.start() - width):m.start()].rsplit(b"\n", 1)[-1].lstrip()
        after = page.body[m.end():m.end() + width].split(b"\n", 1)[0].rstrip()
        if len(before) + len(after) >= 10 and key not in before + after:
            out.setdefault(before + b"{username}" + after, m.start())
        if len(out) > 400:
            break
    return out


def choose_rule(variant: dict, real: dict[str, Page], fake: dict[str, Page]) -> tuple[str, dict]:
    """从实测结果里选判定方式。返回 (结论, 规则):
    ok(规则里 why 是用的哪种办法)/ blocked(站点拒绝回答)/ dead(域名或证书失效)/ unreachable(本机网络到不了)/
    gone(真实账号也没有)/ same(分不出真假)。"""
    if any(p.error == "dead" for p in fake.values()):
        return "dead", {}
    if any(p.error for p in fake.values()) or all(p.error for p in real.values()):
        return "unreachable", {}
    good = {n: p for n, p in real.items() if p.ok}
    if any(p.refused for p in fake.values()):
        return "blocked", {}
    if not good:
        return ("blocked" if any(p.refused for p in real.values()) else "gone"), {}
    codes = {p.code for p in fake.values()}
    if 200 not in codes:
        return "ok", {"why": "status", "absent": sorted(codes - {404, 410})}
    if len(codes) > 1:
        return "same", {}

    for p in dict.fromkeys(variant.get("not_found") or []):
        if p.strip() and all(_fill(p, n) in pg.body for n, pg in fake.items()) and any(
                _fill(p, n) not in pg.body for n, pg in good.items()):
            return "ok", {"why": "text", "not_found": [p]}
    for p in dict.fromkeys(variant.get("must_contain") or []):
        if p.strip() and any(_fill(p, n) in pg.body for n, pg in good.items()) and not any(
                _fill(p, n) in pg.body for n, pg in fake.items()):
            return "ok", {"why": "text", "must_contain": [p]}

    def named(n: str, pg: Page) -> bool:
        return n.lower() in unquote(pg.url).lower()
    if not any(named(n, pg) for n, pg in fake.items()) and any(named(n, pg) for n, pg in good.items()):
        return "ok", {"why": "redirect", "redirect": True}

    titles = {pg.title for pg in fake.values()}
    if len(titles) == 1 and ABSENT_TITLE.search(title := titles.pop()):
        text = title.encode("utf-8")
        if any(text not in pg.body for pg in good.values()):
            return "ok", {"why": "title", "not_found": [title]}

    if len(good) >= 2:
        # 乱码页会把名字原样显示出来(搜索框、报错文字),这些片段不能用
        echoed = set().union(*(_contexts(pg, n) for n, pg in fake.items()))
        found = [_contexts(pg, n) for n, pg in good.items()]
        counts = Counter(c for ctx in found for c in ctx if c not in echoed)
        best = [c for c, k in counts.items() if k == len(good)]
        if best:
            pick = min(best, key=lambda c: (b"<title" not in c and b"og:" not in c, min(ctx[c] for ctx in found)))
            try:
                return "ok", {"why": "mined", "must_contain": [pick.decode("utf-8")]}
            except UnicodeDecodeError:
                pass
    return "same", {}


def make_entry(variant: dict, rule: dict, name: str, category: str) -> dict:
    """规则 + 平台信息 → platforms.json 里的一条;空字段不写。"""
    entry: dict[str, Any] = {"name": name, "url": variant["url"], "category": category}
    probe = variant.get("probe") or ""
    if probe and probe != variant["url"]:
        entry["probe"] = probe
    for key in ("headers", "absent", "not_found", "must_contain"):
        if rule.get(key):
            entry[key] = rule[key]
    if rule.get("redirect"):
        entry["redirect"] = True
    if variant.get("regex_check"):
        entry["regex_check"] = variant["regex_check"]
    return entry


def to_platform(entry: dict) -> spyeyes.Platform:
    """platforms.json 里的一条 → 运行时的 Platform(与 _load_platforms_json 走同一套清洗)。"""
    platform = spyeyes._platform_from_item(entry)
    assert platform is not None, entry
    return platform


def _accepts(entry: dict, names: list[str]) -> bool:
    """用程序真正的判定函数验收:至少一个真实账号判「找到」,乱码名判「没有」。"""
    p = to_platform(entry)
    return (any(spyeyes._check_username(p, n, 8)[2] == spyeyes.STATUS_FOUND for n in names)
            and spyeyes._check_username(p, spyeyes._make_control_username(), 8)[2] == spyeyes.STATUS_NOT_FOUND)


def _matches(regex: str, name: str) -> bool:
    try:
        return not regex or re.fullmatch(regex, name) is not None
    except re.error:
        return True


def verify_site(site: dict) -> dict:
    """site = {name, category, variants: [...]} → {name, verdict, entry?}。同一网站的几种写法都试,取最简单可用的。"""
    verdicts: list[str] = []
    best: tuple | None = None
    for variant in site["variants"][:4]:
        known = [str(k) for k in variant.get("_known") or []][:2]
        regex = variant.get("regex_check") or ""
        if regex and known and not any(_matches(regex, k) for k in known):
            variant = {**variant, "regex_check": ""}      # 上游的格式要求连它自己给的账号都过不了
            regex = ""
        names = [n for n in dict.fromkeys([*known, *COMMON_NAMES]) if _matches(regex, n)]
        if not names:
            continue
        template = variant.get("probe") or variant["url"]
        header_sets: list[dict[str, str]] = [{}, variant["headers"]] if variant.get("headers") else [{}]
        for headers in header_sets:
            try:
                fake: dict[str, Page] = {}
                for n in FAKE_NAMES:
                    fake[n] = fetch_page(template.format(n), headers)
                    if fake[n].error:
                        break                              # 连不上:剩下的几个名字也不用等超时了
                skip = any(p.error for p in fake.values())
                real = {n: Page(error="skipped") if skip else fetch_page(template.format(n), headers) for n in names[:4]}
            except (IndexError, KeyError, ValueError):
                verdicts.append("gone")
                break
            verdict, rule = choose_rule(variant, real, fake)
            if verdict == "ok":
                users = [n for n, p in real.items() if p.ok]
                if all(ID_LIKE.fullmatch(u) for u in users):
                    verdict = "id_only"                    # 地址里要的是编号:按用户名永远查不到
                else:
                    entry = make_entry(variant, {**rule, "headers": headers}, site["name"], site["category"])
                    score = (RULE_ORDER[rule["why"]], bool(headers))
                    if best is None or score < best[0]:
                        best = (score, entry, users, rule["why"])
            verdicts.append(verdict)
            if verdict in ("ok", "unreachable", "dead"):
                break
        if best and best[0][0] <= RULE_ORDER["text"]:
            break
    if best:
        if _accepts(best[1], best[2]):
            return {"name": site["name"], "verdict": "ok", "why": best[3], "entry": best[1]}
        return {"name": site["name"], "verdict": "rejected", "why": best[3], "entry": best[1]}
    for kind in ("blocked", "id_only", "same", "gone", "unreachable", "dead"):
        if kind in verdicts:
            out: dict[str, Any] = {"name": site["name"], "verdict": kind}
            if kind in ("blocked", "unreachable"):       # 换个网络也许能用,由调用方决定留不留
                # 没法实测,就挑带检测规则的那种写法,总比「回 200 就算有」可靠
                v = max(site["variants"], key=lambda v: bool(v.get("not_found") or v.get("must_contain")))
                rule = {k: v.get(k) for k in ("headers", "absent", "not_found", "must_contain")}
                out["entry"] = {**make_entry(v, rule, site["name"], site["category"]), "unverified": True}
            return out
    return {"name": site["name"], "verdict": "gone"}


def _verify_shard(args: tuple[list, int]) -> list:
    sites, threads = args

    def safe(site: dict) -> dict:
        try:
            return verify_site(site)
        except Exception as e:      # 一个网站出意外,不能让几千个网站的结果全部作废
            return {"name": site["name"], "verdict": "error", "info": repr(e)[:200]}
    with ThreadPoolExecutor(threads) as ex:
        return list(ex.map(safe, sites))


def verify_sites(sites: list, processes: int = 6, threads: int = 60) -> list:
    """并行实测,按输入顺序返回。连不上的、验收没过的最后再单独试一轮:并发高的时候偶尔会丢连接。"""
    out = _verify_all(sites, processes, threads)
    again = [i for i, r in enumerate(out) if r["verdict"] in ("unreachable", "rejected", "error")]
    for i, r in zip(again, _verify_all([sites[i] for i in again], processes, threads // 2)):
        out[i] = r
    return out


def _verify_all(sites: list, processes: int, threads: int) -> list:
    shards = [(sites[i::processes], threads) for i in range(processes)]
    with ProcessPoolExecutor(processes) as ex:
        parts = list(ex.map(_verify_shard, shards))
    out: list = [None] * len(sites)
    for i, part in enumerate(parts):
        out[i::processes] = part
    return out


def site_host(url: str) -> str:
    """地址模板的主机名(去掉 www. / m. 和 {}.),用来判断两条说的是不是同一个网站。"""
    host = urlparse(url.replace("//{}.", "//").replace("{}", "u")).netloc.lower()
    return re.sub(r"^(?:www\d?|m)\.", "", host)


def main(argv: list[str]) -> int:
    hosts = {h.lower() for h in argv}
    if not hosts:
        print(__doc__)
        return 2
    for p in spyeyes._get_platforms():
        if site_host(p.url) in hosts or p.name.lower() in hosts:
            names = list(COMMON_NAMES)
            got = {n: spyeyes._check_username(p, n, 10)[2] for n in [*names, *FAKE_NAMES]}
            print(f"{p.name}: {got}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
