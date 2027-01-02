#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
构建平台数据库 / Build platforms database.

1. 拉取三个上游:Maigret / Sherlock / WhatsMyName
2. 按网站归并(同一个网站只收一条),分类
3. 用真实账号和乱码名逐个实测,只留能分辨真假的(见 tools/verify_platforms.py)
4. 写出 spyeyes/data/platforms.json

实测要发几万个请求,约 5 分钟;结果取决于本机网络 —— 被拦截的站点保留上游规则并标 "unverified"。

Usage:
    python3 tools/build_platforms.py --cache-dir .cache              # 缓存上游 JSON
    python3 tools/build_platforms.py --cache-dir .cache --no-fetch   # 用缓存的上游数据重新实测
"""

import argparse
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from urllib.parse import urlparse

import requests

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import verify_platforms  # noqa: E402

SOURCES = {
    "maigret":      "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json",
    "sherlock":     "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json",
    "whatsmyname":  "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json",
}

# 同一个网站在几个上游里都有时,先试谁的写法:Maigret 维护最积极、规则最完整
SOURCE_PRIORITY = {"maigret": 0, "whatsmyname": 1, "sherlock": 2}

# 每平台每类检测模式最多保留几条。
# 曾经是 3:论坛引擎的「用户不存在」提示是按语言列的(XenForo 5 条、vBulletin 6 条),
# 截到 3 条会把非英语论坛的提示截掉。
MAX_PATTERNS_PER_PLATFORM = 8

# Maigret 里 protocol 不是 http(s) 的站点:dns = 查「<用户名>.com」这类域名是否存在,
# tor / i2p = 暗网地址。SpyEyes 只发普通 HTTP 请求,这些条目永远请求不成功。
UNREACHABLE_PROTOCOLS = frozenset({"dns", "tor", "i2p"})

# 产物校验的下限:上游改了数据格式时,解析结果会骤减甚至为空 ——
# 宁可构建失败,也不要悄悄写出一份残缺的 platforms.json 把现有数据覆盖掉。
MIN_PLATFORMS_PER_SOURCE = {"maigret": 1500, "sherlock": 250, "whatsmyname": 400}
MIN_PLATFORMS_TOTAL = 1500
# 连不上的比例超过这个数,多半是本机网络有问题(代理断了、DNS 挂了),不能据此删平台
MAX_UNREACHABLE_RATIO = 0.4

# 同一个域名下有几套互不相干的账号,按地址分别收录
SEPARATE_ACCOUNTS = frozenset({"pornhub.com", "xvideos.com"})
# 同一套账号的另一个网址(旧域名、镜像、统计站、接口主机)→ 归到主站
SAME_ACCOUNTS = {
    "threads.com": "threads.net", "buymeacoff.ee": "buymeacoffee.com", "repl.it": "replit.com", "twitter.com": "x.com",
    "gist.github.com": "github.com", "en.gravatar.com": "gravatar.com", "twitchtracker.com": "twitch.tv",
    "space.bilibili.com": "search.bilibili.com", "mercadolivre.com.br": "perfil.mercadolivre.com.br",
    "auth.geeksforgeeks.org": "geeksforgeeks.org", "account.venmo.com": "venmo.com", "bangumi.tv": "bgm.tv",
    "shikimori.io": "shikimori.one", "new.donatepay.ru": "donatepay.ru", "donatik.io": "donatik.ua", "pubg.op.gg": "op.gg",
    "pt.bongacams.com": "bongacams.com", "en.homedesign3d.net": "homedesign3d.net",
    "geekdo.com": "boardgamegeek.com", "login.wordpress.org": "profiles.wordpress.org", "public.bsky.app": "bsky.app",
}
# 不是「某个人的账号」:群组、软件包、机构、网页存档、域名查询,以及搜索页 ——
# 搜索是模糊匹配,搜 alex 会把 alexander 也算上,不能说明有这个用户名
NOT_ACCOUNTS = re.compile(
    r"archive\.org/(?:wayback|web|search)|peername\.|/groups?/|/packages?/|/orgs?/|/region=|graveyard|/topic|/tags?/"
    r"|[?&](?:q|query|s|search|keyword|keywords|criteria|text|posterName|user_nick|userQuery|inname)=[^&]*\{\}"
    r"|/(?:channel)?search/|unlisted|orcid|/scholar\?|c\[users\]=|/feed/?$|edns\.domains|gofundme\.com/f/"
    r"|higherlevel\.nl", re.I)            # 最后这个论坛要求名字至少 6 个字,短名字一律回「不可用」,会误报
# 地址本身就是接口,点开是一段 JSON:只能拿来探测,不能当主页给人看
API_URL = re.compile(r"^https?://[^/]*\b(?:m|n)?api(?:v?\d)?\.|/api(?:-v\d)?/|/api\.php|/v\d/|/graphql|/ajax/|_api/|-api/|\.json\b|/wp-json/|/otxapi/", re.I)
# 上游只给了接口地址、但主页地址是确定的
HOME_PAGES = {
    "https://api.mojang.com/users/profiles/minecraft/{}": "https://namemc.com/profile/{}",
    "https://www.diigo.com/interact_api/load_profile_info?name={}": "https://www.diigo.com/profile/{}",
    "https://api.mixlr.com/users/{}": "https://mixlr.com/{}",
    "https://api.tellonym.me/profiles/name/{}": "https://tellonym.me/{}",
    "https://wiki.archlinux.org/api.php?action=query&format=json&list=users&ususers={}&usprop=cancreate"
    "&formatversion=2&errorformat=html&errorsuselocal=true&uselang=en": "https://wiki.archlinux.org/title/User:{}",
}

# fetch 重试参数
FETCH_RETRIES = 3
FETCH_BACKOFF_BASE = 2.0  # 秒，指数退避

OUT_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "spyeyes",
    "data",
    "platforms.json",
)

# TLD → 地区类别映射（覆盖率最高的判定）
TLD_CATEGORY = {
    # 中文圈 (PRC + 台/港/星/马)
    "cn": "chinese", "com.cn": "chinese", "net.cn": "chinese", "org.cn": "chinese", "gov.cn": "chinese",
    "tw": "chinese", "com.tw": "chinese", "net.tw": "chinese", "org.tw": "chinese",
    "hk": "chinese", "com.hk": "chinese", "net.hk": "chinese", "org.hk": "chinese",
    "mo": "chinese", "com.mo": "chinese",
    "sg": "chinese", "com.sg": "chinese", "edu.sg": "chinese",
    "my": "chinese", "com.my": "chinese", "net.my": "chinese", "org.my": "chinese",
    # 西班牙语圈
    "es": "spanish", "com.es": "spanish",
    "ar": "spanish", "com.ar": "spanish", "net.ar": "spanish", "org.ar": "spanish",
    "mx": "spanish", "com.mx": "spanish", "org.mx": "spanish",
    "cl": "spanish", "com.cl": "spanish",
    "com.co": "spanish",  # 不含裸 .co:它基本被当通用域名用(huggingface.co / vsco.co),不代表西语站
    "pe": "spanish", "com.pe": "spanish",
    "ve": "spanish", "com.ve": "spanish",
    "uy": "spanish", "com.uy": "spanish",
    "ec": "spanish", "com.ec": "spanish",
    "py": "spanish", "com.py": "spanish",
    "bo": "spanish", "com.bo": "spanish",
    "do": "spanish", "com.do": "spanish",
    "gt": "spanish", "com.gt": "spanish",
    "hn": "spanish", "com.hn": "spanish",
    "ni": "spanish", "com.ni": "spanish",
    "pa": "spanish", "com.pa": "spanish",
    "sv": "spanish", "com.sv": "spanish",
    "cu": "spanish", "com.cu": "spanish",
    "cr": "spanish", "com.cr": "spanish",
    "br": "spanish", "com.br": "spanish",  # 葡萄牙语，归到 spanish/latam
}

# 中文圈关键词（优先于主题分类）
CHINESE_KEYWORDS = [
    "weibo", "zhihu", "douban", "tieba", "csdn", "v2ex", "jianshu",
    "segmentfault", "oschina", "juejin", "nowcoder", "acwing", "51cto",
    "lofter", "lihkg", "mobile01", "dcard", "ptt.cc", "bahamut",
    "pixnet", "mafengwo", "qyer", "dianping", "guokr", "360doc",
    "qidian", "jjwxc", "aliyun", "huaweicloud", "bilibili",
    "douyin", "iqiyi", "youku", "baidu", "sina.com", "sohu",
    "hk01", "shopee", "carousell", "xueqiu", "okjike", "36kr",
    "hupu", "cnblogs", "ithome", "miui", "weixin", "qq.com",
    "163.com", "126.com", "yeah.net", "tencent",
]

# 西语圈关键词（优先于主题分类）
SPANISH_KEYWORDS = [
    "wallapop", "mercadolibre", "mercadolivre", "meneame", "taringa",
    "forocoches", "hispachan", "forosperu", "genbeta", "xataka",
    "duolingo", "globo.com", "uol.com", "g1.globo",
]

# 成人 / 约会 / 性内容平台关键词（优先于其它分类）
ADULT_KEYWORDS = [
    # 通用
    "porn", "xxx", "nsfw", "adult", "erotic", "fetish", "kink",
    # 视频站
    "xvideos", "xnxx", "redtube", "youporn", "tube8", "spankbang",
    "pornhub", "xhamster", "beeg", "txxx", "drtuber", "eporner",
    "xtube", "thumbzilla", "porntrex", "pornone", "anyporn",
    # 创作者
    "onlyfans", "fansly", "manyvids", "justforfans", "admireme",
    "loyalfans", "fancentro", "avnstars", "ismygirl", "pocketstars",
    "adultnode", "fanvue", "modelhub", "scrileconnect",
    # cam
    "chaturbate", "stripchat", "myfreecams", "bongacams", "livejasmin",
    "cam4", "camsoda", "flirt4free", "skyprivate", "streamate",
    "imlive", "ifriends", "xlovecam", "cherry.tv", "cammodels",
    # 社区/论坛
    "fetlife", "kinkly", "alt.com", "fetster", "lpsg",
    "literotica", "asstr", "f95zone", "rule34", "e621", "e926",
    "rule34.xxx", "gelbooru", "danbooru",
    # 约会
    "ashleymadison", "adultfriendfinder", "ohlala", "iamnaughty",
    "hookup", "fling", "naughty",
    "tinder", "bumble", "hinge", "okcupid", "match.com", "pof.com",
    "plentyoffish", "tagged.com", "badoo", "meetme", "skout",
    "mocospace", "kasidie", "swinglifestyle",
    # 同志
    "grindr", "scruff", "adam4adam", "daddyhunt", "recon",
    "squirt.org", "barebackrt", "manhunt", "grommr",
    "her.app", "feeld", "happn", "coffeemeetsbagel",
    # 异国成人
    "fanbox", "dlsite", "fantia",
    # 同性恋约会
    "gaydar", "gay.com", "lpsg.com",
    # 妓女/陪伴
    "eros.com", "tryst", "switter", "switter.at",
    # 中文/日韩
    "91porn", "1024",
]

# 主题分类（仅在区域判定后兜底使用）
CATEGORY_RULES = [
    ("code", [
        "github", "gitlab", "bitbucket", "codeberg", "sr.ht", "sourcehut",
        "leetcode", "codeforces", "hackerrank", "atcoder", "codepen", "replit",
        "glitch", "codesandbox", "codewars", "npm", "pypi", "rubygems",
        "crates.io", "docker", "hashnode", "dev.to", "hackernews",
        "lobste.rs", "stackover", "kaggle", "huggingface", "topcoder",
        "exercism", "kattis", "stackblitz", "jsfiddle",
        "hackerearth", "spoj", "codechef", "geeksforgeeks", "rosalind",
        "gist", "gitee", "packagist",
    ]),
    ("social", [
        "facebook", "twitter", "instagram", "linkedin", "mastodon",
        "bluesky", "bsky", "threads", "snapchat", "telegram", "vk.com",
        "ok.ru", "mixi", "plurk", "ello", "keybase", "gravatar",
        "diaspora", "minds", "spoutible", "post.news", "gettr", "parler",
        "truth", "gab.com", "mewe", "myspace",
    ]),
    ("forum", [
        "reddit", "quora", "disqus", "habr", "lobsters", "4chan",
        "forum", "discuss", "community",
    ]),
    ("video", [
        "youtube", "tiktok", "twitch", "vimeo", "dailymotion", "rumble",
        "odysee", "bitchute", "niconico", "peertube", "metacafe",
    ]),
    ("music", [
        "soundcloud", "spotify", "lastfm", "last.fm", "bandcamp",
        "mixcloud", "reverbnation", "audiomack", "bandlab", "anchor",
        "audius", "tidal", "deezer",
    ]),
    ("writing", [
        "medium", "substack", "wattpad", "ao3", "archiveofourown",
        "fanfiction", "fictionpress", "ghost.org", "blog", "wordpress",
        "blogger", "tumblr", "ghost.io",
    ]),
    ("art", [
        "deviantart", "artstation", "behance", "dribbble", "500px",
        "unsplash", "flickr", "newgrounds", "etsy", "redbubble",
        "society6", "pixiv", "fotolog", "imgur",
    ]),
    ("gaming", [
        "steam", "itch.io", "roblox", "speedrun", "chess.com", "lichess",
        "myanimelist", "anilist", "boardgamegeek", "playstation", "xbox",
        "nintendo", "epic", "riot", "blizzard", "origin", "uplay",
        "minecraft", "wikia", "fandom",
    ]),
    ("funding", [
        "patreon", "buymeacoffee", "ko-fi", "kofi", "opencollective",
        "liberapay", "wellfound", "indiehackers", "producthunt",
        "kickstarter", "indiegogo", "gofundme",
    ]),
]


def get_tld(url: str) -> str:
    """从 URL 提取 TLD。支持 com.cn / com.tw 等二级域名。"""
    try:
        host = urlparse(url).netloc.lower()
    except Exception:
        return ""
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) < 2:
        return ""
    # 尝试匹配二级 TLD（com.cn, com.tw 等）
    if len(parts) >= 3:
        two_level = ".".join(parts[-2:])
        if two_level in TLD_CATEGORY:
            return two_level
    return parts[-1]


# 论坛软件的用户页地址;{} 前面的固定写法足以认出来
FORUM_URL = re.compile(r"/members?/\?username=|member\.php|search\.php\?(?:.*&)?(?:author|search_author)=|/index/8-0-|action=profile"
                       r"|profile\.php\?mode=viewprofile|type=core_members|home\.php\?mod=space|/forums?/|//forums?\.|//community\.|/u/\{\}(?:/summary|\.json)?$", re.I)
# 联邦社交(Mastodon、Misskey、Lemmy、Friendica …)的实例
FEDIVERSE_URL = re.compile(r"/api/v1/accounts/lookup|webfinger|/api/v3/user\?username=|/api/alpha/user|//[^/]+\.social/|//(?:mastodon|lemmy|mstdn|mk)\.", re.I)


def categorize(name: str, url: str) -> str:
    """分类优先级：
       1. 成人/约会站点（避免被 'social' 等误归）
       2. 中文/西语关键词（CSDN/V2EX/Wallapop 等知名站点）
       3. TLD 地区（.cn/.tw/.es/.mx 等）
       4. 主题关键词（github→code, twitter→social...）
       5. 地址的写法（论坛软件、联邦社交各有固定格式）
       6. 'other' 兜底
    """
    haystack = (name + " " + url).lower()
    if any(kw in haystack for kw in ADULT_KEYWORDS):
        return "adult"
    if any(kw in haystack for kw in CHINESE_KEYWORDS):
        return "chinese"
    if any(kw in haystack for kw in SPANISH_KEYWORDS):
        return "spanish"
    tld = get_tld(url)
    if tld in TLD_CATEGORY:
        return TLD_CATEGORY[tld]
    for cat, keywords in CATEGORY_RULES:
        for kw in keywords:
            if kw in haystack:
                return cat
    return "social" if FEDIVERSE_URL.search(url) else "forum" if FORUM_URL.search(url) else "other"


def normalize_url(url: str) -> str:
    return url.replace("{username}", "{}").replace("{account}", "{}")


def is_probeable_url(url: str) -> bool:
    """这个地址模板能不能直接发 HTTP 请求:http(s) 开头、含 {} 占位符、没有其它未展开的占位符。
    (曾经写出过 `{}.com` 和 `{urlMain}forum/profile.php?...` 这样的条目,运行时永远请求失败。)"""
    if not re.match(r"^https?://", url) or "{}" not in url:
        return False
    if re.search(r"\{[^}]+\}", url) is not None:
        return False
    # 暗网地址(Tor / I2P)普通 HTTP 请求到不了;Maigret 用 protocol 字段标,其它上游只能看域名
    host = urlparse(url.replace("{}", "u")).hostname or ""
    return not host.endswith((".onion", ".i2p"))


def url_key(url: str) -> str:
    """地址模板的归一化形式:忽略 http / https、`www.`、结尾的 `/` 和大小写。
    与运行时 spyeyes._platform_url_key 保持一致。"""
    key = re.sub(r"^https?://", "", url.strip().lower())
    if key.startswith("www."):
        key = key[4:]
    return key.rstrip("/")


def expand_site_placeholders(url: str, info: dict) -> str:
    """展开 Maigret 地址模板里的 {urlMain} / {urlSubpath}(引擎模板和少数普通站点都会用)。"""
    if "{urlMain}" not in url and "{urlSubpath}" not in url:
        return url
    url_main = info.get("urlMain", "") or ""
    if "{urlMain}/" in url or "{urlMain}{urlSubpath}" in url:
        url_main = url_main.rstrip("/")
    elif url_main and not url_main.endswith("/"):
        url_main += "/"
    return url.replace("{urlMain}", url_main).replace("{urlSubpath}", info.get("urlSubpath", "") or "")


def _str_list(value) -> list:
    return [s for s in (value or []) if isinstance(s, str) and s]


def clean_headers(headers) -> dict:
    """上游给的请求头。压缩方式不能照抄:requests 解不开 br / zstd,拿到的会是乱码。"""
    if not isinstance(headers, dict):
        return {}
    return {k: v for k, v in headers.items()
            if isinstance(k, str) and isinstance(v, str) and k.lower() not in ("accept-encoding", "host", "connection")}


def _merge_patterns(*lists) -> list:
    """按顺序合并、去重、截到上限。"""
    return list(dict.fromkeys(s for lst in lists for s in lst))[:MAX_PATTERNS_PER_PLATFORM]


def fetch(url: str, retries: int = FETCH_RETRIES) -> dict:
    """带重试 + 指数退避的 GET。任意上游 5xx/超时不再让整个构建挂掉。"""
    print(f"  fetching {url} ...")
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, timeout=60)
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError) as e:
            last_err = e
            if attempt < retries:
                backoff = FETCH_BACKOFF_BASE ** (attempt - 1)
                print(f"    attempt {attempt}/{retries} failed: {e} — retry in {backoff:.0f}s")
                time.sleep(backoff)
    raise RuntimeError(f"fetch failed after {retries} attempts: {url}") from last_err


# Maigret tag → SpyEyes category 映射
# tags 来自 Maigret data.json 的 'tags' 字段（最权威的 OSINT 分类源）
MAIGRET_TAG_MAP = {
    # 中文圈
    "cn": "chinese", "tw": "chinese", "hk": "chinese", "sg": "chinese",
    # 西语圈
    "es": "spanish", "ar": "spanish", "mx": "spanish", "br": "spanish",
    # 主题
    "coding": "code", "tech": "code",
    "social": "social", "messaging": "social",
    "forum": "forum", "discussion": "forum",
    "video": "video", "streaming": "video",
    "music": "music", "audio": "music",
    "blog": "writing", "writing": "writing", "literature": "writing",
    "photo": "art", "art": "art", "design": "art",
    "gaming": "gaming", "games": "gaming",
    "crowdfunding": "funding", "donation": "funding",
    "dating": "adult", "porn": "adult", "nsfw": "adult", "adult": "adult",
    "lgbt": "adult",
}


def parse_maigret(raw: dict) -> list:
    """Maigret 格式：{sites: {name: {url, urlMain, urlSubpath, engine, absenceStrs, presenseStrs, ...}},
                     engines: {name: {site: {url, ...}, presenseStrs}}}

    关键升级 (v1.1.0): 解析 engine 模板。Maigret 用 Discourse/XenForo/phpBB 等 engine 把
    1097 个论坛站点折叠成共享配置 —— 站点本身的 url 字段为空但 engine 给出 {urlMain}{urlSubpath}/...
    模板。展开后 Maigret 站点数从 1422 → ~2500+。

    引擎的检测规则在 `engine.site` 里(absenceStrs / presenseStrs),与站点自己的规则合并使用。
    `engine.presenseStrs`(顶层)是另一回事:它是「识别某个网站是不是这种论坛软件」的指纹
    (如 `XenForo`、`content="Discourse"`),该论坛的每个页面都有,**不能**当成 must_contain。
    v1.1.0 ~ v1.8.7 正是把指纹当成了 must_contain、又漏掉了 engine.site 的规则:
    1110 个论坛条目要么只看状态码,要么带着一条永远成立的「必须包含」。
    """
    sites = raw.get("sites")
    engines = raw.get("engines", {})
    # 旧格式回退：raw 没有 'sites' 顶层键 → raw 本身就是 sites dict
    if not isinstance(sites, dict) or not sites:
        sites = raw if isinstance(raw, dict) else {}
    out = []
    for name, info in sites.items():
        if not isinstance(info, dict):
            continue
        # 不再过滤 NSFW —— 这些会被 categorize() 归到 'adult' 类别
        if info.get("disabled"):
            continue
        if info.get("protocol") in UNREACHABLE_PROTOCOLS:
            continue
        url = info.get("url", "") or ""
        engine_name = info.get("engine")
        engine = engines.get(engine_name) if engine_name and isinstance(engines, dict) else None
        eng_site: dict = {}
        if isinstance(engine, dict) and isinstance(engine.get("site"), dict):
            eng_site = engine["site"]
        # 站点自身没 url 模板 → 用 engine 的
        if "{username}" not in url and "{}" not in url and "{username}" in (eng_site.get("url") or ""):
            url = eng_site["url"]
        if "{username}" not in url and "{}" not in url:
            continue
        url = normalize_url(expand_site_placeholders(url, info))
        if not is_probeable_url(url):
            continue
        # 要登录令牌或 POST 的接口,用普通 GET 问不出来
        if info.get("activation") or info.get("requestPayload") or str(info.get("requestMethod", "")).upper() == "POST":
            continue
        regex = info.get("regexCheck") or ""
        probe = normalize_url(expand_site_placeholders(info.get("urlProbe") or eng_site.get("urlProbe") or "", info))
        # 检测规则 = 站点自己的 + 引擎模板的(engine.site.*)。不要用 engine 顶层的 presenseStrs(那是指纹)
        merged_must = _merge_patterns(_str_list(info.get("presenseStrs")), _str_list(eng_site.get("presenseStrs")))
        merged_absent = _merge_patterns(_str_list(info.get("absenceStrs")), _str_list(eng_site.get("absenceStrs")))
        # 收集 Maigret 自带 tags（用于更精确分类）
        tags = info.get("tags") or []
        tags = [t for t in tags if isinstance(t, str)] if isinstance(tags, list) else []
        out.append({
            "name": name,
            "url": url,
            "not_found": merged_absent,
            "must_contain": merged_must,
            "regex_check": regex if isinstance(regex, str) else "",
            "probe": probe if is_probeable_url(probe) else "",
            "headers": clean_headers(info.get("headers") or eng_site.get("headers")),
            # 下划线开头的字段只在构建时用,不写进产物
            "_tags": tags,
            "_known": _str_list([info.get("usernameClaimed")]),
            "_rank": info.get("alexaRank") if isinstance(info.get("alexaRank"), int) else None,
        })
    return out


def categorize_with_tags(name: str, url: str, tags: list) -> str:
    """优先用 Maigret tags 分类，回退到关键词/TLD 启发式。"""
    # tags 优先（Maigret 维护者人工标注，最权威）
    for tag in tags or []:
        cat = MAIGRET_TAG_MAP.get(tag.lower() if isinstance(tag, str) else "")
        if cat:
            return cat
    return categorize(name, url)


def parse_sherlock(raw: dict) -> list:
    """Sherlock 格式：{name: {url, urlMain, errorMsg, errorType, regexCheck, ...}}"""
    out = []
    for name, info in raw.items():
        if not isinstance(info, dict):
            continue
        url = info.get("url", "")
        if "{}" not in url and "{username}" not in url:
            continue
        if info.get("request_payload") or str(info.get("request_method", "")).upper() == "POST":
            continue
        not_found = []
        em = info.get("errorMsg")
        if isinstance(em, str):
            not_found = [em]
        elif isinstance(em, list):
            not_found = [s for s in em if isinstance(s, str)][:MAX_PATTERNS_PER_PLATFORM]
        regex = info.get("regexCheck") or ""
        out.append({
            "name": name,
            "url": normalize_url(url),
            "not_found": not_found,
            "must_contain": [],
            "regex_check": regex if isinstance(regex, str) else "",
            "probe": normalize_url(info.get("urlProbe") or ""),
            "headers": clean_headers(info.get("headers")),
            "_known": _str_list([info.get("username_claimed")]),
        })
    return out


def parse_wmn(raw: dict) -> list:
    """WhatsMyName 格式：{sites: [{name, uri_check, e_code, e_string, m_code, m_string, ...}]}

    字段含义（上游 schema，别按首字母猜）：
      e_string / e_code = 账号**存在**（exists）时响应里出现的字符串 / 状态码
      m_string / m_code = 账号**不存在**（missing）时响应里出现的字符串 / 状态码
    所以 e_string → must_contain，m_string → not_found。
    v1.1.0 ~ v1.8.6 把两者接反了（把 m 读成 "must contain"）：587 个平台对真实账号
    恒报「未找到」，对「不存在也返回 200」的站点反而报「找到」。"""
    out = []
    for site in raw.get("sites", []):
        if site.get("known_accounts") and not site.get("uri_check"):
            continue
        url = site.get("uri_check", "")
        if "{account}" in url:
            url = url.replace("{account}", "{}")
        elif "{username}" in url:
            url = normalize_url(url)
        if "{}" not in url or site.get("post_body") or site.get("valid") is False:
            continue
        # uri_check 常是接口地址;uri_pretty 才是给人看的主页
        pretty = normalize_url(site.get("uri_pretty") or "")
        # e_string = exists（存在标志）→ must_contain；m_string = missing（不存在标志）→ not_found
        must_contain = []
        if site.get("e_string") and isinstance(site["e_string"], str):
            must_contain = [site["e_string"]]
        not_found = []
        if site.get("m_string") and isinstance(site["m_string"], str):
            not_found = [site["m_string"]]
        out.append({
            "name": site.get("name", "Unknown"),
            "url": pretty if is_probeable_url(pretty) else url,
            "not_found": not_found,
            "must_contain": must_contain,
            "probe": url,
            "headers": clean_headers(site.get("headers")),
            "_known": _str_list(site.get("known")),
        })
    return out


def human_url(item: dict) -> dict:
    """上游把接口地址当主页写的,换成点得开的主页(接口留作 probe)。"""
    page = re.sub(r"(/u/\{\})(?:/summary)?(?:\.json)?/?$", r"\1", item["url"])       # Discourse
    page = HOME_PAGES.get(page, page)
    return item if page == item["url"] else {**item, "url": page, "probe": item.get("probe") or item["url"]}


def exact_member_probe(item: dict) -> dict:
    """Invision 论坛:上游用的是找人搜索(前缀匹配,搜 alex 会出来 alexander),
    换成注册时检查名字有没有被占用的接口,只认完全相同的名字。"""
    probe = item.get("probe") or ""
    if "controller=ajax" not in probe or not re.search(r"do=(?:findMember|usernameExists)", probe):
        return item
    return {**item, "probe": probe.replace("do=findMember", "do=usernameExists"),
            "not_found": ['"result":"ok"'], "must_contain": [], "_exact": True}


def site_key(url: str) -> str:
    """同一个网站的归并键:主机名;SEPARATE_ACCOUNTS 里的用完整地址。接口主机(api.xxx.com)算主站的。"""
    host = re.sub(r"^(?:public[.-])?(?:auth|m)?api(?:v?\d)?\.", "", verify_platforms.site_host(url))
    host = SAME_ACCOUNTS.get(host, host)
    return url_key(url) if host in SEPARATE_ACCOUNTS else host


def is_account(item: dict) -> bool:
    """这条查的是不是「叫这个名字的账号」。"""
    return bool(item.get("_exact")) or not (NOT_ACCOUNTS.search(item["url"]) or NOT_ACCOUNTS.search(item.get("probe") or ""))


def group_sites(sources: list, previous: list, curated_urls: list) -> list:
    """把几个上游的条目按网站归并成 [{name, category, rank, variants}, …],名气大的在前。

    只收:现有平台库里有的、Maigret 给了排名的、WhatsMyName / Sherlock 收录的 —— Maigret 剩下的近三万个
    多是无名小论坛,扫一遍要十几分钟,命中也说明不了什么。精选列表里已有的网站跳过。"""
    skip = {site_key(u) for u in curated_urls}
    old: dict[str, dict] = {}
    for item in previous:
        old.setdefault(site_key(item["url"]), item)
    groups: dict[str, dict] = {}
    for src, items in sources:
        for item in map(exact_member_probe, map(human_url, items)):
            key = site_key(item["url"])
            if key in skip or not is_account(item) or not is_probeable_url(item["url"]):
                continue
            if src == "maigret" and not item.get("_rank") and key not in old:
                continue
            g = groups.setdefault(key, {"variants": [], "rank": None})
            g["variants"].append({**item, "_source": src})
            g["rank"] = min((r for r in (g["rank"], item.get("_rank")) if r), default=None)
    for key, item in ((k, exact_member_probe(human_url(i))) for k, i in old.items()):
        if key not in groups and key not in skip and is_account(item) and is_probeable_url(item["url"]):
            groups[key] = {"variants": [{**item, "_source": "previous"}], "rank": None}
    out = []
    for key, g in groups.items():
        pages = [v for v in g["variants"] if not API_URL.search(v["url"])]
        if not pages:
            continue                                # 只知道接口地址:结果里的链接点开是一段 JSON,不收
        # 只有接口写法的那几条,借用主页地址、保留自己的探测方式
        g["variants"] = sorted(
            (v if v in pages else {**v, "url": pages[0]["url"], "probe": v.get("probe") or v["url"]} for v in g["variants"]),
            key=lambda v: SOURCE_PRIORITY.get(v["_source"], 3))
        first = g["variants"][0]
        names = [v["name"] for v in g["variants"]]
        before = old.get(key) or {}
        # 沿用原来的名字(用户的脚本可能认它);原来的名字上游都不用了就不可信 —— 曾把 gab.com 叫成 Plurk
        name = before["name"] if before.get("name") in names else min(names, key=lambda n: bool(re.search(r"\.\w{2,}", n)))
        name = name.replace("{username}.", "")
        tags: list = next((v["_tags"] for v in g["variants"] if v.get("_tags")), [])
        category = before.get("category")
        if category in (None, "other"):
            category = categorize_with_tags(first["name"], first["url"], tags)
            if category == "other":                 # 接口地址常比主页更能说明是什么软件
                category = next((c for v in g["variants"] if (c := categorize("", v.get("probe") or "")) != "other"), "other")
        out.append({"name": name, "category": category, "rank": g["rank"], "variants": g["variants"]})
    out.sort(key=lambda g: g["rank"] or float("inf"))
    seen: set = set()
    for g in out:                                   # 不同网站恰好同名:后来的带上域名
        if g["name"].lower().strip() in seen:
            g["name"] = f"{g['name']} ({verify_platforms.site_host(g['variants'][0]['url'])})"
        seen.add(g["name"].lower().strip())
    return out


def keep_entry(result: dict, rank: int | None, sources: set) -> bool:
    """实测结果该不该收。能分辨真假的都收;本机网络问不到的(被拦截、连不上),只收有名气的或有人维护规则的 ——
    换个网络也许能用;无名小站就不必让每次扫描多等几秒了。"""
    if result["verdict"] == "ok":
        return True
    return result["verdict"] in ("blocked", "unreachable") and bool(rank or sources & {"whatsmyname", "sherlock"})


def atomic_write_json(path: str, data) -> None:
    """原子写入 JSON：先写临时文件，再 os.replace（POSIX 原子）。
    避免写入中途断电/Ctrl+C 留下损坏的 platforms.json。"""
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".platforms.", suffix=".json", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def _cache_path(cache_dir: str, source_name: str) -> str:
    return os.path.join(cache_dir, f"{source_name}.json")


def fetch_all(cache_dir: str | None = None, no_fetch: bool = False) -> dict:
    """拉取或从缓存加载所有上游。可独立测试。"""
    raw = {}
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    for name, url in SOURCES.items():
        cache_file = _cache_path(cache_dir, name) if cache_dir else None
        if no_fetch:
            if not cache_file or not os.path.exists(cache_file):
                raise RuntimeError(f"--no-fetch but no cache for {name}: {cache_file}")
            with open(cache_file, encoding="utf-8") as f:
                raw[name] = json.load(f)
        else:
            data = fetch(url)
            raw[name] = data
            if cache_file:
                atomic_write_json(cache_file, data)
    return raw


def load_previous(path: str) -> list:
    """现有的 platforms.json(用来沿用名字和分类);没有就从零开始。"""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    return [i for i in data if isinstance(i, dict) and i.get("name") and "{}" in str(i.get("url"))]


def verify_with_cache(sites: list, path: str | None, reuse: bool) -> list:
    """实测并把结果存进缓存目录。reuse=True 时只测写法有变化的网站 —— 调整取舍规则不必每次重跑几万个请求。"""
    keys = [json.dumps(site["variants"], sort_keys=True, ensure_ascii=False) for site in sites]
    saved: dict = {}
    if path and reuse and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            saved = json.load(f)
    todo = [i for i, k in enumerate(keys) if k not in saved]
    print(f"  reused {len(sites) - len(todo)}, to verify {len(todo)}")
    for i, result in zip(todo, verify_platforms.verify_sites([sites[i] for i in todo])):
        saved[keys[i]] = result
    if path:
        atomic_write_json(path, {k: saved[k] for k in keys})
    out = []
    for site, key in zip(sites, keys):              # 名字和分类以这次归并的为准
        r = {**saved[key], "name": site["name"]}
        if "entry" in r:
            r["entry"] = {**r["entry"], "name": site["name"], "category": site["category"]}
        out.append(r)
    return out


def build(cache_dir: str | None = None, no_fetch: bool = False, reuse: bool = False) -> int:
    print("\n=== Fetching upstream sources ===")
    raw = fetch_all(cache_dir=cache_dir, no_fetch=no_fetch)

    print("\n=== Parsing ===")
    sources = [("maigret", parse_maigret(raw["maigret"])), ("sherlock", parse_sherlock(raw["sherlock"])),
               ("whatsmyname", parse_wmn(raw["whatsmyname"]))]
    for src_name, parsed in sources:
        print(f"  {src_name + ':':13} {len(parsed)}")
        if len(parsed) < MIN_PLATFORMS_PER_SOURCE[src_name]:
            raise RuntimeError(
                f"{src_name} 只解析出 {len(parsed)} 个平台(下限 {MIN_PLATFORMS_PER_SOURCE[src_name]})"
                " —— 上游数据格式可能变了,已中止,platforms.json 未改动")

    sites = group_sites(sources, load_previous(OUT_PATH), [p.url for p in verify_platforms.spyeyes._CURATED_PLATFORMS])
    print(f"\n=== Verifying {len(sites)} sites (live requests) ===")
    results = verify_with_cache(sites, os.path.join(cache_dir, "verified.json") if cache_dir else None, reuse)
    verdicts = Counter(r["verdict"] for r in results)
    for kind, n in verdicts.most_common():
        print(f"  {kind:12} {n}")
    if verdicts["unreachable"] > MAX_UNREACHABLE_RATIO * max(1, len(sites)):
        raise RuntimeError(f"{verdicts['unreachable']} / {len(sites)} 个网站连不上 —— 先检查本机网络;已中止,platforms.json 未改动")
    merged = [r["entry"] for site, r in zip(sites, results)
              if keep_entry(r, site["rank"], {v["_source"] for v in site["variants"]})]
    if len(merged) < MIN_PLATFORMS_TOTAL:
        raise RuntimeError(
            f"实测后只剩 {len(merged)} 个平台(下限 {MIN_PLATFORMS_TOTAL}) —— 已中止,platforms.json 未改动")

    print("  by category:")
    for cat, n in Counter(p["category"] for p in merged).most_common():
        print(f"    {cat:10} {n}")
    atomic_write_json(OUT_PATH, merged)
    print(f"\nWrote {len(merged)} platforms to {OUT_PATH} ({os.path.getsize(OUT_PATH)/1024:.1f} KB)")
    return len(merged)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build SpyEyes platforms.json from upstream OSINT sources")
    p.add_argument("--cache-dir", help="Cache upstream JSON to this directory (for re-runs)")
    p.add_argument("--no-fetch", action="store_true", help="Use cached upstream files (--cache-dir required)")
    p.add_argument("--reuse-verified", action="store_true",
                   help="Only verify sites whose upstream rules changed since the last run (--cache-dir required)")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if (args.no_fetch or args.reuse_verified) and not args.cache_dir:
        print("ERROR: --no-fetch / --reuse-verified require --cache-dir", file=sys.stderr)
        return 2
    try:
        build(cache_dir=args.cache_dir, no_fetch=args.no_fetch, reuse=args.reuse_verified)
    except RuntimeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
