"""结果可信度:会让用户拿到错误或残缺结果、而终端上又看不出来的那几类问题。

- 连接数上限:描述符用完时请求失败,被误报成「网络错误」
- 数据源挂了要说明原因,不能和「真的没有结果」长得一样
- 子域名候选超过上限时,先保住重要的,并告诉用户丢了多少
- 邮箱提取:转义字符拼出来的假邮箱、被编码藏起来的真邮箱
- 爬虫的页数预算先花在联系页上
- 内容很多时 PDF 也要能生成

全部走替身,没有真实网络。
"""
import json
import os
import sys
import time
import threading
from types import SimpleNamespace

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spyeyes as gt  # noqa: E402


def response(status=200, body='', headers=None) -> requests.Response:
    """真实的 Response(4xx / 5xx 为假值),避免 MagicMock 掩盖状态码判断的错误。"""
    resp = requests.Response()
    resp.status_code = status
    resp._content = (body if isinstance(body, str) else json.dumps(body)).encode()
    resp.encoding = 'utf-8'
    resp.headers.update(headers or {})
    return resp


# ====================================================================
# 连接数上限
# ====================================================================
class FakeResource:
    RLIMIT_NOFILE = 7
    RLIM_INFINITY = 2 ** 63 - 1

    def __init__(self, soft, hard, refuse=False):
        self.limits = (soft, hard)
        self.refuse = refuse

    def getrlimit(self, which):
        assert which == self.RLIMIT_NOFILE
        return self.limits

    def setrlimit(self, which, limits):
        if self.refuse:
            raise ValueError('not allowed')
        self.limits = limits


class TestFdLimit:
    def use(self, monkeypatch, *args, **kw) -> FakeResource:
        fake = FakeResource(*args, **kw)
        monkeypatch.setitem(sys.modules, 'resource', fake)
        return fake

    def test_macos_default_is_raised(self, monkeypatch):
        fake = self.use(monkeypatch, 256, FakeResource.RLIM_INFINITY)
        assert gt._raise_fd_limit() == 4096
        assert fake.limits == (4096, FakeResource.RLIM_INFINITY)

    def test_never_exceeds_the_hard_limit(self, monkeypatch):
        fake = self.use(monkeypatch, 256, 1024)
        assert gt._raise_fd_limit() == 1024
        assert fake.limits == (1024, 1024)

    def test_a_higher_limit_is_left_alone(self, monkeypatch):
        fake = self.use(monkeypatch, 65536, 65536, refuse=True)
        assert gt._raise_fd_limit() == 65536
        assert fake.limits == (65536, 65536)

    def test_refusal_is_not_fatal(self, monkeypatch):
        self.use(monkeypatch, 256, FakeResource.RLIM_INFINITY, refuse=True)
        assert gt._raise_fd_limit() == 256

    def test_platform_without_resource_module(self, monkeypatch):
        monkeypatch.setitem(sys.modules, 'resource', None)   # Windows:import 抛 ImportError
        assert gt._raise_fd_limit() is None
        assert gt._cap_workers(150) == 150

    @pytest.mark.parametrize('soft, asked, expected', [
        (256, 150, 64),      # (256 - 64) / 3
        (4096, 150, 150),
        (256, 0, 1),
        (10, 150, 1),        # 余量都不够时也得能跑
    ])
    def test_workers_fit_into_the_limit(self, monkeypatch, soft, asked, expected):
        self.use(monkeypatch, soft, soft)
        assert gt._cap_workers(asked) == expected

    def test_username_scan_uses_the_capped_worker_count(self, monkeypatch):
        self.use(monkeypatch, 256, 256)
        used = []
        real = gt.ThreadPoolExecutor
        monkeypatch.setattr(gt, 'ThreadPoolExecutor', lambda max_workers: used.append(max_workers) or real(max_workers))
        monkeypatch.setattr(gt, '_PLATFORMS_CACHE', [gt.Platform('A', 'https://a.test/{}', 'code')])
        monkeypatch.setattr(gt, 'safe_get', lambda *a, **k: None)
        gt.track_username('someone', max_workers=150, show_progress=False)
        assert used == [64]

    def test_main_raises_the_limit_before_running_a_command(self, monkeypatch):
        order = []
        monkeypatch.setattr(gt, '_raise_fd_limit', lambda: order.append('limit'))
        monkeypatch.setattr(gt, 'run_cli', lambda args: order.append(args.command) or 0)
        monkeypatch.setattr(sys, 'argv', ['spyeyes', 'history'])
        assert gt.main() == 0
        assert order == ['limit', 'history']


# ====================================================================
# 数据源失败原因
# ====================================================================
class TestSourceFailureReasons:
    def collect(self, monkeypatch, answer) -> dict:
        monkeypatch.setattr(gt, 'safe_get', lambda url, **kw: answer(url))
        return gt.passive_collect_subdomains('example.com', show_progress=False)

    def test_every_source_reports_when_the_network_is_down(self, monkeypatch):
        got = self.collect(monkeypatch, lambda url: None)
        assert got['errors'] == dict.fromkeys(('crtsh', 'certspotter', 'hackertarget', 'otx', 'wayback'), 'network')
        assert got['skipped'] == {'subfinder': 'not_installed'}   # 没装不算失败
        assert got['candidates'] == set()

    @pytest.mark.parametrize('answer, reason', [
        (lambda: response(503), 'http_503'),
        (lambda: response(429), 'rate_limited'),
        (lambda: response(200, '<html>'), 'bad_response'),
    ])
    def test_reason_per_kind_of_failure(self, monkeypatch, answer, reason):
        got = self.collect(monkeypatch, lambda url: answer())
        assert {name: got['errors'].get(name) for name in ('crtsh', 'certspotter', 'otx', 'wayback')} == \
            dict.fromkeys(('crtsh', 'certspotter', 'otx', 'wayback'), reason)

    def test_hackertarget_quota_message_is_a_failure(self, monkeypatch):
        got = self.collect(monkeypatch, lambda url: response(200, 'API count exceeded - Increase Quota'))
        assert got['errors']['hackertarget'] == 'rate_limited'

    def test_an_honest_empty_answer_is_not_a_failure(self, monkeypatch):
        bodies = {'otx': {'passive_dns': []}, 'hackertarget': ''}
        got = self.collect(monkeypatch, lambda url: response(
            200, next((b for k, b in bodies.items() if k in url), [])))
        assert got['errors'] == {}

    def test_reason_does_not_leak_into_the_next_source_on_the_same_thread(self):
        assert gt._run_source(lambda d: gt._source_fail('network'), 'example.com') == (set(), 'network')
        assert gt._run_source(lambda d: set(), 'example.com') == (set(), None)

    def test_partial_failure_with_results_is_not_reported(self):
        def half(domain):
            gt._source_fail('http_500')
            return {'a.example.com'}
        assert gt._run_source(half, 'example.com') == ({'a.example.com'}, None)

    def test_breakdown_names_the_reason(self):
        data = {'sources': {'crtsh': 3, 'otx': 0, 'wayback': 0, 'certspotter': 0, 'subfinder': 0},
                '_stats': {'errors': {'wayback': 'http_503', 'certspotter': 'rate_limited'},
                           'skipped': {'subfinder': 'not_installed'}}}
        gt.set_lang('zh')
        assert gt._format_source_breakdown(data) == (
            '✗ Cert Spotter (被限流或配额用完) · ✓ crt.sh: 3 · ○ AlienVault OTX: 0 · – subfinder (未安装) · '
            '✗ Wayback Machine (HTTP 503)')

    def test_domain_emails_lists_failed_sources(self, monkeypatch, capsys):
        for name in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, name, lambda d: set())
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'ddg', lambda d: gt._source_fail('blocked'))
        data = gt.enumerate_domain_emails('example.com', crawl=False, show_progress=False)
        assert data['_stats']['errors'] == {'ddg': 'blocked'}
        gt.set_lang('en')
        gt.print_domain_emails(data)
        assert 'Sources that could not be queried: DuckDuckGo (blocked by a bot check)' in capsys.readouterr().out


# ====================================================================
# 子域名候选上限与翻页
# ====================================================================
class TestSubdomainCap:
    def test_important_hosts_survive(self):
        filler = {f'a{i}.example.com' for i in range(50)} | {f'x.deep{i}.example.com' for i in range(50)}
        kept, dropped = gt._cap_subdomain_candidates(
            filler | {'example.com', 'www.example.com', 'vpn.example.com'}, 'example.com', 10)
        assert dropped == 93 and len(kept) == 10
        assert {'example.com', 'www.example.com', 'vpn.example.com'} <= kept
        assert not any('deep' in h for h in kept)     # 层级浅的优先

    def test_under_the_limit_nothing_is_dropped(self):
        hosts = {'a.example.com', 'b.example.com'}
        assert gt._cap_subdomain_candidates(hosts, 'example.com', 2) == (hosts, 0)

    def test_truncation_is_counted_and_shown(self, monkeypatch, capsys):
        monkeypatch.setattr(gt, 'HAS_DNS', True)
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'sources': {'crtsh': 5}, 'errors': {}, 'candidates': {f'h{i}.example.com' for i in range(5)}})
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d: False)
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda h, t: {
            'host': h, 'alive': False, 'a': [], 'aaaa': [], 'cname': None})
        data = gt.enumerate_subdomains('example.com', probe=False, max_hosts=3, show_progress=False)
        assert (len(data['subdomains']), data['_stats']['truncated'], data['_stats']['max_hosts']) == (3, 2, 3)
        gt.set_lang('zh')
        gt.print_subdomains(data)
        assert '另有 2 个候选没有验证(上限 3,可用 --max-hosts 调大)' in capsys.readouterr().out

    def test_cli_rejects_out_of_range(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['subdomain', 'example.com', '--max-hosts', '50001'])


class TestCertspotterPaging:
    def pages(self, monkeypatch, total):
        urls = []

        def fake(url, **kw):
            urls.append(url)
            n = len(urls)
            more = {'Link': '<x>; rel="next"; results="true"'} if n < total else {'Link': '<x>; results="false"'}
            return response(200, [{'id': str(n), 'dns_names': [f'p{n}.example.com']}], more)
        monkeypatch.setattr(gt, 'safe_get', fake)
        return urls

    def test_follows_pages_until_the_last(self, monkeypatch):
        urls = self.pages(monkeypatch, 2)
        assert gt._src_certspotter('example.com') == {'p1.example.com', 'p2.example.com'}
        assert 'after=' not in urls[0] and urls[1].endswith('&after=1')

    def test_anonymous_page_limit_is_lower_than_with_a_key(self, monkeypatch):
        urls = self.pages(monkeypatch, 99)
        gt._src_certspotter('example.com')
        assert len(urls) == 3
        urls.clear()
        monkeypatch.setenv('SPYEYES_CERTSPOTTER_API_KEY', 'k')
        gt._src_certspotter('example.com')
        assert len(urls) == 10

    def test_later_page_failing_keeps_earlier_results(self, monkeypatch):
        answers = iter([response(200, [{'id': '1', 'dns_names': ['a.example.com']}],
                                 {'Link': '<x>; results="true"'}), response(429)])
        monkeypatch.setattr(gt, 'safe_get', lambda *a, **k: next(answers))
        assert gt._run_source(gt._src_certspotter, 'example.com') == ({'a.example.com'}, None)


# ====================================================================
# 邮箱提取
# ====================================================================
def cf_encode(email: str, key: int = 0x5a) -> str:
    return bytes([key, *(ord(c) ^ key for c in email)]).hex()


class TestEmailExtraction:
    @pytest.mark.parametrize('text, expected', [
        # 转义字符不能变成邮箱的一部分
        (r'{"q":"\u0022@example.com"}', set()),
        (r'{"a":"\u003cjane@example.com\u003e"}', {'jane@example.com'}),
        (r'{"a":"Hi\njane@example.com"}', {'jane@example.com'}),
        ('/search?q=%22jane%40example.com%22', {'jane@example.com'}),
        # 被编码 / 防爬写法藏起来的真邮箱
        ('&#106;ane&#64;example.com', {'jane@example.com'}),
        ('jane [at] example [dot] com', {'jane@example.com'}),
        ('jane(at)example.com', {'jane@example.com'}),
        (f'<a data-cfemail="{cf_encode("jane@example.com")}">x</a>', {'jane@example.com'}),
        (f'<a href="/cdn-cgi/l/email-protection#{cf_encode("jane@example.com")}">x</a>', {'jane@example.com'}),
        # 保护内容损坏、或解出来是别家域名
        ('<a data-cfemail="5affffffffffff">x</a>', set()),
        (f'<a data-cfemail="{cf_encode("jane@other.org")}">x</a>', set()),
        # 普通文字里的 at 不能被当成邮箱
        ('meet jane at example.com', set()),
    ])
    def test_decoding(self, text, expected):
        assert gt._extract_emails_from_text(text, 'example.com') == expected


class TestSearchEngineSources:
    @pytest.fixture(autouse=True)
    def no_sleep(self, monkeypatch):
        monkeypatch.setattr(gt.time, 'sleep', lambda s: None)

    def test_bing_page_without_results_container_is_blocked(self, monkeypatch):
        monkeypatch.setattr(gt, 'safe_get', lambda *a, **k: response(200, '<html>verify you are human</html>'))
        assert gt._run_source(gt._emails_from_bing, 'example.com') == (set(), 'blocked')

    def test_bing_echoing_the_query_is_an_honest_zero(self, monkeypatch):
        page = r'<ol id="b_results"></ol><script>{"q":"\u0022@example.com\u0022"}</script>'
        monkeypatch.setattr(gt, 'safe_get', lambda *a, **k: response(200, page))
        assert gt._run_source(gt._emails_from_bing, 'example.com') == (set(), None)

    def test_ddg_challenge_stops_asking(self, monkeypatch):
        calls = []
        monkeypatch.setattr(gt, 'safe_get', lambda url, **k: calls.append(url) or response(202, 'anomaly'))
        assert gt._run_source(gt._emails_from_ddg, 'example.com') == (set(), 'blocked')
        assert len(calls) == 1

    def test_github_searches_messages_and_reads_trailers(self, monkeypatch):
        calls = []
        body = {'items': [{'commit': {
            'message': 'Fix\n\nSigned-off-by: Jane <jane@example.com>\nCo-authored-by: X <x@gmail.com>',
            'author': {'email': 'dev@example.com'}, 'committer': {'email': 'noreply@github.com'}}},
            {'commit': None}, 'junk']}
        monkeypatch.setattr(gt, 'safe_get', lambda url, **k: calls.append(url) or response(200, body))
        assert gt._emails_from_github('example.com') == {'jane@example.com', 'dev@example.com'}
        # author-email: 限定词只认完整邮箱,按域名搜永远是 0 条
        assert 'q=%22%40example.com%22' in calls[0] and 'author-email' not in calls[0]
        # 匹配很宽,按时间排序会把真正含有 @域名 的提交挤出前 100 条
        assert 'sort=' not in calls[0]


# ====================================================================
# 爬虫优先级
# ====================================================================
class TestCrawlOrder:
    def crawl(self, monkeypatch, sitemap, body=b'', **kw):
        fetched = []

        def fake(url, **k):
            fetched.append(url)
            chunks = iter([body, b''])
            return SimpleNamespace(status_code=200, headers={'Content-Type': 'text/html'}, close=lambda: None,
                                   raw=SimpleNamespace(read=lambda *a, **k: next(chunks)))
        monkeypatch.setattr(gt, '_fetch_robots_txt', lambda scheme, host: (set(), ['/x']))
        monkeypatch.setattr(gt, '_fetch_sitemap_urls', lambda *a, **k: set(sitemap))
        monkeypatch.setattr(gt.time, 'sleep', lambda s: None)
        monkeypatch.setattr(gt, 'safe_get', fake)
        gt._crawl_domain_for_emails('example.com', show_progress=False, workers=1, **kw)
        return [u.replace('https://example.com', '') for u in fetched]

    def test_contact_pages_come_before_a_big_sitemap(self, monkeypatch):
        sitemap = [f'https://example.com/p/{i}' for i in range(300)] + ['https://example.com/de/kontakt']
        got = self.crawl(monkeypatch, sitemap, max_pages=17, max_depth=0)
        assert got[:14] == list(gt.DOMAIN_EMAIL_PRIORITY_PATHS)
        assert got[14] == '/de/kontakt'
        assert got[15:] == ['/p/0', '/p/1']       # 顺序固定,每次跑结果一致

    def test_linked_contact_page_jumps_the_queue(self, monkeypatch):
        body = b'<a href="/zzz">z</a><a href="/our-team">t</a><a href="/support/a/b/c">deep</a>'
        got = self.crawl(monkeypatch, [], body, max_pages=3, max_depth=1)
        assert got == ['/', '/our-team', '/contact']

    def test_slow_site_does_not_serialise_the_crawl(self, monkeypatch):
        """回归:一页一页等响应,200 页的预算在响应慢的网站上要爬好几分钟。"""
        monkeypatch.setattr(gt, 'DOMAIN_EMAIL_RATE_LIMIT_MS', 0)
        lock, now, peak = threading.Lock(), [0], [0]

        def fake(url, **k):
            with lock:
                now[0] += 1
                peak[0] = max(peak[0], now[0])
            time.sleep(0.03)
            with lock:
                now[0] -= 1
            path = url.replace('https://example.com', '')
            chunks = iter([f'<a href="{path}/n">n</a> u{len(path)}@example.com'.encode(), b''])
            return SimpleNamespace(status_code=200, headers={'Content-Type': 'text/html'}, close=lambda: None,
                                   raw=SimpleNamespace(read=lambda *a, **k: next(chunks)))
        monkeypatch.setattr(gt, '_fetch_robots_txt', lambda scheme, host: (set(), ['/x']))
        monkeypatch.setattr(gt, '_fetch_sitemap_urls', lambda *a, **k: set())
        monkeypatch.setattr(gt, 'safe_get', fake)
        runs = [gt._crawl_domain_for_emails('example.com', show_progress=False, max_pages=23, workers=4) for _ in range(3)]
        assert peak[0] == 4                                   # 同时在路上的请求数:用满,但不超过 workers
        assert [r['pages_crawled'] for r in runs] == [23] * 3     # 预算一页不多一页不少
        assert runs[0]['page_map'] == runs[1]['page_map'] == runs[2]['page_map']      # 谁先响应不影响结果

    def test_requests_are_still_spaced_out(self, monkeypatch):
        monkeypatch.setattr(gt, 'DOMAIN_EMAIL_RATE_LIMIT_MS', 20)
        starts = []
        monkeypatch.setattr(gt, '_fetch_robots_txt', lambda scheme, host: (set(), ['/x']))
        monkeypatch.setattr(gt, '_fetch_sitemap_urls', lambda *a, **k: set())
        monkeypatch.setattr(gt, 'safe_get', lambda url, **k: starts.append(time.monotonic()))
        gt._crawl_domain_for_emails('example.com', show_progress=False, workers=5)
        assert len(starts) == len(gt.DOMAIN_EMAIL_PRIORITY_PATHS)
        assert starts[-1] - starts[0] >= 0.018 * (len(starts) - 1)


# ====================================================================
# PDF
# ====================================================================
def investigate_data(n_platforms=400):
    hits = {f'Platform {i}': f'https://p{i}.test/jane' for i in range(n_platforms)}
    return {
        'target': 'example.com', 'elapsed': 1.0,
        '_stats': {'tasks_done': 3, 'tasks_failed': 1, 'pivots_done': 1},
        'tasks': {
            'whois': {'registrar': 'Reg <Inc>', 'status': ['ok'] * 400},
            'mx': {'_error': 'no MX'},
            'subdomain': {'subdomains': [{'host': f'h{i}.example.com', 'alive': True, 'a': ['1.1.1.1'],
                                          'http_status': 200} for i in range(200)], '_stats': {'total': 200}},
            'emails': {'emails': [{'address': 'jane@example.com', 'sources': ['bing']}],
                       '_stats': {'errors': {'ddg': 'blocked'}}},
        },
        'pivots': {'ips': {'1.1.1.1': {'country': 'Australia', 'connection': {'asn': 13335, 'org': 'Cloudflare'}}},
                   'users': {'jane@example.com': {'local_part': 'jane', 'result': {**hits, '_statuses': {}}}}},
    }


class TestInvestigateBlocks:
    def texts(self, blocks):
        out = []
        for b in blocks:
            if isinstance(b, gt._TableBlock):
                out += [c.text for row in b.rows for c in row]
            elif isinstance(b, (gt._Heading, gt._Para)):
                out.append(b.text)
        return out

    def test_every_section_is_present(self):
        gt.set_lang('en')
        blocks = gt._investigate_blocks(investigate_data(2))
        assert [b.text for b in blocks if isinstance(b, gt._Heading)] == [
            *(gt.t(f'investigate.section_{s}') for s in (
                'whois', 'mx', 'subdomain', 'ip_pivot', 'emails', 'user_pivot')), 'jane@example.com (jane)']
        texts = self.texts(blocks)
        for expected in ('Reg <Inc>', 'no MX', 'h199.example.com', 'AS13335', 'Cloudflare', 'jane@example.com',
                         'https://p1.test/jane', 'Sources that could not be queried: DuckDuckGo (blocked by a bot check)'):
            assert expected in texts
        assert '_statuses' not in texts

    def test_missing_tasks_do_not_crash(self):
        blocks = gt._investigate_blocks({'tasks': {}, 'pivots': {}})
        assert self.texts(blocks).count(gt.t('investigate.no_data')) == 6


@pytest.mark.skipif(not gt.HAS_REPORTLAB, reason='reportlab not installed')
class TestPdfWithLotsOfData:
    def test_investigate_pdf(self, tmp_path):
        """之前落到通用分支,几百个命中挤在一个单元格里,一页放不下 → 整份 PDF 生成失败。"""
        out = tmp_path / 'r.pdf'
        assert gt._to_pdf('investigate_example.com', investigate_data(), str(out)) is None
        assert out.read_bytes().startswith(b'%PDF')

    def test_investigate_pdf_uses_the_sectioned_layout(self, tmp_path, monkeypatch):
        seen = []
        real = gt._pdf_render_blocks
        monkeypatch.setattr(gt, '_pdf_render_blocks', lambda blocks, *a: seen.extend(blocks) or real(blocks, *a))
        assert gt._to_pdf('investigate_example.com', investigate_data(2), str(tmp_path / 'r.pdf')) is None
        assert gt._Heading(gt.t('investigate.section_mx')) in seen

    @pytest.mark.parametrize('value', ['x' * 20000, ', '.join(['item'] * 5000), '中文' * 5000])
    def test_generic_report_with_a_huge_value(self, tmp_path, value):
        assert gt._to_pdf('whois_example.com', {'status': value}, str(tmp_path / 'r.pdf')) is None


class TestPdfSplitLongRow:
    def test_short_rows_are_untouched(self):
        assert gt._pdf_split_long_row(['a', None]) == [['a', '']]

    def test_nothing_is_lost_and_other_columns_stay_blank(self):
        text = ', '.join(f'value{i}' for i in range(600))
        rows = gt._pdf_split_long_row(['status', text])
        assert len(rows) > 2 and all(len(r[1]) <= gt._PDF_CELL_CHUNK for r in rows)
        assert [r[0] for r in rows] == ['status'] + [''] * (len(rows) - 1)
        assert ' '.join(r[1] for r in rows) == text
