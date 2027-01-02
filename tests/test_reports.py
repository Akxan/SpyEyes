"""报告:内容只写一份(_report_doc),各种格式由它渲染。

- 页面自成一体:不请求任何外部资源,CSP 只放行自带的脚本
- 别人网站上的内容不会变成标签、属性或可点击的 javascript: 链接
- 影响结果完整性的提示(数据源失败、候选被截断、平台被拦)每种格式都有
- 关系图:分列、方框不重叠、连线从左往右

设计见 docs/design/2027-01-01-report-redesign.md。全部走替身,没有真实网络。
"""
import base64
import csv
import datetime
import hashlib
import io
import os
import re
import sys
import zipfile
from html.parser import HTMLParser

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spyeyes as gt  # noqa: E402


# ====================================================================
# 示例数据与解析工具
# ====================================================================
def _sub(host, *ips, status=None, title=None, cname=None):
    return {'host': host, 'alive': bool(ips), 'a': list(ips), 'aaaa': [], 'cname': cname,
            'http_status': status, 'title': title, 'scheme': 'https' if status else None}


def subdomain_data(**over):
    return {
        'domain': 'example.com', 'sources': {'crtsh': 5, 'otx': 0}, 'wildcard_suspect': False,
        'subdomains': [
            _sub('www.example.com', '192.0.2.1', status=200, title='Home'),
            _sub('api.example.com', '192.0.2.2', status=403),
            _sub('old.example.com', '192.0.2.1', status=301),
            _sub('ftp.example.com', '192.0.2.3'),
            _sub('gone.example.com'), _sub('lost.example.com'),
        ],
        '_stats': {'total': 6, 'alive': 4, 'errors': {'otx': 'rate_limited'}, 'truncated': 120, 'max_hosts': 5000},
        **over,
    }


def emails_data():
    return {
        'domain': 'example.com',
        'emails': [
            {'address': 'jane@example.com', 'sources': ['crawl', 'github'], 'page': 'https://example.com/team', 'verified': True},
            {'address': 'info@example.com', 'sources': ['whois'], 'page': None, 'verified': None},
            {'address': 'guess@example.com', 'sources': ['pattern'], 'page': None, 'verified': False, 'verify_reason': 'no such user'},
        ],
        '_stats': {'total': 3, 'pages_crawled': 12, 'sitemap_found': True, 'targets_skipped': 4, 'errors': {'ddg': 'blocked'}},
    }


def whois_data(**over):
    return {
        'domain': 'example.com', 'registrar': 'Reg Inc', 'org': 'Example Org', 'registrant_privacy': 'redacted',
        'creation_date': '2001-02-03 04:05:06', 'expiration_date': ['2999-02-03'], 'name_servers': ['ns1.dns.test', 'ns2.dns.test'],
        'dns_provider': 'Cloudflare', 'mail_provider': 'Google Workspace', 'mail_servers': ['aspmx.l.google.com'],
        'server_host': 'example.com',
        'servers': [{'ip': '192.0.2.1', 'provider': 'Hetzner', 'asn': 24940, 'country': 'Germany', 'country_code': 'DE', 'city': 'Nuremberg'}],
        **over,
    }


def username_data():
    return {
        'GitHub': 'https://github.com/alice', 'GitLab': None, 'Weibo': None,
        '_statuses': {'GitHub': 'found', 'GitLab': gt.STATUS_WAF, 'Weibo': gt.STATUS_NETWORK_ERROR},
        '_recursive': {'levels': [
            {'depth': 0, 'username': 'alice', 'found': 1, 'platforms': {'GitHub': 'https://github.com/alice'}},
            {'depth': 1, 'username': 'al_ice', 'found': 1, 'platforms': {'GitHub': 'https://github.com/al_ice'}},
            {'depth': 1, 'username': 'broken', 'error': 'scan rejected', 'platforms': {}}]},
    }


def diff_data():
    return {
        'domain': 'example.com',
        'added': [_sub('new.example.com', '192.0.2.9', status=200)], 'removed': [_sub('bye.example.com')],
        'changed': [{'host': 'www.example.com', 'changes': {'http_status': {'before': 200, 'after': 503}}}],
        '_stats': {'added': 1, 'removed': 1, 'changed': 1, 'unchanged': 7},
    }


def ip_data():
    return {
        'success': True, 'ip': '192.0.2.1', 'type': 'IPv4', 'country': 'Germany', 'country_code': 'DE', 'city': 'Nuremberg',
        'is_eu': True, 'borders': 'AT,BE', 'about_us': 'https://ipwho.is', 'future_field': 'kept',
        'flag': {'img': 'https://cdn.test/de.svg', 'emoji': '🇩🇪'}, 'timezone': {'id': 'Europe/Berlin', 'is_dst': False, 'utc': '+01:00'},
        'connection': {'asn': 24940, 'org': 'Hetzner', 'isp': 'Hetzner Online', 'domain': 'hetzner.com'},
    }


def investigate_data():
    tasks = {'whois': whois_data(), 'mx': {'domain': 'example.com', 'records': [{'preference': 10, 'exchange': 'mx.example.com'}]},
             'subdomain': subdomain_data(subdomains=[_sub('example.com', '192.0.2.1', status=200), *subdomain_data()['subdomains']]),
             'emails': emails_data()}
    pivots = {'ips': {'192.0.2.1': ip_data(), '192.0.2.2': {'_error': 'timeout'}},
              'users': {'jane@example.com': {'local_part': 'jane', 'result': {'GitHub': 'https://github.com/jane', '_statuses': {}}}}}
    return {'target': 'example.com', 'elapsed': 3, 'tasks': tasks, 'pivots': pivots,
            'graph': gt._build_investigate_graph('example.com', tasks, pivots),
            '_stats': {'tasks_done': 4, 'tasks_failed': 0, 'pivots_done': 3, 'budget_exceeded': True, 'truncated': {'ips': 2, 'emails': 0}}}


EVERY_COMMAND = {
    'subdomain_example.com': subdomain_data, 'domain-emails_example.com': emails_data, 'whois_example.com': whois_data,
    'username_alice': username_data, 'diff_example.com': diff_data, 'ip_192.0.2.1': ip_data,
    'investigate_example.com': investigate_data,
    'mx_example.com': lambda: {'domain': 'example.com', 'records': [{'preference': 10, 'exchange': 'mx.example.com'}]},
    'permute_John Doe': lambda: {'name': 'John Doe', 'permutations': ['johndoe', 'j.doe']},
    'phone_+1': lambda: {'location': 'US', 'is_valid': True, 'timezones': ['America/New_York']},
    'history_': lambda: [{'ts': '2026-11-27T10:00:01+0800', 'cmd': 'ip', 'query': '192.0.2.1', 'ok': True},
                         {'ts': '2026-11-27T10:00:02+0800', 'cmd': 'mx', 'query': 'example.com'}],
}


class Page(HTMLParser):
    """按浏览器的方式解析页面:每个元素的 (标签, 属性, 文本)。"""
    VOID = {'meta', 'input', 'col', 'br'}

    def __init__(self, markup):
        super().__init__(convert_charrefs=True)
        self.items, self._open = [], []
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag, attrs):
        item = [tag, dict(attrs), '']
        self.items.append(item)
        if tag not in self.VOID:
            self._open.append(item)

    def handle_endtag(self, tag):
        while self._open and self._open.pop()[0] != tag:
            pass

    def handle_data(self, data):
        for item in self._open:
            item[2] += data

    def all(self, tag, **attrs):
        return [(a, text) for name, a, text in self.items if name == tag and all(a.get(k) == v for k, v in attrs.items())]

    def texts(self, tag, **attrs):
        return [text for _, text in self.all(tag, **attrs)]


def xmind_xml(tmp_path, prefix, data) -> str:
    out = tmp_path / 'r.xmind'
    assert gt._to_xmind(prefix, data, str(out)) is None
    with zipfile.ZipFile(str(out)) as zf:
        return zf.read('content.xml').decode('utf-8')


def every_text_format(tmp_path, prefix, data) -> dict:
    return {'html': ''.join(Page(gt._to_html(prefix, data)).texts('body')), 'md': gt._to_markdown(prefix, data),
            'txt': gt._to_txt(prefix, data), 'xmind': gt._html.unescape(xmind_xml(tmp_path, prefix, data))}


# ====================================================================
# 页面自成一体、内容不可信
# ====================================================================
@pytest.mark.parametrize('render', [gt._to_html, gt._to_graph_html])
class TestPagesAreSelfContained:
    @pytest.mark.parametrize('prefix', EVERY_COMMAND)
    def test_nothing_is_loaded_from_outside(self, render, prefix):
        html = render(prefix, EVERY_COMMAND[prefix]())
        page = Page(html)
        assert not [a for _, a, _ in page.items if 'src' in a]
        assert not {'link', 'img', 'iframe', 'object', 'base'} & {tag for tag, _, _ in page.items}
        assert '@import' not in html and 'url(' not in html

    def test_csp_allows_exactly_the_script_in_the_page(self, render):
        page = Page(render('subdomain_example.com', subdomain_data()))
        script, = page.texts('script')
        policy = page.all('meta', **{'http-equiv': 'Content-Security-Policy'})[0][0]['content']
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        assert f"script-src 'sha256-{digest}'" in policy and "default-src 'none'" in policy
        assert 'unsafe-inline' not in policy.split('script-src')[1]

    def test_only_web_and_mail_addresses_become_links(self, render):
        data = {'Good': 'https://ok.test/a', 'Bad': 'javascript:alert(1)', 'Worse': ' JavaScript:alert(2)', 'Data': 'data:text/html,x'}
        hrefs = [a['href'] for a, _ in Page(render('username_x', data)).all('a') if not a['href'].startswith('#')]
        assert hrefs == ['https://ok.test/a', 'https://github.com/Akxan/SpyEyes']

    def test_page_language_follows_the_ui(self, render):
        for lang in ('en', 'zh'):
            gt.set_lang(lang)
            assert Page(render('ip_192.0.2.1', ip_data())).all('html')[0][0]['lang'] == lang


class TestUntrustedLinksElsewhere:
    DATA = {'Bad': 'javascript:alert(1)'}

    def test_markdown_shows_it_as_text(self):
        assert '<javascript:' not in gt._to_markdown('username_x', self.DATA)

    def test_xmind_has_no_link(self, tmp_path):
        assert 'xlink:href' not in xmind_xml(tmp_path, 'username_x', self.DATA)

    @pytest.mark.skipif(not gt.HAS_REPORTLAB, reason='reportlab not installed')
    def test_pdf_cell_links_only_plain_web_addresses(self):
        assert gt._import_reportlab()
        style = gt._rl_styles()['Normal']
        links = [getattr(gt._pdf_cell(gt._Cell('x', href=href), 'x', style).frags[0], 'link', None) for href in (
            'https://ok.test/a?b=1&c=2', 'javascript:alert(1)', 'https://x.test/" onclick="y', 'https://x.test/<b>')]
        assert links[0] and not any(links[1:])


# ====================================================================
# 内容:各格式一致
# ====================================================================
class TestEveryFormatTellsTheWholeStory:
    """以前每种格式各写一份内容,终端上有的提示报告里没有。"""

    def check(self, tmp_path, prefix, data, *expected):
        for fmt, text in every_text_format(tmp_path, prefix, data).items():
            for item in expected:
                assert item in text.replace('\u00a0', ' '), f'{fmt} 缺少 {item!r}'

    def test_subdomain_warns_about_failed_sources_and_truncation(self, tmp_path):
        self.check(tmp_path, 'subdomain_example.com', subdomain_data(),
                   gt.t('subdomain.truncated', skipped=120, limit=5000), gt._format_source_breakdown(subdomain_data()))

    def test_source_status_never_breaks_between_mark_and_name(self):
        """「✓ Wayback Machine: 2」折行时要整个换到下一行,不能把 ✓ 留在上一行末尾。"""
        names = ('certspotter', 'crtsh', 'hackertarget', 'otx', 'subfinder', 'wayback')
        data = subdomain_data(sources=dict.fromkeys(names, 282), _stats={'total': 4, 'alive': 4})
        text = gt._to_txt('subdomain_example.com', data)
        lines = text[text.index('数据源：'):text.index('──')].split('\n')
        assert [line for line in lines if line] == [
            '数据源：✓ Cert Spotter: 282 · ✓ crt.sh: 282 · ✓ HackerTarget: 282 · ✓ AlienVault OTX: 282 ·',
            '✓ subfinder: 282 · ✓ Wayback Machine: 282']
        assert '✓\u00a0Wayback\u00a0Machine:\u00a0282' in gt._to_html('subdomain_example.com', data)
        for other in (gt._to_markdown, gt._to_csv, gt._to_txt):
            assert '\u00a0' not in other('subdomain_example.com', data)
        inv = gt._to_csv('investigate_example.com', investigate_data())
        assert '✓ crt.sh: ' in inv and '\u00a0' not in inv

    def test_emails_warn_about_failed_sources_and_skipped_targets(self, tmp_path):
        self.check(tmp_path, 'domain-emails_example.com', emails_data(),
                   gt._format_source_errors({'ddg': 'blocked'}), gt.t('demails.targets_capped', skipped=4))

    def test_username_says_how_many_platforms_gave_no_answer(self, tmp_path):
        self.check(tmp_path, 'username_alice', username_data(),
                   gt.t('username.note_waf', n=1), gt.t('username.note_neterr', n=1))

    def test_username_includes_recursively_found_names(self, tmp_path):
        self.check(tmp_path, 'username_alice', username_data(),
                   gt.t('report.related_user', name='al_ice'), 'https://github.com/al_ice', 'scan rejected')
        md = gt._to_markdown('username_alice', username_data())
        assert md.count('<https://github.com/alice>') == 1       # 第 0 层就是正文,不重复列

    def test_investigation_has_every_section(self, tmp_path):
        sections = [gt.t(f'investigate.section_{s}') for s in ('whois', 'mx', 'subdomain', 'ip_pivot', 'emails', 'user_pivot')]
        self.check(tmp_path, 'investigate_example.com', investigate_data(), *sections, 'Reg Inc', 'Hetzner', 'mx.example.com',
                   'www.example.com', 'AS24940', 'timeout', 'guess@example.com', 'https://github.com/jane',
                   gt.t('investigate.budget_exceeded'), gt.t('investigate.more_ips', n=2))

    def test_failed_registration_still_reports_the_providers(self, tmp_path):
        data = {'_error': 'registry says no', 'domain': 'example.com', 'dns_provider': 'Cloudflare', 'servers': whois_data()['servers']}
        self.check(tmp_path, 'whois_example.com', data, 'registry says no', 'Cloudflare', 'Hetzner')

    def test_diff_shows_before_and_after(self, tmp_path):
        self.check(tmp_path, 'diff_example.com', diff_data(), 'new.example.com', 'bye.example.com', 'www.example.com', '200', '503')

    def test_batch_queries_get_one_section_per_domain(self, tmp_path):
        data = {'a.com': whois_data(registrar='First'), '_dmarc.b.com': {'_error': 'not found'}}
        self.check(tmp_path, 'whois_batch', data, 'a.com', 'First', '_dmarc.b.com', 'not found')
        page = Page(gt._to_html('whois_batch', data))
        assert page.texts('h2') == [gt.t('whois.batch_overview'), 'a.com']       # 没查到的只在总览里占一行
        assert '## `a.com`' in gt._to_markdown('whois_batch', data).splitlines()
        assert '| `_dmarc.b.com` | not found |' in gt._to_markdown('whois_batch', data)      # 不被当成斜体

    def test_batch_mx_is_one_table(self, tmp_path):
        data = {'a.com': {'domain': 'a.com', 'provider': 'Zoho', 'records': [
            {'preference': 20, 'exchange': 'mx2.a.com'}, {'preference': 10, 'exchange': 'mx1.a.com'}]}, 'b.com': {'_error': 'no MX'}}
        self.check(tmp_path, 'mx_batch', data, 'a.com', 'Zoho', 'mx1.a.com (10), mx2.a.com (20)', 'b.com', 'no MX')
        rows = list(csv.reader(io.StringIO(gt._to_csv('mx_batch', data))))[1:]
        assert rows == [['a.com', 'mx2.a.com', '20', 'Zoho', ''], ['a.com', 'mx1.a.com', '10', 'Zoho', ''], ['b.com', '', '', '', 'no MX']]


class TestRecordReports:
    def test_fields_have_translated_labels_and_noise_is_dropped(self, tmp_path):
        for text in every_text_format(tmp_path, 'ip_192.0.2.1', ip_data()).values():
            for gone in ('country_code', 'about_us', 'borders', 'is_dst', 'flag', 'success', 'calling_code', 'capital'):
                assert gone not in re.sub(r'marker-id="[^"]*"', '', text)   # XMind 的图标名里也有 flag
            assert gt.t('ip.section_place') in text and gt.t('ip.section_network') in text and 'Europe/Berlin' in text

    def test_unknown_fields_are_kept_as_they_are(self):
        """接口以后加了新字段,报告里要能看到,不能悄悄丢掉。"""
        assert gt._ip_sections(ip_data())[-1] == (gt.t('report.other'), [('future_field', 'kept')])
        assert gt._phone_sections({'e164': '+1', 'new': 1})[-1] == (gt.t('report.other'), [('new', '1')])

    def test_map_is_a_link(self):
        page = Page(gt._to_html('ip_192.0.2.1', {'latitude': 1.5, 'longitude': -2}))
        assert 'https://www.google.com/maps?q=1.5,-2.0' in [a['href'] for a, _ in page.all('a') if a.get('href')]

    def test_phone_report_states_whether_the_number_is_valid(self, tmp_path):
        for valid, key in ((True, 'phone.valid'), (False, 'phone.invalid')):
            data = {'is_valid': valid, 'e164': '+1', 'carrier_note': 'NOTE'}
            for text in every_text_format(tmp_path, 'phone_+1', data).values():
                assert gt.t(key) in text and 'NOTE' in text

    def test_booleans_read_as_words(self):
        gt.set_lang('en')
        assert f"| {gt.t('field.is_eu')} | Yes |" in gt._to_markdown('ip_192.0.2.1', ip_data()).splitlines()

    def test_whois_report_has_no_internal_keys(self, tmp_path):
        for text in every_text_format(tmp_path, 'whois_example.com', whois_data()).values():
            assert 'registrant_privacy' not in text and 'name_servers' not in text and 'redacted' not in text
            assert gt.t('whois.redacted') in text

    def test_list_of_records_becomes_a_table(self):
        page = Page(gt._to_html('history_', EVERY_COMMAND['history_']()))
        assert page.texts('th') == ['时间', '命令', '查询内容', '结果']
        assert page.texts('td') == ['2026-11-27 10:00:01', 'ip', '192.0.2.1', '成功', '2026-11-27 10:00:02', 'mx', 'example.com', '']


class TestLifeline:
    def parts(self, start, end):
        today = datetime.date.today()
        day = lambda n: (today + datetime.timedelta(days=n)).isoformat()  # noqa: E731
        return gt._lifeline_parts(gt._Lifeline(day(start), day(end)))

    def test_healthy_domain(self):
        gt.set_lang('en')
        assert self.parts(-3650, 3650) == (50, 'registered 10 years ago', '10 years left', 'ok')

    def test_about_to_expire(self):
        gt.set_lang('en')
        assert self.parts(-300, 59)[2:] == ('59 days left', 'warn')
        assert self.parts(-300, 60)[2:] == ('2 months left', 'ok')

    def test_expired(self):
        gt.set_lang('en')
        assert self.parts(-400, -5) == (100, 'registered 13 months ago', 'expired 5 days ago', 'err')

    @pytest.mark.parametrize('start, end', [(5, 400), (-5, -5), (-5, -9)])
    def test_dates_that_make_no_sense_are_not_drawn(self, start, end):
        assert self.parts(start, end) is None

    @pytest.mark.parametrize('value, expected', [
        ('1995-08-14 04:00:00', '1995-08-14'), (['2027-08-13T04:00:00Z', 'x'], '2027-08-13'), ('August 1995', ''), (None, ''), ([], '')])
    def test_dates_are_read_from_whatever_whois_returned(self, value, expected):
        assert gt._first_date(value) == expected

    def test_missing_dates_leave_no_bar(self):
        facts, = gt._whois_overview(whois_data(expiration_date=None))
        assert isinstance(facts, gt._Facts) and facts.items[0] == (gt.t('field.registrar'), 'Reg Inc')


# ====================================================================
# HTML
# ====================================================================
class TestHtmlLayout:
    def test_status_bar_counts_every_group_once(self):
        page = Page(gt._to_html('subdomain_example.com', subdomain_data()))
        keys = ['ok', 'redir', 'warn', 'noweb']
        assert [(a['data-f'], a['style']) for a, _ in page.all('i') if 'data-f' in a] == [(key, '--n:1') for key in keys]
        assert [(a['data-f'], text) for a, text in page.all('span') if 'data-f' in a] == [
            (key, f"{gt.t(f'facet.{key}')} 1") for key in keys]
        assert [a['data-f'] for a, _ in page.all('tr') if 'data-f' in a] == ['ok', 'warn', 'redir', 'noweb']

    def test_one_kind_of_status_needs_no_bar(self):
        data = subdomain_data(subdomains=[_sub(f'{i}.example.com', '192.0.2.1', status=200) for i in range(3)])
        assert 'class="facets"' not in gt._to_html('subdomain_example.com', data)

    def test_without_http_probe_there_are_no_status_columns(self):
        data = subdomain_data(subdomains=[_sub('a.example.com', '192.0.2.1'), _sub('b.example.com', '192.0.2.2')])
        page = Page(gt._to_html('subdomain_example.com', data))
        assert page.texts('th') == [gt.t('subdomain.col_host'), gt.t('subdomain.col_ip')]
        assert 'class="facets"' not in gt._to_html('subdomain_example.com', data)

    def test_contents_list_counts_rows_and_links_to_the_sections(self):
        page = Page(gt._to_html('subdomain_example.com', subdomain_data()))
        entries = [(a['href'], text) for a, text in page.all('a') if a['href'].startswith('#')]
        assert [text for _, text in entries] == [f"{gt.t('subdomain.alive_section')}4", f"{gt.t('subdomain.dead_section')}2"]
        ids = {a['id'] for a, _ in page.all('section')}
        assert all(href[1:] in ids for href, _ in entries)

    def test_small_reports_have_no_side_column(self):
        for prefix in ('whois_example.com', 'ip_192.0.2.1', 'mx_example.com'):
            page = Page(gt._to_html(prefix, EVERY_COMMAND[prefix]()))
            assert not page.all('nav') and page.all('body')[0][0]['class'] == 'solo'

    def test_search_box_appears_once_there_is_something_to_search(self):
        def page(n):
            return Page(gt._to_html('subdomain_example.com', subdomain_data(
                subdomains=[_sub(f'{i}.example.com', '192.0.2.1') for i in range(n)])))
        assert not page(7).all('input') and page(8).all('input')
        assert 'hidden' in page(8).all('label')[0][0]       # 没有脚本时它没用,由脚本显示出来

    def test_copy_button_targets_the_column_worth_copying(self):
        def column(prefix, data):
            return [(a.get('data-col'), a.get('data-copy')) for a, _ in Page(gt._to_html(prefix, data)).all('table')]
        gt.set_lang('en')
        assert column('username_alice', {'GitHub': 'https://github.com/alice'}) == [('1', 'Copy: Profile URL')]
        assert column('mx_example.com', EVERY_COMMAND['mx_example.com']()) == [('0', 'Copy: Mail Server')]
        assert column('history_', EVERY_COMMAND['history_']()) == [(None, None)]

    def test_cells_carry_their_column_name_for_the_phone_layout(self):
        page = Page(gt._to_html('mx_example.com', EVERY_COMMAND['mx_example.com']()))
        assert [a['data-l'] for a, _ in page.all('td')] == [gt.t('report.mail_server'), gt.t('report.priority')]


# ====================================================================
# 关系图
# ====================================================================
def _named(prefix, data):
    nodes, links, unresolved = gt._graph_data(prefix, data)
    names = {n['id']: n['name'] for n in nodes}
    return {(n['kind'], n['name']) for n in nodes}, {(names[s], names[d]) for s, d in links}, unresolved


class TestGraphData:
    def test_hosts_on_the_same_machine_share_one_ip_node(self):
        nodes, links, unresolved = _named('subdomain_example.com', subdomain_data())
        assert {name for kind, name in nodes if kind == 'ip'} == {'192.0.2.1', '192.0.2.2', '192.0.2.3'}
        assert {s for s, d in links if d == '192.0.2.1'} == {'www.example.com', 'old.example.com'}
        assert unresolved == 2 and not [n for _, n in nodes if 'gone' in n]

    def test_hosts_with_the_same_set_of_ips_share_one_node(self):
        """CDN 常常一次给 8 个 IP:13 个主机 × 8 个 IP 两两连线会糊成一团,看不出它们放在一起。"""
        cdn = [f'198.51.100.{i}' for i in range(8)]
        subs = [*[_sub(f'h{i}.example.com', *cdn) for i in range(13)], _sub('solo.example.com', '192.0.2.8', '192.0.2.9')]
        data = subdomain_data(subdomains=subs)
        nodes, links, _ = gt._graph_data('subdomain_example.com', data)
        ips = [n for n in nodes if n['kind'] == 'ip']
        assert [(n.get('short'), n['name']) for n in ips] == [
            ('198.51.100.0 +7', ', '.join(cdn)), (None, '192.0.2.8'), (None, '192.0.2.9')]   # 只有一个主机在用的不合并
        assert len(links) == 14 + 13 + 2
        page = gt._to_graph_html('subdomain_example.com', data)
        assert '>198.51.100.0 +7</text>' in page and '198.51.100.7</title>' in page     # 完整地址在悬停提示里,也搜得到
        assert f"{gt.t('graph.kind.ip')} <b>10</b>" in page                             # 图例写的是 IP 的个数,不是节点数

    def test_whois_shows_who_provides_what(self):
        nodes, links, _ = _named('whois_example.com', whois_data())
        assert links == {
            ('example.com', 'Reg Inc'), ('example.com', 'Cloudflare'), ('Cloudflare', 'ns1.dns.test'), ('Cloudflare', 'ns2.dns.test'),
            ('example.com', 'Google Workspace'), ('Google Workspace', 'aspmx.l.google.com'),
            ('example.com', 'Hetzner'), ('Hetzner', '192.0.2.1')}
        assert ('registrar', 'Reg Inc') in nodes and ('server', 'Hetzner') in nodes

    def test_emails_are_grouped_by_source(self):
        _, links, _ = _named('domain-emails_example.com', emails_data())
        assert {s for s, d in links if d == 'jane@example.com'} == {'网页爬取', 'GitHub'}

    def test_investigation_treats_the_domain_itself_as_a_host(self):
        """域名自己也解析到 IP:要画成「域名 → 主机 → IP」,不然 IP 会和子域名挤在同一列。"""
        nodes, _, _ = gt._graph_data('investigate_example.com', investigate_data())
        placed, *_ = gt._graph_layout(*gt._graph_data('investigate_example.com', investigate_data())[:2])
        assert [n['kind'] for n in nodes if n['name'] == 'example.com'] == ['root', 'subdomain']
        columns = {kind: {n['x'] for n in placed if n['kind'] == kind} for kind in ('subdomain', 'ip', 'email', 'platform')}
        assert len(columns['subdomain']) == 1 and len(columns['ip']) == 1 and columns['subdomain'] != columns['ip']
        assert columns['email'] == columns['subdomain'] and columns['platform'] == columns['ip']

    def test_results_without_relations_say_so(self):
        assert gt.t('graph.empty') in gt._to_graph_html('ip_192.0.2.1', ip_data())


class TestGraphLayout:
    @staticmethod
    def overlaps(nodes):
        found = []
        for i, a in enumerate(nodes):
            for b in nodes[i + 1:]:
                if (a['x'] < b['x'] + b['w'] and b['x'] < a['x'] + a['w']
                        and a['y'] < b['y'] + gt._GRAPH_BOX and b['y'] < a['y'] + gt._GRAPH_BOX):
                    found.append((a['name'], b['name']))
        return found

    @pytest.mark.parametrize('prefix', EVERY_COMMAND)
    def test_boxes_never_overlap_and_lines_go_left_to_right(self, prefix):
        nodes, links, width, height, dropped = gt._graph_layout(*gt._graph_data(prefix, EVERY_COMMAND[prefix]())[:2])
        by_id = {n['id']: n for n in nodes}
        assert self.overlaps(nodes) == [] and dropped == 0
        assert all(by_id[s]['x'] + by_id[s]['w'] < by_id[d]['x'] for s, d in links)
        assert all(0 <= n['y'] and n['y'] + gt._GRAPH_BOX <= height and n['x'] + n['w'] <= width for n in nodes)

    def test_crowded_graph_with_shared_ips(self):
        subs = [_sub(f'h{i}.example.com', f'192.0.2.{i % 7}', f'198.51.100.{i % 31}') for i in range(150)]
        nodes, links, *_ = gt._graph_layout(*gt._graph_data('subdomain_example.com', subdomain_data(subdomains=subs))[:2])
        assert len(nodes) == 1 + 150 + 7 + 31 and len(links) == 150 * 3
        assert self.overlaps(nodes) == []

    def test_long_columns_are_cut_and_the_number_is_shown(self):
        subs = [_sub(f'h{i}.example.com', f'192.0.{i // 250}.{i % 250}') for i in range(450)]
        nodes, _, _, _, dropped = gt._graph_layout(*gt._graph_data('subdomain_example.com', subdomain_data(subdomains=subs))[:2])
        assert len([n for n in nodes if n['kind'] == 'subdomain']) == gt._GRAPH_MAX_ROWS == 400
        assert dropped == 50 + 50                # 没画的 50 个子域名,和只属于它们的 50 个 IP
        html = gt._to_graph_html('subdomain_example.com', subdomain_data(subdomains=subs))
        assert gt.t('graph.dropped', n=100, limit=400) in html

    def test_a_loop_in_the_data_does_not_hang(self):
        data = {'target': 'example.com', 'tasks': {}, 'graph': {
            'nodes': [{'id': n, 'type': k} for n, k in (('example.com', 'domain'), ('a', 'email'), ('b', 'email'))],
            'edges': [{'src': s, 'dst': d} for s, d in (('example.com', 'a'), ('a', 'b'), ('b', 'a'), ('b', 'example.com'))]}}
        nodes, links, *_ = gt._graph_layout(*gt._graph_data('investigate_example.com', data)[:2])
        assert {n['name'] for n in nodes} == {'example.com', 'a', 'b'} and self.overlaps(nodes) == []
        assert links == [('', 'a'), ('a', 'b')]          # 往回指的边不画

    def test_many_ips_on_the_first_host_stay_inside_the_picture(self):
        subs = [_sub('h0.example.com', *(f'192.0.2.{i}' for i in range(10))),
                *(_sub(f'h{i}.example.com', '198.51.100.1') for i in range(1, 20))]
        nodes, *_ = gt._graph_layout(*gt._graph_data('subdomain_example.com', subdomain_data(subdomains=subs))[:2])
        assert min(n['y'] for n in nodes) == 0 and self.overlaps(nodes) == []

    def test_long_names_are_shortened_but_kept_in_the_tooltip(self):
        name = 'x' * 300
        page = Page(gt._to_graph_html('permute_a', {'name': 'a', 'permutations': [name]}))
        assert name in page.texts('title')
        label, = [text for text in page.texts('text') if text.startswith('xx')]
        assert label.endswith('…') and len(label) == gt._GRAPH_MAX_LABEL

    def test_legend_lists_only_what_is_there(self):
        page = Page(gt._to_graph_html('subdomain_example.com', subdomain_data()))
        assert page.texts('li') == [f"{gt.t('graph.kind.subdomain')} 4", f"{gt.t('graph.kind.ip')} 3"]

    def test_every_kind_has_a_name_and_a_colour(self):
        kinds = {n['kind'] for prefix, make in EVERY_COMMAND.items() for n in gt._graph_data(prefix, make())[0]}
        kinds |= {n['type'] for n in investigate_data()['graph']['nodes']} - {'domain'}
        for kind in kinds - {'root'}:
            assert gt.t(f'graph.kind.{kind}') != f'graph.kind.{kind}', kind
            assert f'.k-{kind}' in gt._GRAPH_CSS, kind


# ====================================================================
# TXT / PDF
# ====================================================================
class TestTxtAlignment:
    def test_title_is_underlined_to_its_own_width(self):
        for lang in ('zh', 'en'):
            gt.set_lang(lang)
            title, line = gt._to_txt('ip_192.0.2.1', ip_data()).splitlines()[:2]
            assert title == f"{gt.t('section.ip')}: 192.0.2.1" and line == '=' * gt.display_width(title)

    def test_columns_line_up_with_wide_characters(self):
        block = gt._TableBlock(['名称', 'b'], [[gt._Cell('中文'), gt._Cell('1')], [gt._Cell('ascii-x'), gt._Cell('2')]], (1, 1))
        lines = gt._txt_render_blocks([block])
        assert lines == ['  名称     b', '  ----------', '  中文     1', '  ascii-x  2']

    def test_line_breaks_inside_values_do_not_break_the_table(self):
        lines = gt._txt_render_blocks([gt._kv_block([('a', 'one\r\ntwo'), ('bb', True)])])
        assert lines == ['  a : one two', f"  bb: {gt.t('report.yes')}"]


@pytest.mark.skipif(not gt.HAS_REPORTLAB, reason='reportlab not installed')
class TestPdf:
    @pytest.mark.parametrize('lang', ['en', 'zh'])
    @pytest.mark.parametrize('prefix', EVERY_COMMAND)
    def test_every_command_renders(self, tmp_path, prefix, lang):
        gt.set_lang(lang)
        out = tmp_path / 'r.pdf'
        assert gt._to_pdf(prefix, EVERY_COMMAND[prefix](), str(out)) is None
        assert out.read_bytes().startswith(b'%PDF')

    def test_content_starts_on_the_first_page(self, tmp_path):
        """以前第一页整页是封面。"""
        out = tmp_path / 'r.pdf'
        assert gt._to_pdf('mx_example.com', EVERY_COMMAND['mx_example.com'](), str(out)) is None
        assert len(re.findall(rb'/Type /Page\b', out.read_bytes())) == 1

    def test_all_blocks_of_the_report_are_drawn(self, tmp_path, monkeypatch):
        seen, real = [], gt._pdf_render_blocks
        monkeypatch.setattr(gt, '_pdf_render_blocks', lambda blocks, *a: seen.extend(blocks) or real(blocks, *a))
        gt._to_pdf('subdomain_example.com', subdomain_data(), str(tmp_path / 'r.pdf'))
        assert seen == gt._report_doc('subdomain_example.com', subdomain_data()).blocks

    def test_symbols_missing_from_the_font_are_replaced(self):
        assert gt._pdf_para_text('✓✗⚠') == (
            '<font name="ZapfDingbats">✓</font><font name="ZapfDingbats">✗</font><font name="Helvetica">!</font>')

    def test_hostile_text_everywhere(self, tmp_path):
        evil = '<b>x</i> & "q" </para> ' * 60
        data = subdomain_data(subdomains=[_sub('a.example.com', '192.0.2.1', status=200, title=evil, cname=evil), _sub(evil)])
        assert gt._to_pdf(f'subdomain_{evil}', data, str(tmp_path / 'r.pdf')) is None
        assert gt._to_pdf('whois_x', whois_data(registrar=evil, org=evil), str(tmp_path / 'r2.pdf')) is None


# ====================================================================
# 纯文本 / CSV / Markdown 的排版
# ====================================================================
class TestPlainTextLayout:
    def test_long_columns_go_under_the_row(self):
        """IP 和 CNAME 另起一行缩进,不把一行拉到两百多个字符。"""
        ips = [f'2001:db8::{i:04x}' for i in range(12)]
        sub = {'host': 'www.example.com', 'alive': True, 'a': ['192.0.2.1'], 'aaaa': ips, 'cname': 'edge.example.net',
               'http_status': 200, 'title': 'Home', 'scheme': 'https'}
        lines = gt._txt_render_blocks([gt._subdomain_table([sub])])
        assert lines[2].split() == ['www.example.com', '200', 'Home']
        assert lines[3].startswith('      ' + gt.t('subdomain.col_ip')) and lines[-1].split() == ['CNAME', 'edge.example.net']
        assert max(map(gt.display_width, lines)) <= 100
        joined = ' '.join(' '.join(lines).split())
        assert all(ip in joined for ip in ips)
        start = [gt.display_width(line[:line.index(value)]) for line, value in ((lines[3], '192.0.2.1'), (lines[4], '2001'))]
        assert start[0] == start[1]                                            # 续行与第一行的值对齐

    def test_long_values_wrap_aligned_with_the_first_line(self):
        value = ', '.join(f'ns{i}.example-dns-provider.net' for i in range(8))
        lines = gt._txt_render_blocks([gt._kv_block([('DNS', value)])])
        assert len(lines) > 1 and {line.index('ns') for line in lines} == {len('  DNS: ')}
        assert ' '.join(x.replace('DNS:', '').strip() for x in lines) == value

    def test_name_lists_are_laid_out_in_columns(self):
        names = [f'name{i:03}' for i in range(40)]
        lines = gt._txt_names(names)
        assert len(lines) < 10 and lines[0].split()[0] == 'name000' and lines[1].split()[0] == 'name001'     # 竖着往下读
        assert sorted(' '.join(lines).split()) == names
        assert gt._txt_names(['a', 'b']) == ['  a', '  b'] and gt._txt_names([]) == []

    @pytest.mark.parametrize('prefix', EVERY_COMMAND)
    def test_every_text_report_ends_with_who_made_it(self, prefix):
        data = EVERY_COMMAND[prefix]()
        assert gt._to_txt(prefix, data).splitlines()[-1].startswith(f'由 SpyEyes {gt.__version__} ')
        assert gt._to_markdown(prefix, data).splitlines()[-1].startswith(f'_由 SpyEyes {gt.__version__} ')

    def test_markdown_front_matter_survives_hostile_input(self):
        text = gt._to_markdown('username_x', {'_error': 'e'}).replace('username_x', '')
        assert text.splitlines()[0] == '---'
        evil = 'a"\nowned: yes\u2028b<script>'
        head = gt._to_markdown(f'ip_{evil}', {'country': 'X'}).split('\n---\n')[0].splitlines()
        assert [line.split(':')[0] for line in head] == ['---', 'title', 'command', 'query', 'generated', 'tool']
        assert '<script' not in '\n'.join(head)

    def test_markdown_name_lists_can_be_copied_as_a_block(self):
        md = gt._to_markdown('permute_x', {'name': 'x', 'permutations': ['a_b', 'c`d']})
        assert '```text\na_b\nc\'d\n```' in md              # 反引号换掉,不会提前结束代码块


class TestXmindMarks:
    def test_bad_hosts_stand_out_in_the_outline(self, tmp_path):
        subs = [{'host': f'h{code}.x.com', 'alive': True, 'a': ['192.0.2.1'], 'http_status': code} for code in (200, 301, 404, 503)]
        xml = xmind_xml(tmp_path, 'subdomain_x.com', {'domain': 'x.com', 'subdomains': subs})
        marks = re.findall(r'<title>h(\d+)\.x\.com</title><marker-refs><marker-ref marker-id="([^"]+)"', xml)
        assert marks == [('200', 'task-done'), ('301', 'task-3quar'), ('404', 'flag-orange'), ('503', 'flag-red')]


class TestCsvLayout:
    def rows(self, prefix, data):
        return list(csv.reader(io.StringIO(gt._to_csv(prefix, data))))

    def test_batch_whois_is_one_row_per_domain(self):
        rows = self.rows('whois_batch', {'a.com': whois_data(registrar='First'), 'b.com': {'_error': 'not found'}})
        table = [dict(zip(rows[0], row)) for row in rows[1:]]
        assert [r[gt.t('field.domain')] for r in table] == ['a.com', 'b.com']
        assert table[0][gt.t('field.registrar')] == 'First' and table[0][gt.t('report.error')] == ''
        assert table[1][gt.t('report.error')] == 'not found' and table[1][gt.t('field.registrar')] == ''
        assert all(any(row[i] for row in rows[1:]) for i in range(len(rows[0])))     # 谁都没有的列不写

    def test_subdomains_put_live_hosts_first(self):
        data = {'domain': 'x.com', 'subdomains': [
            {'host': 'a.x.com', 'alive': False}, {'host': 'b.x.com', 'alive': True, 'a': ['192.0.2.1'], 'http_status': 200}]}
        rows = self.rows('subdomain_x.com', data)
        assert rows[0][:4] == [gt.t('subdomain.col_host'), gt.t('subdomain.col_alive'), 'IPv4', 'IPv6']
        assert [r[:3] for r in rows[1:]] == [['b.x.com', '是', '192.0.2.1'], ['a.x.com', '否', '']]

    def test_records_use_the_same_labels_as_the_other_formats(self):
        rows = self.rows('ip_192.0.2.1', ip_data())
        assert rows[0] == [gt.t('report.section'), gt.t('report.field'), gt.t('report.value')]
        assert [gt.t('ip.section_place'), gt.t('field.timezone')] in [r[:2] for r in rows]
        assert not {'success', 'flag', 'borders', 'connection'} & {cell for row in rows for cell in row}

    def test_negative_coordinates_stay_numbers(self):
        assert gt._csv_safe(-121.89) == '-121.89' and gt._csv_safe('-1+2') == "'-1+2" and gt._csv_safe('-') == "'-"

    def test_history_is_a_plain_table(self):
        """回归:以前每个记过的字段占一列,十条记录导出成二十多列、大半是空格。"""
        assert self.rows('history', [
            {'ts': '2026-11-27T10:00:01+0800', 'cmd': 'permute', 'query': 'John Doe', 'name': 'John Doe', 'variations': 10, 'found': 7},
            {'ts': '2026-11-27T10:00:02+0800', 'cmd': 'investigate', 'query': 'example.com', 'target': 'example.com',
             'tasks_done': 3, 'tasks_failed': 1, 'pivots_done': 2, 'elapsed': 61.7},
        ]) == [['时间', '命令', '查询内容', '结果'],
               ['2026-11-27 10:00:01', 'permute', 'John Doe', '10 个变形 · 命中 7 个'],
               ['2026-11-27 10:00:02', 'investigate', 'example.com', '1 项没查成 · 用时 62 秒']]


# ====================================================================
# PDF 字体与分页
# ====================================================================
@pytest.mark.skipif(not gt.HAS_REPORTLAB, reason='reportlab 未安装')
class TestPdfFontsAndPaging:
    def test_a_long_table_starts_right_under_its_heading(self, tmp_path):
        """回归:标题曾带着整张表跳到下一页,第一页几乎全白。"""
        gt._import_reportlab()
        styles = gt._rl_styles()
        section = [gt._Heading('H'), gt._TableBlock(['a', 'b'], [[gt._Cell(f'row{i}'), gt._Cell('x')] for i in range(20)], (1, 1))]
        doc = gt._rl_doc(str(tmp_path / 'a.pdf'), pagesize=gt._rl_a4)
        seen = []
        table_class = gt._rl_table
        draw = table_class.drawOn
        table_class.drawOn = lambda self, canv, *a, **k: (seen.append(canv.getPageNumber()), draw(self, canv, *a, **k))[1]
        try:
            doc.build(gt._pdf_render_blocks(section * 2, styles))
        finally:
            table_class.drawOn = draw
        assert seen == [1, 1, 2]           # 第二张表从第一页剩下的地方开始,再续到第二页

    def font(self, monkeypatch):
        for regular, bold in self.system_fonts:
            if os.path.isfile(regular[0]) and os.path.isfile(bold[0]):
                monkeypatch.setattr(gt, '_PDF_SYSTEM_FONTS', ((regular, bold),))
                return
        pytest.skip('这台电脑没有可以嵌入的中文字体')

    system_fonts = gt._PDF_SYSTEM_FONTS

    def test_system_font_is_embedded_with_real_bold(self, monkeypatch, tmp_path):
        self.font(monkeypatch)
        assert gt._register_pdf_cjk_font() == 'SpyEyesCJK'
        assert gt._pdf_para_text('邮箱 a', bold=True).startswith('<font name="SpyEyesCJK-Bold">邮箱')
        assert gt._pdf_para_text('邮箱').count('<font') == 0
        assert gt._pdf_para_text('📜🤖 Blurb') == '<font name="Helvetica">Blurb</font>'       # 字体里没有的字去掉,不画方框
        assert gt._pdf_para_text('共 ') == '共<font name="Helvetica"> </font>'                 # 段与段之间的空格要留着
        out = tmp_path / 'r.pdf'
        assert gt._to_pdf('whois_example.com', whois_data(), str(out)) is None
        assert b'/FontFile2' in out.read_bytes()

    def test_broken_font_file_falls_back_to_the_built_in_one(self, monkeypatch, tmp_path):
        bad = tmp_path / 'bad.ttf'
        bad.write_bytes(b'not a font')
        monkeypatch.setattr(gt, '_PDF_SYSTEM_FONTS', (((str(bad), 0), (str(bad), 0)),))
        assert gt._register_pdf_cjk_font() == 'STSong-Light' and gt._PDF_FONT_BOLD == ''
        assert gt._pdf_para_text('邮箱', bold=True) == '邮箱'


class TestPlaceText:
    """回归:英文报告里写成「United States San Francisco」。"""
    INFO = {'country_code': 'US', 'country': 'United States', 'city': 'San Francisco'}

    @pytest.mark.parametrize('lang, expected', [('zh', '美国 San Francisco'), ('en', 'San Francisco, United States')])
    def test_order_follows_the_language(self, lang, expected):
        gt.set_lang(lang)
        assert gt._place_text(self.INFO) == expected

    @pytest.mark.parametrize('info, expected', [({'city': 'Nuremberg'}, 'Nuremberg'), ({'country': 'Germany'}, 'Germany'), ({}, '')])
    def test_missing_parts(self, info, expected):
        gt.set_lang('en')
        assert gt._place_text(info) == expected
