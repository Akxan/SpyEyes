"""域名信息:RDAP 注册信息、WHOIS 补缺、服务器 / DNS / 邮件供应商识别。

样本按真实响应的结构裁剪(.com / .org 注册局、注册商、Nominet、AFNIC、Registro.br)。全部走替身,没有真实网络。
"""
import json
import os
import sys
import time
from types import SimpleNamespace

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spyeyes as gt  # noqa: E402

ORG = 'https://rdap.publicinterestregistry.org/rdap/'
COM = 'https://rdap.verisign.com/com/v1/'
GANDI = 'https://rdap.gandi.net/domain/python.org'


def response(status=200, body='') -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp._content = (body if isinstance(body, str) else json.dumps(body)).encode()
    resp.encoding = 'utf-8'
    return resp


def card(**props) -> list:
    """{'fn': 'X', 'adr': (params, value)} → jCard。"""
    rows = [['version', {}, 'text', '4.0']]
    for name, value in props.items():
        params, value = value if isinstance(value, tuple) else ({}, value)
        rows.append([name, params, 'text', value])
    return ['vcard', rows]


def entity(*roles, ids=None, children=None, **props) -> dict:
    out: dict = {'roles': list(roles), 'vcardArray': card(**props)}
    if ids:
        out['publicIds'] = [{'type': 'IANA Registrar ID', 'identifier': ids}]
    if children:
        out['entities'] = children
    return out


REGISTRY = {
    'ldhName': 'PYTHON.ORG',
    'status': ['client transfer prohibited'],
    'events': [
        {'eventAction': 'transfer', 'eventDate': '2013-06-15T23:18:08.545Z'},
        {'eventAction': 'expiration', 'eventDate': '2033-03-28T05:00:00Z'},
        {'eventAction': 'registration', 'eventDate': '1995-03-27T05:00:00.545Z'},
        {'eventAction': 'last changed', 'eventDate': '2026-08-12T05:01:11.536Z'},
        {'eventAction': 'last update of RDAP database', 'eventDate': '2027-01-01T22:13:23.838Z'}],
    'nameservers': [{'ldhName': 'NS-1134.awsdns-13.org'}, {'ldhName': 'ns-2046.awsdns-63.co.uk.'}],
    'secureDNS': {'delegationSigned': False},
    'links': [{'rel': 'self', 'href': f'{ORG}domain/python.org'}, {'rel': 'related', 'href': GANDI}],
    'entities': [entity('registrar', ids='81', fn='Gandi SAS', children=[
        entity('abuse', fn='', tel=({'type': 'voice'}, 'tel:+33.170377661'), email='abuse@support.gandi.net')])],
}
REGISTRAR = {
    'ldhName': 'python.org',
    'events': [{'eventAction': 'registration', 'eventDate': '1999-09-09T00:00:00Z'}],
    'entities': [
        entity('registrar', fn='GANDI (registrar copy)'),
        entity('registrant', fn='REDACTED FOR PRIVACY', org='Python Software Foundation', email='psf@contact.gandi.net',
               tel=({'type': ['voice']}, 'tel:+1.5035550100'),
               adr=({'cc': 'US'}, ['', '', 'REDACTED FOR PRIVACY', 'Beaverton', 'Oregon', '97008', '']))],
}


@pytest.fixture
def web(monkeypatch):
    """{地址: 响应 / None} 替身;没登记的地址直接报错。记录访问过的地址。"""
    pages: dict = {}
    calls: list = []

    def fake_get(url, **kwargs):
        calls.append(url)
        if url not in pages:
            raise AssertionError(f'没料到的请求: {url}')
        return pages[url]

    monkeypatch.setattr(gt, 'safe_get', fake_get)
    return SimpleNamespace(pages=pages, calls=calls)


@pytest.fixture
def servers(monkeypatch):
    """预置对照表,不走下载。"""
    monkeypatch.setattr(gt, '_RDAP_SERVERS', {'org': ORG, 'com': COM, 'uk': 'https://rdap.nominet.uk/uk/'})


@pytest.fixture
def no_whois(monkeypatch):
    """WHOIS 一查就记录并失败。"""
    calls: list = []

    def fake(domain):
        calls.append(domain)
        return None, 'port 43 blocked'

    monkeypatch.setattr(gt, '_whois_query', fake)
    return calls


class TestRegistrableDomain:
    @pytest.mark.parametrize('host, expected', [
        ('python.org', 'python.org'), ('www.python.org', 'python.org'), ('a.b.bbc.co.uk', 'bbc.co.uk'),
        ('_dmarc.python.org', 'python.org'), ('x.y.xn--fiqs8s', 'y.xn--fiqs8s'), ('8.8.8.8', '8.8.8.8')])
    def test_strips_subdomains(self, host, expected):
        assert gt._registrable_domain(host) == expected


class TestRdapServers:
    BOOT = {'services': [[['COM', 'net'], ['http://old.example/', 'https://rdap.verisign.com/com/v1']],
                         [['org'], [ORG]], [['plain'], ['http://plain.example/']]]}

    def test_downloads_once_and_writes_the_cache(self, web):
        web.pages[gt.RDAP_BOOTSTRAP_URL] = response(body=self.BOOT)
        expected = {'com': COM, 'net': COM, 'org': ORG}            # 只认 https,结尾补斜杠
        assert gt._rdap_servers() == expected
        assert gt._rdap_servers() == expected
        assert web.calls == [gt.RDAP_BOOTSTRAP_URL]
        with open(gt.RDAP_CACHE_FILE, encoding='utf-8') as f:
            assert json.load(f)['servers'] == expected

    def write_cache(self, age, servers=None):
        gt._write_json_atomic(gt.RDAP_CACHE_FILE, {'fetched_at': time.time() - age, 'servers': servers or {'org': ORG}})

    def test_fresh_cache_needs_no_network(self, web):
        self.write_cache(3600)
        assert gt._rdap_servers() == {'org': ORG}
        assert web.calls == []

    def test_expired_cache_is_refreshed(self, web):
        self.write_cache(gt.RDAP_CACHE_TTL + 60)
        web.pages[gt.RDAP_BOOTSTRAP_URL] = response(body=self.BOOT)
        assert gt._rdap_servers()['com'] == COM

    def test_expired_cache_still_used_when_download_fails(self, web):
        self.write_cache(gt.RDAP_CACHE_TTL + 60)
        web.pages[gt.RDAP_BOOTSTRAP_URL] = None
        assert gt._rdap_servers() == {'org': ORG}

    def test_failure_is_not_remembered(self, web):
        web.pages[gt.RDAP_BOOTSTRAP_URL] = response(503)
        assert gt._rdap_servers() == {}
        web.pages[gt.RDAP_BOOTSTRAP_URL] = response(body=self.BOOT)
        assert gt._rdap_servers()['org'] == ORG

    @pytest.mark.parametrize('content', ['not json', '[]', '{"servers": 5}', '{"servers": {"org": "http://x/"}, "fetched_at": 1}'])
    def test_damaged_cache_is_replaced(self, web, content):
        os.makedirs(os.path.dirname(gt.RDAP_CACHE_FILE), exist_ok=True)
        with open(gt.RDAP_CACHE_FILE, 'w', encoding='utf-8') as f:
            f.write(content)
        web.pages[gt.RDAP_BOOTSTRAP_URL] = response(body=self.BOOT)
        assert gt._rdap_servers()['org'] == ORG


class TestRdapQuery:
    def test_registry_plus_registrar(self, web, servers):
        web.pages.update({f'{ORG}domain/python.org': response(body=REGISTRY), GANDI: response(body=REGISTRAR)})
        info, reason = gt._rdap_query('python.org')
        assert reason is None
        assert info == {
            'domain': 'python.org', 'registrar': 'Gandi SAS', 'registrar_id': '81',
            'org': 'Python Software Foundation', 'country': 'US', 'address': 'Beaverton, Oregon, 97008',
            'registrant_phone': '+1.5035550100', 'emails': ['psf@contact.gandi.net'],
            'creation_date': '1995-03-27 05:00:00', 'expiration_date': '2033-03-28 05:00:00',   # 注册局的为准
            'updated_date': '2026-08-12 05:01:11', 'status': ['clientTransferProhibited'], 'dnssec': False,
            'name_servers': ['ns-1134.awsdns-13.org', 'ns-2046.awsdns-63.co.uk'],
            'abuse_email': 'abuse@support.gandi.net', 'abuse_phone': '+33.170377661'}

    def test_registrar_failure_keeps_the_registry_answer(self, web, servers):
        web.pages.update({f'{ORG}domain/python.org': response(body=REGISTRY), GANDI: None})
        info, reason = gt._rdap_query('python.org')
        assert (info['registrar'], reason, 'org' in info) == ('Gandi SAS', None, False)

    def test_registrar_not_asked_when_registrant_is_known(self, web, servers):
        data = {**REGISTRY, 'entities': [*REGISTRY['entities'], entity('registrant', fn='AFNIC')]}
        web.pages[f'{ORG}domain/python.org'] = response(body=data)
        assert gt._rdap_query('python.org')[0]['registrant'] == 'AFNIC'
        assert web.calls == [f'{ORG}domain/python.org']

    @pytest.mark.parametrize('href', [
        'http://rdap.gandi.net/domain/x', 'https://127.0.0.1/x', 'https://[::1]/x', 'https://localhost/x',
        'https://printer.local/x', 'https://2130706433/x', 'file:///etc/passwd', 'https://[bad', None, 7])
    def test_registrar_link_must_be_public_https(self, href):
        assert gt._rdap_registrar_url({'links': [{'rel': 'related', 'href': href}]}) is None

    def test_tld_without_rdap(self, web, servers):
        assert gt._rdap_query('example.cn') == (None, 'rdap_unsupported')
        assert web.calls == []

    def test_private_suffix_falls_back_to_the_parent(self, web, servers):
        web.pages.update({f'{COM}domain/foo.blogspot.com': response(404),
                          f'{COM}domain/blogspot.com': response(body={**REGISTRY, 'ldhName': 'BLOGSPOT.COM', 'links': []})})
        assert gt._rdap_query('foo.blogspot.com')[0]['domain'] == 'blogspot.com'

    @pytest.mark.parametrize('resp, reason', [
        (None, 'network'), (response(404), 'not_found'), (response(429), 'rate_limited'), (response(502), 'http_502'),
        (response(body='<html>'), 'bad_response'), (response(body=[1]), 'bad_response')])
    def test_failure_reasons(self, web, servers, resp, reason):
        web.pages[f'{COM}domain/x.com'] = resp
        assert gt._rdap_query('x.com') == (None, reason)

    def test_public_redirector_404_does_not_mean_unregistered(self, web, monkeypatch):
        """拿不到对照表时走 rdap.org,它对不认识的后缀也回 404。"""
        monkeypatch.setattr(gt, '_rdap_servers', dict)
        web.pages['https://rdap.org/domain/baidu.cn'] = response(404)
        assert gt._rdap_query('baidu.cn') == (None, 'rdap_unsupported')


class TestParseRdap:
    def test_company_registrant(self):
        """Registro.br:kind=org 时 fn 就是公司名。"""
        info = gt._parse_rdap({'entities': [entity('registrant', kind='org', fn='Universo Online S.A.')]})
        assert info == {'org': 'Universo Online S.A.'}

    def test_hidden_registrant(self):
        """Nominet:名字留空、邮箱写 redacted@。"""
        info = gt._parse_rdap({'entities': [entity('registrant', fn='', email='redacted@nominet.uk')]})
        assert info == {'registrant_privacy': 'redacted'}

    def test_privacy_company_is_marked(self):
        info = gt._parse_rdap({'entities': [entity('registrant', fn='Registration Private', org='Domains By Proxy, LLC')]})
        assert info == {'registrant': 'Registration Private', 'org': 'Domains By Proxy, LLC', 'registrant_privacy': 'proxy'}

    def test_ordinary_company_with_privacy_in_its_name(self):
        info = gt._parse_rdap({'entities': [entity('registrant', fn='Privacy International')]})
        assert info == {'registrant': 'Privacy International'}

    def test_fax_and_contact_form_are_not_contacts(self):
        info = gt._parse_rdap({'entities': [entity(
            'registrant', fn='Ann', tel=({'type': 'fax'}, 'tel:+1.1'), email='https://registrar.example/contact')]})
        assert info == {'registrant': 'Ann'}

    def test_address_lines_and_label(self):
        street = entity('registrant', adr=({'cc': 'FR'}, ['', '', ['AFNIC', '7 avenue'], 'Guyancourt', '', '78280', '']))
        label = entity('registrant', adr=({'label': '1 Main St\nTown'}, ['', '', '', '', '', '', 'Canada']))
        assert gt._parse_rdap({'entities': [street]}) == {'address': 'AFNIC, 7 avenue, Guyancourt, 78280', 'country': 'FR'}
        assert gt._parse_rdap({'entities': [label]}) == {'address': '1 Main St Town', 'country': 'Canada'}

    @pytest.mark.parametrize('value, expected', [
        ('2020-01-02T03:04:05Z', '2020-01-02 03:04:05'), ('2020-01-02T03:04:05.123+08:00', '2020-01-01 19:04:05'),
        ('2020-01-02T03:04:05-0530', '2020-01-02 08:34:05'), ('2020-01-02', '2020-01-02'),
        ('2020-13-45T99:00:00Z', None), ('soon', None), (None, None)])
    def test_dates(self, value, expected):
        assert gt._rdap_date(value) == expected

    def test_active_status(self):
        assert gt._parse_rdap({'status': ['active', 'server hold', '', 5]})['status'][:2] == ['ok', 'serverHold']

    @pytest.mark.parametrize('junk', [None, 5, 'x', [], {}, [None], [5], [{}], [[]], {'a': 1}])
    def test_unexpected_shapes_do_not_crash(self, junk):
        for key in ('entities', 'events', 'nameservers', 'secureDNS', 'status', 'links', 'ldhName'):
            gt._parse_rdap({key: junk})
        for key in ('roles', 'vcardArray', 'publicIds', 'entities'):
            gt._parse_rdap({'entities': [{'roles': ['registrar'], key: junk}]})
        gt._parse_rdap({'entities': [{'roles': ['registrant'], 'vcardArray': ['vcard', [['adr', junk, 'text', junk]]]}]})
        assert gt._rdap_registrar_url({'links': junk}) is None


FULL = {'domain': 'python.org', 'registrar': 'Gandi SAS', 'creation_date': '1995-03-27 05:00:00',
        'name_servers': ['ns1.python.org'], 'emails': ['psf@contact.gandi.net'], 'abuse_email': 'abuse@gandi.net'}


class TestWhoisLookup:
    def rdap(self, monkeypatch, info, reason=None):
        monkeypatch.setattr(gt, '_rdap_query', lambda d: (info, reason))

    def test_whois_is_skipped_when_rdap_is_complete(self, monkeypatch, no_whois):
        self.rdap(monkeypatch, FULL)
        result = gt.whois_lookup('www.python.org', providers=False)
        assert no_whois == []
        assert (result['domain'], result['sources'], result['country']) == ('python.org', ['RDAP'], None)

    def test_whois_fills_the_gaps(self, monkeypatch):
        self.rdap(monkeypatch, {k: v for k, v in FULL.items() if k != 'registrar'})
        who = {'registrar': 'From WHOIS', 'creation_date': '1111-11-11', 'country': 'US',
               'emails': ['Abuse@gandi.net', 'owner@python.org']}
        monkeypatch.setattr(gt, '_whois_query', lambda d: (who, None))
        result = gt.whois_lookup('python.org', providers=False)
        assert (result['registrar'], result['country'], result['creation_date']) == ('From WHOIS', 'US', '1995-03-27 05:00:00')
        assert result['emails'] == ['psf@contact.gandi.net', 'owner@python.org']      # 投诉邮箱单列,不混进联系人
        assert result['sources'] == ['RDAP', 'WHOIS']

    def test_hidden_on_one_side_known_on_the_other(self, monkeypatch):
        self.rdap(monkeypatch, {'registrar': 'R', 'registrant_privacy': 'redacted'})
        monkeypatch.setattr(gt, '_whois_query', lambda d: ({'org': 'Real Owner'}, None))
        result = gt.whois_lookup('python.org', providers=False)
        assert (result['org'], 'registrant_privacy' in result) == ('Real Owner', False)

    def test_both_fail_says_why(self, monkeypatch, no_whois):
        self.rdap(monkeypatch, None, 'rdap_unsupported')
        assert gt.whois_lookup('baidu.cn', providers=False) == {
            '_error': '注册信息查询失败。WHOIS：port 43 blocked；RDAP：该后缀不提供'}

    def test_failure_keeps_provider_info(self, monkeypatch, no_whois):
        self.rdap(monkeypatch, None, 'rdap_unsupported')
        monkeypatch.setattr(gt, '_domain_infrastructure', lambda host, base: {'dns_provider': 'X', 'name_servers': ['n']})
        result = gt.whois_lookup('baidu.cn')
        assert (result['dns_provider'], '_error' in result) == ('X', True)

    def test_unregistered(self, monkeypatch, no_whois):
        self.rdap(monkeypatch, None, 'not_found')
        monkeypatch.setattr(gt, '_domain_infrastructure', lambda host, base: {'mail_provider': '未开通邮箱'})
        assert gt.whois_lookup('nope-nope.com') == {'_error': '注册局没有 nope-nope.com 的记录，很可能还没有人注册'}
        assert no_whois == ['nope-nope.com']           # 下结论前让 WHOIS 再确认一次

    def test_live_name_servers_replace_missing_ones(self, monkeypatch, no_whois):
        infra = {'name_servers': ['live.ns'], 'dns_provider': 'X'}
        monkeypatch.setattr(gt, '_domain_infrastructure', lambda host, base: dict(infra))
        self.rdap(monkeypatch, FULL)
        assert gt.whois_lookup('python.org')['name_servers'] == ['ns1.python.org']
        self.rdap(monkeypatch, {k: v for k, v in FULL.items() if k != 'name_servers'})
        assert gt.whois_lookup('python.org')['name_servers'] == ['live.ns']

    def test_infrastructure_gets_the_host_as_typed(self, monkeypatch, no_whois):
        seen = []
        monkeypatch.setattr(gt, '_domain_infrastructure', lambda *a: seen.append(a) or {})
        self.rdap(monkeypatch, FULL)
        gt.whois_lookup('WWW.Python.org')
        assert seen == [('www.python.org', 'python.org')]

    def test_email_source_skips_the_provider_queries(self, monkeypatch, no_whois):
        self.rdap(monkeypatch, {**FULL, 'emails': ['owner@python.org']})
        monkeypatch.setattr(gt, '_domain_infrastructure', lambda *a: pytest.fail('不该查供应商'))
        monkeypatch.setattr(gt, 'HAS_WHOIS', False)     # 没装 python-whois 时 RDAP 照样可用
        assert gt._emails_from_whois('python.org') == {'owner@python.org'}


class TestWhoisQuery:
    def entry(self, **kw):
        return type('Entry', (), kw)()

    def ask(self, monkeypatch, result):
        def fake(domain):
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(gt.whois, 'whois', fake)
        return gt._whois_query('x.cn')

    def test_contact_fields(self, monkeypatch):
        info, _ = self.ask(monkeypatch, self.entry(
            registrar='阿里云', name='张三', org='REDACTED FOR PRIVACY', address=['1 Road', 'Hangzhou'], dnssec='unsigned'))
        assert info == {'registrar': '阿里云', 'registrant': '张三', 'address': '1 Road, Hangzhou', 'dnssec': False}

    def test_signed_dnssec(self, monkeypatch):
        assert self.ask(monkeypatch, self.entry(registrar='R', dnssec='signedDelegation'))[0]['dnssec'] is True

    def test_empty_answer_is_a_failure(self, monkeypatch):
        assert self.ask(monkeypatch, self.entry(domain_name='x.cn')) == (None, gt.t('whois.no_data'))
        blocked = RuntimeError('Whois command returned no output')
        assert self.ask(monkeypatch, blocked) == (None, '服务器没有返回数据（可能是你的网络拦截了 43 端口）')

    def test_not_found(self, monkeypatch):
        error = type('WhoisDomainNotFoundError', (Exception,), {})('No match')
        assert self.ask(monkeypatch, error) == (None, 'not_found')

    def test_other_errors_are_flattened(self, monkeypatch):
        assert self.ask(monkeypatch, RuntimeError('line1\n  line2')) == (None, 'line1 line2')


class TestProviders:
    @pytest.mark.parametrize('hosts, zh, en', [
        (['ada.ns.cloudflare.com'], 'Cloudflare', 'Cloudflare'),
        (['dns1.p08.nsone.net', 'ns-1283.awsdns-32.org', 'ns-421.awsdns-52.com'], 'NS1 (IBM) + Amazon Route 53',
         'NS1 (IBM) + Amazon Route 53'),
        (['dns7.hichina.com'], '阿里云 DNS', 'Alibaba Cloud DNS'),
        (['f1g1ns1.dnspod.net'], '腾讯云 DNSPod', 'DNSPod (Tencent Cloud)'),
        (['ns1.vercel-dns-3.com'], 'Vercel', 'Vercel'),
        (['NS1.example.com'], '自建（example.com）', 'Self-hosted (example.com)'),
        (['ns1.small-host.net'], 'small-host.net', 'small-host.net'),
        (['ns1.notcloudflare.com'], 'notcloudflare.com', 'notcloudflare.com'),
        ([], None, None)])
    def test_dns(self, hosts, zh, en):
        assert gt._provider_of_hosts(hosts, 'example.com', gt._DNS_PROVIDERS) == zh
        gt.set_lang('en')
        assert gt._provider_of_hosts(hosts, 'example.com', gt._DNS_PROVIDERS) == en

    @pytest.mark.parametrize('host, expected', [
        ('aspmx.l.google.com', 'Google Workspace'), ('x-com.mail.protection.outlook.com', 'Microsoft 365'),
        ('mxbiz1.qq.com', '腾讯企业邮'), ('mx1.qiye.aliyun.com', '阿里企业邮箱'), ('163mx01.mxmail.netease.com', '网易企业邮箱'),
        ('mx1.feishu.cn', '飞书邮箱'), ('mxa-001.pphosted.com', 'Proofpoint（邮件安全网关）'), ('mx.zoho.eu', 'Zoho Mail'),
        ('route1.mx.cloudflare.net', 'Cloudflare Email Routing')])
    def test_mail(self, host, expected):
        assert gt._provider_of_hosts([host], 'example.com', gt._MAIL_PROVIDERS) == expected

    def test_every_rule_is_a_valid_pattern_with_both_names(self):
        import re
        for rules in (gt._DNS_PROVIDERS, gt._MAIL_PROVIDERS, gt._CDN_PROVIDERS):
            for pattern, en, zh in rules:
                re.compile(pattern)
                assert pattern.startswith(r'\.') and en.isascii() and (zh is None or zh != en)


class TestInfrastructure:
    @pytest.fixture
    def net(self, monkeypatch):
        """a / cname / ns / mx / ip 五张表拼出的假网络。"""
        box = SimpleNamespace(a={}, cname={}, ns=[], mx={'domain': 'example.com', 'records': []}, ip={}, looked_up=[])
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda h, *a: {
            'host': h, 'alive': h in box.a, 'a': box.a.get(h, []), 'aaaa': [], 'cname': box.cname.get(h)})
        monkeypatch.setattr(gt, '_resolve_name_servers', lambda d: box.ns)
        monkeypatch.setattr(gt, 'mx_lookup', lambda d: box.mx)

        def track_ip(ip):
            box.looked_up.append(ip)
            return box.ip.get(ip, {'_error': 'down'})
        monkeypatch.setattr(gt, 'track_ip', track_ip)
        return box

    OVH = {'country_code': 'FR', 'country': 'France', 'city': 'Gravelines',
           'connection': {'asn': 16276, 'org': 'OVH SAS', 'isp': 'OVH'}}

    def test_plain_server(self, net):
        net.a['example.com'], net.ip['51.178.83.21'] = ['51.178.83.21'], self.OVH
        net.ns = ['ns1.dns-parking.com']
        net.mx = {'provider': 'Google Workspace', 'records': [{'preference': 1, 'exchange': 'aspmx.l.google.com'}]}
        assert gt._domain_infrastructure('example.com', 'example.com') == {
            'servers': [{'ip': '51.178.83.21', 'provider': 'OVH SAS', 'asn': 16276, 'country_code': 'FR',
                         'country': 'France', 'city': 'Gravelines'}],
            'dns_provider': 'Hostinger', 'mail_provider': 'Google Workspace',
            'mail_servers': ['aspmx.l.google.com'], 'name_servers': ['ns1.dns-parking.com']}

    def test_www_is_tried_when_the_apex_has_no_address(self, net):
        net.a['www.example.com'] = ['51.178.83.21']
        infra = gt._domain_infrastructure('example.com', 'example.com')
        assert (infra['server_host'], infra['servers'][0]['ip']) == ('www.example.com', '51.178.83.21')

    def test_cdn_from_cname_chain(self, net):
        net.a['www.example.com'] = ['155.102.46.10']
        net.cname['www.example.com'] = 'www.example.com.cdn.example.net → www.example.com.w.kunlunsl.com'
        assert gt._domain_infrastructure('www.example.com', 'example.com')['cdn'] == '阿里云 CDN'

    def test_cdn_from_asn(self, net):
        net.a['example.com'] = ['104.16.1.1']
        net.ip['104.16.1.1'] = {'connection': {'asn': 13335, 'org': 'Cloudflare, Inc.'}}
        assert gt._domain_infrastructure('example.com', 'example.com')['cdn'] == 'Cloudflare'

    def test_private_address_is_not_sent_to_the_lookup_service(self, net):
        net.a['example.com'] = ['198.18.0.5', '10.0.0.1']
        infra = gt._domain_infrastructure('example.com', 'example.com')
        assert [s['provider'] for s in infra['servers']] == ['内网 / 保留地址'] * 2
        assert net.looked_up == []

    def test_failed_ip_lookup_keeps_the_address(self, net):
        net.a['example.com'] = ['51.178.83.21']
        server = gt._domain_infrastructure('example.com', 'example.com')['servers'][0]
        assert (server['ip'], server['provider']) == ('51.178.83.21', None)

    def test_number_of_lookups_is_capped(self, net):
        net.a['example.com'] = [f'51.178.83.{i}' for i in range(20)]
        gt._domain_infrastructure('example.com', 'example.com')
        assert sorted(net.looked_up) == sorted(f'51.178.83.{i}' for i in range(gt.WHOIS_MAX_SERVER_IPS))

    @pytest.mark.parametrize('mx, expected', [
        ({'_error': 'x', '_error_kind': gt.MX_ERR_NO_MX}, '未开通邮箱（这个域名不收邮件）'),
        ({'_error': 'x', '_error_kind': gt.MX_ERR_NULL_MX}, '未开通邮箱（这个域名不收邮件）'),
        ({'_error': 'timeout', '_error_kind': gt.MX_ERR_DNS_FAILED}, None)])                     # 没查到 ≠ 没有
    def test_no_mail(self, net, mx, expected):
        net.mx = mx
        assert gt._domain_infrastructure('example.com', 'example.com').get('mail_provider') == expected

    def test_without_dnspython(self, monkeypatch):
        monkeypatch.setattr(gt, 'HAS_DNS', False)
        assert gt._domain_infrastructure('example.com', 'example.com') == {}


class TestTrackIpShape:
    def test_non_object_json(self, monkeypatch):
        monkeypatch.setattr(gt, 'safe_get', lambda url, **kw: response(body=[1]))
        assert gt.track_ip('8.8.8.8') == {'_error': gt.t('err.non_json')}


class TestDisplay:
    FASTLY = {'provider': 'Fastly, Inc.', 'asn': 54113, 'country_code': 'US', 'country': 'United States'}

    def data(self, **over):
        return {**dict.fromkeys(k for k, _, optional in gt._WHOIS_FIELDS if not optional), **FULL, **over}

    def test_servers_are_grouped_by_company(self):
        servers = [{'ip': '1.1.1.1', **self.FASTLY}, {'ip': '9.9.9.9'}, {'ip': '2.2.2.2', **self.FASTLY}]
        assert gt._server_lines(servers) == [
            'Fastly, Inc. (AS54113) · 美国 (United States) — 1.1.1.1, 2.2.2.2', '9.9.9.9']

    def test_sections_and_alignment(self, capsys):
        gt.print_whois(self.data(servers=[{'ip': '1.1.1.1', **self.FASTLY}, {'ip': '9.9.9.9', 'provider': 'Quad9'}],
                                 cdn='Fastly', dnssec=True, sources=['RDAP']))
        lines = capsys.readouterr().out.splitlines()
        assert lines.index(' 服务器与供应商') > lines.index(' DNSSEC             : 已启用')
        at = next(i for i, line in enumerate(lines) if line.startswith(' 服务器  '))
        assert lines[at] == ' 服务器             : Fastly, Inc. (AS54113) · 美国 (United States) — 1.1.1.1'
        assert lines[at + 1] == ' ' * 22 + 'Quad9 — 9.9.9.9'
        assert gt.display_width(lines[at].split('Fastly')[0]) == 22
        assert lines[at + 2] == ' CDN / 平台         : Fastly（上面的服务器是它的节点，真实源站被隐藏）'

    @pytest.mark.parametrize('over, expected', [
        ({'registrant_privacy': 'redacted'}, '(已隐藏：隐私保护)'),
        ({'registrant_privacy': 'proxy', 'org': 'Domains By Proxy, LLC'}, 'Domains By Proxy, LLC（隐私代理，不是真正的所有人）'),
        ({'registrant': 'Ann'}, 'Ann'), ({}, '(未公开)')])
    def test_registrant(self, over, expected):
        assert dict(gt._whois_rows(self.data(**over)))['负责人'] == expected

    def test_optional_fields_are_left_out(self):
        labels = [label for label, _ in gt._whois_rows(self.data(org='Known Company'))]
        assert '负责人' not in labels and '服务器' not in labels and '国家' in labels

    def test_error_with_providers(self, capsys):
        gt.print_whois({'_error': '查不到', 'dns_provider': '阿里云 DNS', 'name_servers': ['dns7.hichina.com']})
        lines = capsys.readouterr().out.splitlines()
        assert ' 查不到' in lines and ' DNS 供应商         : 阿里云 DNS' in lines
        assert not any('注册商' in line for line in lines)

    def test_error_alone_has_no_provider_section(self, capsys):
        gt.print_whois({'_error': '查不到'})
        assert '服务器与供应商' not in capsys.readouterr().out
