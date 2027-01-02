"""用户名判定规则:平台怎么问、怎么算「有」「没有」「不知道」。"""
import io
import json
import os
import re
import sys

import pytest
import requests
import urllib3

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spyeyes as gt  # noqa: E402


def response(status=200, body=b'', url='https://site.test/u/alice'):
    resp = requests.Response()
    resp.status_code, resp.raw, resp.url = status, io.BytesIO(body), url
    resp.raw.read = (lambda read: lambda n=-1, decode_content=False: read(n))(resp.raw.read)
    return resp


@pytest.fixture
def ask(monkeypatch):
    """ask(平台, 响应, 用户名) → (地址, 状态);ask.calls 记录请求过的 (地址, 请求头)。"""
    def run(platform, resp, name='alice'):
        monkeypatch.setattr(gt, 'safe_get', lambda url, **kw: run.calls.append((url, kw.get('headers'))) or resp)
        return gt._check_username(platform, name, 5)[1:]
    run.calls = []
    return run


def site(**kw):
    return gt.Platform('Site', 'https://site.test/u/{}', 'code', **kw)


class TestProbe:
    def test_asks_the_api_but_links_to_the_profile(self, ask):
        p = site(probe='https://api.site.test/users?name={}', headers=(('X-App', '1'),))
        assert ask(p, response()) == ('https://site.test/u/alice', gt.STATUS_FOUND)
        assert ask.calls == [('https://api.site.test/users?name=alice', {'X-App': '1'})]

    def test_declared_status_code_means_missing(self, ask):
        """Pinterest、TikTok 的接口用 400 表示没有这个用户;没声明的站点回 400 只能算没有答案。"""
        assert ask(site(absent=(400,)), response(400))[1] == gt.STATUS_NOT_FOUND
        assert ask(site(), response(400))[1] == gt.STATUS_WAF


class TestPatterns:
    def test_username_placeholder_is_filled_in(self, ask):
        """回归:规则里的 {username} 从来没有替换过,带占位符的规则永远匹配不上。"""
        p = site(must_contain=(b'"handle":"{username}"',))
        assert ask(p, response(body=b'{"handle":"Alice"}'))[1] == gt.STATUS_FOUND
        assert ask(p, response(body=b'{"handle":"bob"}'))[1] == gt.STATUS_NOT_FOUND

    def test_placeholder_works_in_not_found_too(self, ask):
        p = site(not_found=(b'no user {username}',))
        assert ask(p, response(body=b'No user ALICE here'))[1] == gt.STATUS_NOT_FOUND

    def test_non_english_capitals_in_rules(self, tmp_path, ask):
        """回归:规则按 Unicode 转小写、页面只按 ASCII 转小写,俄文站点的「用户不存在」提示从来没有匹配上过。"""
        path = tmp_path / 'p.json'
        path.write_text(json.dumps([{'name': 'S', 'url': 'https://s.test/{}', 'not_found': ['Пользователь НЕ найден'],
                                     'must_contain': []}]), encoding='utf-8')
        platform, = gt._load_platforms_json(str(path))
        assert ask(platform, response(body='<p>Пользователь НЕ найден</p>'.encode()))[1] == gt.STATUS_NOT_FOUND
        assert ask(platform, response(body='<p>Анна</p>'.encode()))[1] == gt.STATUS_FOUND

    def test_non_ascii_username(self, ask):
        p = site(must_contain=(b'"uname":"{username}"',))
        assert ask(p, response(body='{"uname":"老番茄"}'.encode()), '老番茄')[1] == gt.STATUS_FOUND

    def test_hit_only_platform_never_says_missing(self, ask):
        """Facebook 的公开页查不到,可能只是没公开 —— 不能断言没有这个人。"""
        p = site(must_contain=(b'embed_page',), hit_only=True)
        assert ask(p, response(body=b'embed_page'))[1] == gt.STATUS_FOUND
        assert ask(p, response(body=b'nothing'))[1] == gt.STATUS_WAF


class TestReadFailures:
    def test_timeout_while_reading_the_page_is_a_network_error(self, ask):
        """回归:响应头到了、正文读到一半超时,抛的是 urllib3 的异常,没人接,整次扫描跟着崩掉。"""
        resp = response()

        def read(*a, **kw):
            raise urllib3.exceptions.ReadTimeoutError(None, 'https://site.test', 'Read timed out.')
        resp.raw.read = read
        assert ask(site(must_contain=(b'x',)), resp)[1] == gt.STATUS_NETWORK_ERROR
        assert ask(site(), resp)[1] == gt.STATUS_NETWORK_ERROR


class TestRedirect:
    @pytest.mark.parametrize('final, status', [
        ('https://site.test/u/Alice/', gt.STATUS_FOUND),
        ('https://site.test/', gt.STATUS_NOT_FOUND)])
    def test_sent_away_from_the_profile(self, ask, final, status):
        assert ask(site(redirect=True), response(url=final))[1] == status

    def test_ignored_unless_declared(self, ask):
        assert ask(site(), response(url='https://site.test/profile/123'))[1] == gt.STATUS_FOUND


class TestSubdomainPlatforms:
    BLOG = gt.Platform('Blog', 'https://{}.blog.test', 'writing')

    @pytest.mark.parametrize('name', ['john.doe', '老番茄'])
    def test_names_that_cannot_be_a_subdomain_are_skipped(self, ask, name):
        assert ask(self.BLOG, response(), name) == (None, gt.STATUS_INVALID_USERNAME)
        assert ask.calls == []

    def test_dot_is_fine_in_a_path(self, ask):
        assert ask(site(), response(), 'john.doe')[1] == gt.STATUS_FOUND


class TestControlUsername:
    def test_letters_only_and_different_every_time(self):
        """带数字的乱码名在只许字母的站点会被直接判「没有」,复查就形同虚设。"""
        names = {gt._make_control_username() for _ in range(50)}
        assert len(names) == 50
        assert all(re.fullmatch(r'zq[a-z]{10}', n) for n in names)


class TestLoadExtraFields:
    def _load(self, tmp_path, **extra):
        path = tmp_path / 'p.json'
        path.write_text(json.dumps([{'name': 'S', 'url': 'https://s.test/{}', 'category': 'code', **extra}]), encoding='utf-8')
        return gt._load_platforms_json(str(path))[0]

    def test_all_fields(self, tmp_path):
        p = self._load(tmp_path, probe='https://api.s.test/{}', headers={'X-A': 'b'}, absent=[400], redirect=True, hit_only=True)
        assert p == gt.Platform('S', 'https://s.test/{}', 'code', probe='https://api.s.test/{}',
                                headers=(('X-A', 'b'),), absent=(400,), redirect=True, hit_only=True)

    def test_unverified_rules_cannot_prove_absence(self, tmp_path):
        """构建平台库时被站点拦住、没能实测的规则:找不到特征不等于没有这个用户。"""
        assert self._load(tmp_path, must_contain=['x'], unverified=True).hit_only is True

    def test_malformed_fields_are_dropped(self, tmp_path):
        p = self._load(tmp_path, probe='no placeholder', headers={'X-A': 'b\r\nHost: evil', 'X-B': 1}, absent='400', redirect='yes')
        assert p == gt.Platform('S', 'https://s.test/{}', 'code')


class TestQuickScan:
    def test_popular_is_curated_plus_the_best_known_verified_ones(self, monkeypatch):
        """回归:快速模式只去掉「其它」类,剩下一千多个无名论坛照扫。"""
        def p(name, **kw):
            return gt.Platform(name, f'https://{name}.test/{{}}', 'other', **kw)
        monkeypatch.setattr(gt, '_CURATED_PLATFORMS', [p('Mine', hit_only=True)])
        monkeypatch.setattr(gt, '_PLATFORMS_CACHE', [p('Mine', hit_only=True), p('Big'), p('Untested', hit_only=True), p('Mid'), p('Tiny')])
        monkeypatch.setattr(gt, 'QUICK_PLATFORM_COUNT', 3)
        monkeypatch.setattr(gt, 'safe_get', lambda *a, **kw: None)
        assert set(gt.track_username('alice', categories=['popular'], show_progress=False)) == {'Mine', 'Big', 'Mid', '_statuses', '_username'}

    def test_popular_combines_with_real_categories(self, monkeypatch):
        monkeypatch.setattr(gt, 'safe_get', lambda *a, **kw: None)
        scanned = gt.track_username('alice', categories=['popular', 'chinese'], show_progress=False)
        chinese = {p.name for p in gt.PLATFORMS if p.category == 'chinese'}
        assert chinese <= set(scanned) and 700 < len(scanned) - 2 < 760


class TestCuratedPlatforms:
    def test_every_template_can_be_filled(self):
        for p in gt._CURATED_PLATFORMS:
            for template in (p.url, p.probe or p.url):
                assert 'alice' in template.format('alice'), p.name

    def test_numeric_id_sites_are_not_listed(self):
        """这些站点的地址里是数字编号,拿用户名去拼永远查不到,报「未找到」就是误导。"""
        hosts = ' '.join(p.url for p in gt._CURATED_PLATFORMS)
        for host in ('my.hupu.com', 'nowcoder.com', 'jianshu.com', '36kr.com', 'juejin.cn', 'dianping.com', 'lihkg.com'):
            assert host not in hosts

    def test_same_site_is_listed_once(self):
        """回归:GitHub 出现三次(主页、/users/ 接口、Gists),同一个账号被算成三个命中。"""
        hosts = [re.sub(r'^(www|m)\.', '', p.url.split('/')[2]) for p in gt.PLATFORMS]
        for host in ('github.com', 'reddit.com', 'weibo.com', 'zhihu.com', 'gitlab.com', 'hub.docker.com'):
            assert hosts.count(host) <= 1, host


class TestHonestUsernameResults:
    """命中说明不了的事、没查出来的网站,都要明说。"""

    def scan(self, hits, total=200, **statuses):
        data = {f'Site{i}': f'https://s{i}.test/x' if i < hits else None for i in range(total)}
        return {**data, '_username': 'x', '_statuses': statuses}

    def test_common_names_are_called_out(self, capsys):
        assert gt._is_common_name(self.scan(41)) and not gt._is_common_name(self.scan(40))
        assert not gt._is_common_name(self.scan(40, total=65))          # 只扫几十个时比例说明不了什么
        gt.print_username_results(self.scan(90))
        out = capsys.readouterr().out
        assert '200 个平台里有 90 个已经有人用这个名字' in out and gt.t('username.same_person') not in out
        assert gt._same_person_text(self.scan(3)) == gt.t('username.same_person') and gt._same_person_text(self.scan(0)) == ''

    def test_blocked_big_sites_are_listed_with_links(self, capsys):
        """Instagram 拦住了查询 ≠ Instagram 上没有这个人。"""
        name = next(p.name for p in gt._CURATED_PLATFORMS if p.url == 'https://www.instagram.com/{}/')
        data = {name: None, 'GitHub': None, 'Nobody': None, '_username': 'alice',
                '_statuses': {name: gt.STATUS_WAF, 'GitHub': gt.STATUS_NOT_FOUND, 'Nobody': gt.STATUS_WAF}}
        url = 'https://www.instagram.com/alice/'
        assert gt._unanswered_platforms(data) == [(name, url, gt.STATUS_WAF)]     # 没名气的和明确没有的不列
        gt.print_username_results(data)
        assert url in capsys.readouterr().out
        for text in (gt._to_html('username_alice', data), gt._to_markdown('username_alice', data), gt._to_txt('username_alice', data),
                     gt._to_csv('username_alice', data)):
            assert url in text and gt.t('username.reason_waf') in text

    def test_show_all_does_not_list_them_twice(self, capsys):
        data = {'Instagram': None, '_username': 'alice', '_statuses': {'Instagram': gt.STATUS_WAF}}
        gt.print_username_results(data, show_all=True)
        assert gt.t('username.unanswered') not in capsys.readouterr().out

    def test_investigate_does_not_dump_accounts_of_a_common_name(self, capsys):
        data = {'target': 'x.com', 'tasks': {}, 'pivots': {'users': {
            'stan@x.com': {'local_part': 'stan', 'result': self.scan(90)}, 'kumar@x.com': {'local_part': 'kumar', 'result': self.scan(2)}}}}
        md = gt._to_markdown('investigate_x.com', data)
        gt.print_investigate(data)
        for text in (md, capsys.readouterr().out):
            assert '200 个平台里有 90 个有人用 stan' in text and 'https://s1.test/x' in text and 'https://s50.test/x' not in text


class TestEmailKind:
    @pytest.mark.parametrize('address, kind', [
        ('jane.doe@example.com', 'org'), ('info@example.com', 'role'), ('example-dev@example.com', 'role'),
        ('jane@GMAIL.com', 'free'), ('info@163.com', 'free'), ('x@mailinator.com', 'disposable')])
    def test_kind(self, address, kind, monkeypatch):
        monkeypatch.setattr(gt, 'mx_lookup', lambda d: {'domain': d, 'provider': 'P', 'records': []})
        result = gt.email_validate(address)
        assert (result['kind'], result['provider']) == (kind, 'P')
        assert gt.t(f'email.kind_{kind}') in gt._to_txt(f'email_{address}', result)

    def test_documentation_placeholders_are_not_emails(self):
        assert not gt._is_email_relevant('username@python.org', 'python.org')
        assert not gt._is_email_relevant('Firstname.Lastname@python.org', 'python.org')
        assert gt._is_email_relevant('guido@python.org', 'python.org')
