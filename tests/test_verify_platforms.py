"""tools/verify_platforms.py:从实测结果里挑「怎么判断有没有这个用户」。

规则挑错的代价很大 —— 真实账号被说成不存在,或者谁都算命中 —— 所以每种办法都要有测试。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), 'tools'))
import verify_platforms as vp  # noqa: E402

P = vp.Page


def _real(body=b'hi', code=200, url='https://s.test/u/{}', names=('alex', 'john'), **kw):
    return {n: P(code, url.format(n), body.replace(b'{}', n.encode()), **kw) for n in names}


def _fake(body=b'hi', code=200, url='https://s.test/u/{}', **kw):
    return {n: P(code, url.format(n), body.replace(b'{}', n.encode()), **kw) for n in vp.FAKE_NAMES}


class TestChooseRule:
    def test_status_code_is_enough(self):
        assert vp.choose_rule({}, _real(), _fake(code=404)) == ('ok', {'why': 'status', 'absent': []})

    def test_unusual_absent_code_is_recorded(self):
        assert vp.choose_rule({}, _real(), _fake(code=400)) == ('ok', {'why': 'status', 'absent': [400]})

    @pytest.mark.parametrize('code', [401, 403, 429, 503, 521, 999])
    def test_refusal_is_not_an_absent_signal(self, code):
        """乱码名稳定回 403 的站点,真实账号多半也是 403:那是不让看,不是没有。"""
        assert vp.choose_rule({}, _real(), _fake(code=code))[0] == 'blocked'

    def test_captcha_page_with_200_is_blocked(self):
        assert vp.choose_rule({}, _real(), _fake(blocked=True))[0] == 'blocked'

    def test_known_account_gone(self):
        assert vp.choose_rule({}, _real(code=404), _fake(code=404)) == ('gone', {})

    def test_known_account_refused(self):
        assert vp.choose_rule({}, _real(code=403), _fake(code=404)) == ('blocked', {})

    def test_connection_failure(self):
        fake = _fake(code=404)
        fake[vp.FAKE_NAMES[1]] = P(error='ConnectTimeout')
        assert vp.choose_rule({}, _real(), fake) == ('unreachable', {})
        assert vp.choose_rule({}, {'alex': P(error='x')}, _fake(code=404)) == ('unreachable', {})

    def test_expired_domain_or_certificate_is_dead_everywhere(self):
        fake = {vp.FAKE_NAMES[0]: P(error='dead')}
        assert vp.choose_rule({}, {'alex': P(error='skipped')}, fake) == ('dead', {})

    @pytest.mark.parametrize('message, error', [
        ("Failed to resolve 'x.test' ([Errno 8] nodename nor servname provided, or not known)", 'dead'),
        ('[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired', 'dead'),
        ('[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol', 'SSLError')])
    def test_which_errors_are_final(self, monkeypatch, message, error):
        class Session:
            def get(self, *a, **kw):
                raise vp.requests.exceptions.SSLError(message)
        monkeypatch.setattr(vp.spyeyes, '_get_session', Session)
        monkeypatch.setattr(vp.time, 'sleep', lambda s: None)
        assert vp.fetch_page('https://x.test/alex', {}).error == error

    def test_upstream_absent_text(self):
        rule = vp.choose_rule({'not_found': ['stale text', 'No Such User']}, _real(), _fake(b'sorry, no such user'))
        assert rule == ('ok', {'why': 'text', 'not_found': ['No Such User']})

    def test_absent_text_also_on_real_pages_is_useless(self):
        assert vp.choose_rule({'not_found': ['hi']}, _real(), _fake())[0] == 'same'

    def test_upstream_present_text_with_placeholder(self):
        rule = vp.choose_rule({'must_contain': ['"user":"{username}"']}, _real(b'{"user":"{}"}'.replace(b'{"', b'["', 1)), _fake())
        assert rule == ('ok', {'why': 'text', 'must_contain': ['"user":"{username}"']})

    def test_present_text_on_every_page_is_useless(self):
        """XenForo 之类的论坛指纹:每个页面都有,谁都会算命中。"""
        assert vp.choose_rule({'must_contain': ['xenforo']}, _real(b'xenforo'), _fake(b'xenforo'))[0] == 'same'

    def test_redirect_away_when_absent(self):
        assert vp.choose_rule({}, _real(), _fake(url='https://s.test/home')) == ('ok', {'why': 'redirect', 'redirect': True})

    def test_not_found_title(self):
        rule = vp.choose_rule({}, _real(b'<title>alex</title>'), _fake(b'<title>page not found</title>'))
        assert rule == ('ok', {'why': 'title', 'not_found': ['page not found']})

    def test_neutral_title_is_not_used(self):
        assert vp.choose_rule({}, _real(b'<title>alex</title>'), _fake(b'<title>welcome</title>'))[0] == 'same'

    def test_text_around_the_name_on_real_pages(self):
        rule = vp.choose_rule({}, _real(b'<h1 class="name">{}</h1>'), _fake(b'nobody here'))
        assert rule == ('ok', {'why': 'mined', 'must_contain': ['class="name">{username}</h1>']})

    def test_name_echoed_on_the_error_page_is_not_evidence(self):
        """搜索框里原样显示用户名的页面,不存在的名字也会出现。"""
        page = b'<input name="q" value="{}" />'
        assert vp.choose_rule({}, _real(page), _fake(page))[0] == 'same'

    def test_one_real_page_is_not_enough_to_mine(self):
        assert vp.choose_rule({}, _real(b'<h1 class="name">{}</h1>', names=('alex',)), _fake())[0] == 'same'


class TestVerifySite:
    def _site(self, **kw):
        return {'name': 'S', 'category': 'other', 'variants': [{'url': 'https://s.test/u/{}', **kw}]}

    def _serve(self, monkeypatch, answer):
        """answer(name) → Page;验收用同样的回答。"""
        calls: list = []

        def fetch(url, headers, attempts=2):
            calls.append(url)
            return answer(url.rsplit('/', 1)[-1])

        def check(platform, name, timeout):
            page = answer(name)
            return platform, None, vp.spyeyes.STATUS_FOUND if page.ok else vp.spyeyes.STATUS_NOT_FOUND
        monkeypatch.setattr(vp, 'fetch_page', fetch)
        monkeypatch.setattr(vp.spyeyes, '_check_username', check)
        return calls

    def test_good_site(self, monkeypatch):
        self._serve(monkeypatch, lambda n: P(200 if n in vp.COMMON_NAMES else 404))
        r = vp.verify_site(self._site(probe='https://s.test/u/{}', regex_check='[a-z0-9]+'))
        assert r == {'name': 'S', 'verdict': 'ok', 'why': 'status', 'entry': {
            'name': 'S', 'url': 'https://s.test/u/{}', 'category': 'other', 'regex_check': '[a-z0-9]+'}}

    def test_unreachable_site_gives_up_after_the_first_name(self, monkeypatch):
        calls = self._serve(monkeypatch, lambda n: P(error='ConnectTimeout'))
        assert vp.verify_site(self._site())['verdict'] == 'unreachable'
        assert len(calls) == 1

    def test_site_addressed_by_number_is_not_a_username_site(self, monkeypatch):
        self._serve(monkeypatch, lambda n: P(200 if n == '12345678' else 404))
        assert vp.verify_site(self._site(_known=['12345678']))['verdict'] == 'id_only'

    def test_rule_rejected_by_the_runtime_check(self, monkeypatch):
        self._serve(monkeypatch, lambda n: P(200 if n in vp.COMMON_NAMES else 404))
        monkeypatch.setattr(vp.spyeyes, '_check_username', lambda p, n, t: (p, None, vp.spyeyes.STATUS_FOUND))
        assert vp.verify_site(self._site())['verdict'] == 'rejected'

    def test_blocked_site_keeps_upstream_rules_marked_unverified(self, monkeypatch):
        self._serve(monkeypatch, lambda n: P(403))
        r = vp.verify_site(self._site(must_contain=['x'], not_found=['y']))
        assert r['verdict'] == 'blocked'
        assert r['entry'] == {'name': 'S', 'url': 'https://s.test/u/{}', 'category': 'other',
                              'not_found': ['y'], 'must_contain': ['x'], 'unverified': True}

    def test_upstream_format_rule_that_rejects_its_own_account_is_dropped(self, monkeypatch):
        self._serve(monkeypatch, lambda n: P(200 if n == 'Real.Name' else 404))
        r = vp.verify_site(self._site(regex_check='[a-z]{1,4}', _known=['Real.Name']))
        assert r['verdict'] == 'ok' and 'regex_check' not in r['entry']

    def test_one_broken_site_does_not_lose_the_others(self, monkeypatch):
        """回归:几千个网站测完,最后一个抛了意料之外的异常,前面的结果全部作废。"""
        def verify(site):
            if site['name'] == 'bad':
                raise RuntimeError('boom')
            return {'name': site['name'], 'verdict': 'ok'}
        monkeypatch.setattr(vp, 'verify_site', verify)
        got = vp._verify_shard(([{'name': 'a'}, {'name': 'bad'}, {'name': 'c'}], 2))
        assert [r['verdict'] for r in got] == ['ok', 'error', 'ok']

    def test_unreachable_sites_get_a_second_round(self, monkeypatch):
        rounds: list = []

        def verify_all(sites, processes, threads):
            rounds.append([s['name'] for s in sites])
            return [{'name': s['name'], 'verdict': 'unreachable' if s['name'] == 'b' and len(rounds) == 1 else 'ok'} for s in sites]
        monkeypatch.setattr(vp, '_verify_all', verify_all)
        got = vp.verify_sites([{'name': 'a'}, {'name': 'b'}, {'name': 'c'}])
        assert rounds == [['a', 'b', 'c'], ['b']]
        assert [(r['name'], r['verdict']) for r in got] == [('a', 'ok'), ('b', 'ok'), ('c', 'ok')]


@pytest.mark.parametrize('url, host', [
    ('https://www.s.test/u/{}', 's.test'), ('https://{}.tumblr.com', 'tumblr.com'), ('http://m.s.test/{}', 's.test'),
    ('https://forum.s.test/{}', 'forum.s.test')])
def test_site_host(url, host):
    assert vp.site_host(url) == host
