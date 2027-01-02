"""tools/build_platforms.py 单元测试。

覆盖纯函数（parse_maigret/sherlock/wmn、categorize、get_tld、merge_dedup、
atomic_write_json）以及关键的优先级语义。
"""
import json
import os
import sys
from unittest.mock import patch

import pytest

# 让 import 找到 tools/
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, 'tools'))

import build_platforms as bp  # noqa: E402


class TestGetTld:
    def test_basic(self):
        assert bp.get_tld('https://example.com/{}') == 'com'

    def test_two_level_known(self):
        assert bp.get_tld('https://example.com.cn/{}') == 'com.cn'

    def test_two_level_unknown_falls_back(self):
        # com.au 不在 TLD_CATEGORY 里 → 回退顶级 tld
        assert bp.get_tld('https://example.com.au/{}') == 'au'

    def test_invalid_url(self):
        assert bp.get_tld('not a url') == ''

    def test_empty(self):
        assert bp.get_tld('') == ''

    def test_single_part(self):
        assert bp.get_tld('http://localhost/{}') == ''


class TestCategorize:
    def test_adult_keyword_wins_over_social(self):
        # 'tinder' 是约会站，不应该被 'social' 类目误归
        assert bp.categorize('Tinder', 'https://tinder.com/{}') == 'adult'

    def test_chinese_keyword(self):
        assert bp.categorize('Weibo', 'https://weibo.com/{}') == 'chinese'

    def test_spanish_keyword(self):
        assert bp.categorize('Wallapop', 'https://wallapop.com/{}') == 'spanish'

    def test_tld_chinese(self):
        # 不在 keywords 里但 TLD 是 .com.cn
        assert bp.categorize('Random', 'https://example.com.cn/{}') == 'chinese'

    def test_tld_spanish(self):
        assert bp.categorize('Random', 'https://example.com.mx/{}') == 'spanish'

    def test_theme_code(self):
        assert bp.categorize('GitHub', 'https://github.com/{}') == 'code'

    def test_theme_social(self):
        assert bp.categorize('Facebook', 'https://facebook.com/{}') == 'social'

    def test_other_fallback(self):
        assert bp.categorize('Obscure', 'https://obscure-site-xyz.io/{}') == 'other'

    def test_adult_priority_over_chinese(self):
        # 即便 URL 含 .cn，pornhub 关键词也优先
        assert bp.categorize('PH-CN', 'https://pornhub.com.cn/{}') == 'adult'


class TestParseMaigret:
    def test_basic(self):
        raw = {'sites': {
            'GitHub': {
                'url': 'https://github.com/{username}',
                'absenceStrs': ['Not Found'],
                'presenseStrs': ['contributions'],
                'regexCheck': '^[a-z0-9-]+$',
            },
        }}
        result = bp.parse_maigret(raw)
        assert len(result) == 1
        item = result[0]
        assert item['name'] == 'GitHub'
        assert item['url'] == 'https://github.com/{}'
        assert item['not_found'] == ['Not Found']
        assert item['must_contain'] == ['contributions']
        assert item['regex_check'] == '^[a-z0-9-]+$'

    def test_disabled_skipped(self):
        raw = {'sites': {
            'Dead': {'url': 'https://dead.com/{username}', 'disabled': True},
        }}
        assert bp.parse_maigret(raw) == []

    def test_url_without_template_skipped(self):
        raw = {'sites': {
            'NoTemplate': {'url': 'https://example.com/profile'},
        }}
        assert bp.parse_maigret(raw) == []

    def test_max_patterns_truncated(self):
        raw = {'sites': {
            'Many': {
                'url': 'https://x.com/{username}',
                'absenceStrs': [f'p{i}' for i in range(bp.MAX_PATTERNS_PER_PLATFORM + 4)],
            },
        }}
        result = bp.parse_maigret(raw)
        assert len(result[0]['not_found']) == bp.MAX_PATTERNS_PER_PLATFORM

    def test_non_string_patterns_filtered(self):
        raw = {'sites': {
            'Mixed': {
                'url': 'https://x.com/{username}',
                'absenceStrs': ['valid', None, 123, ''],
            },
        }}
        result = bp.parse_maigret(raw)
        # None / 123 被过滤；空字符串保留（视为有效 str）
        assert all(isinstance(s, str) for s in result[0]['not_found'])

    def test_handles_no_sites_key(self):
        # 某些版本数据直接在顶层
        raw = {'X': {'url': 'https://x.com/{username}', 'absenceStrs': ['n']}}
        result = bp.parse_maigret(raw)
        assert len(result) == 1


class TestParseSherlock:
    def test_basic_string_errormsg(self):
        raw = {'GitHub': {
            'url': 'https://github.com/{}',
            'errorMsg': 'Not Found',
        }}
        result = bp.parse_sherlock(raw)
        assert result[0]['not_found'] == ['Not Found']

    def test_list_errormsg(self):
        raw = {'X': {'url': 'https://x.com/{}', 'errorMsg': ['a', 'b']}}
        result = bp.parse_sherlock(raw)
        assert result[0]['not_found'] == ['a', 'b']

    def test_skips_non_dict(self):
        raw = {'$schema': 'http://json-schema.org/...', 'X': {'url': 'https://x.com/{}'}}
        result = bp.parse_sherlock(raw)
        assert len(result) == 1
        assert result[0]['name'] == 'X'

    def test_skips_url_without_template(self):
        raw = {'NoTpl': {'url': 'https://x.com/profile'}}
        assert bp.parse_sherlock(raw) == []


class TestParseWmn:
    def test_basic(self):
        """回归：e_string 是「存在标志」、m_string 是「不存在标志」。
        v1.1.0 ~ v1.8.6 接反了（m 被读成 must contain），这条测试当时也按接反的写。
        夹具取自 WhatsMyName 上游的 Chess.com 条目原文。"""
        raw = {'sites': [
            {'name': 'Chess.com', 'uri_check': 'https://api.chess.com/pub/player/{account}',
             'e_code': 200, 'e_string': '"player_id":',
             'm_code': 404, 'm_string': '"code":0'},
        ]}
        result = bp.parse_wmn(raw)
        assert result[0]['url'] == 'https://api.chess.com/pub/player/{}'
        assert result[0]['must_contain'] == ['"player_id":']
        assert result[0]['not_found'] == ['"code":0']

    def test_missing_strings_give_empty_rules(self):
        raw = {'sites': [{'name': 'X', 'uri_check': 'https://x.com/{account}', 'e_code': 200}]}
        result = bp.parse_wmn(raw)
        assert result[0]['must_contain'] == []
        assert result[0]['not_found'] == []

    def test_username_template(self):
        raw = {'sites': [{'name': 'X', 'uri_check': 'https://x.com/{username}'}]}
        result = bp.parse_wmn(raw)
        assert result[0]['url'] == 'https://x.com/{}'

    def test_no_template_skipped(self):
        raw = {'sites': [{'name': 'X', 'uri_check': 'https://x.com/'}]}
        assert bp.parse_wmn(raw) == []


def _item(name, url, **kw):
    return {'name': name, 'url': url, 'not_found': [], 'must_contain': [], **kw}


class TestGroupSites:
    def _names(self, *sources, previous=(), curated=()):
        return [(g['name'], len(g['variants'])) for g in bp.group_sites(list(sources), list(previous), list(curated))]

    def test_one_site_from_three_upstreams_becomes_one_entry(self):
        """回归:同一个网站在三个上游里名字不同,结果里同一个账号出现两三次。"""
        assert self._names(
            ('maigret', [_item('Scratch', 'https://scratch.test/users/{}', _rank=5)]),
            ('sherlock', [_item('scratch.mit', 'https://www.scratch.test/u/{}')]),
            ('whatsmyname', [_item('Scratch (User)', 'https://scratch.test/users/{}/')])) == [('Scratch', 3)]

    def test_api_addresses_become_probes_behind_a_human_page(self):
        """结果里的链接要点得开:上游把接口地址当主页写的,借用别家的主页地址。"""
        site, = bp.group_sites([
            ('maigret', [_item('S', 'https://api.s.test/v1/{}', _rank=1)]),
            ('sherlock', [_item('S', 'https://s.test/b/{}')]),
            ('whatsmyname', [_item('S', 'https://s.test/a/{}')])], [], [])
        assert [(v['url'], v.get('probe')) for v in site['variants']] == [
            ('https://s.test/b/{}', 'https://api.s.test/v1/{}'), ('https://s.test/a/{}', None), ('https://s.test/b/{}', None)]

    @pytest.mark.parametrize('url', [
        'https://api.s.test/u/{}', 'https://s.test/api/v2/user?name={}', 'https://mapi.s.test/{}', 'https://s.test/user/{}.json',
        'https://gw-napi.s.test/p/{}', 'https://s.test/graphql?x={}'])
    def test_sites_known_only_by_an_api_address_are_dropped(self, url):
        assert self._names(('sherlock', [_item('S', url)])) == []

    @pytest.mark.parametrize('url', ['https://capitalcity.test/inf.pl?{}', 'https://yapishu.test/{}', 'https://s.test/rapid/{}'])
    def test_words_containing_api_are_not_api_addresses(self, url):
        assert self._names(('sherlock', [_item('S', url)])) == [('S', 1)]

    def test_known_home_page_replaces_an_api_address(self):
        site, = bp.group_sites([('sherlock', [_item('Minecraft', 'https://api.mojang.com/users/profiles/minecraft/{}')])], [], [])
        assert (site['variants'][0]['url'], site['variants'][0]['probe']) == (
            'https://namemc.com/profile/{}', 'https://api.mojang.com/users/profiles/minecraft/{}')

    def test_existing_name_and_category_are_kept(self):
        """名字是 JSON 结果的 key,重建时不能无故改名。"""
        site, = bp.group_sites([('maigret', [_item('New Name', 'https://s.test/{}', _rank=1)]),
                                ('sherlock', [_item('Old Name', 'https://s.test/{}')])],
                               [{'name': 'Old Name', 'url': 'https://www.s.test/{}', 'category': 'music'}], [])
        assert (site['name'], site['category']) == ('Old Name', 'music')

    def test_name_no_upstream_uses_any_more_is_replaced(self):
        """回归:旧数据把 gab.com 叫成了 Plurk。优先选不是域名的名字。"""
        site, = bp.group_sites([('maigret', [_item('gab.com', 'https://gab.com/{}', _rank=1)]),
                                ('sherlock', [_item('Gab', 'https://gab.com/{}')])],
                               [{'name': 'Plurk', 'url': 'https://gab.com/{}', 'category': 'social'}], [])
        assert site['name'] == 'Gab'

    @pytest.mark.parametrize('url, curated', [
        ('https://gist.github.com/{}', 'https://github.com/{}'),
        ('https://api.github.com/users/{}/gists', 'https://github.com/{}'),
        ('https://www.threads.com/@{}', 'https://www.threads.net/@{}'),
        ('https://twitchtracker.com/{}', 'https://www.twitch.tv/{}')])
    def test_same_account_under_another_address_is_skipped(self, url, curated):
        assert self._names(('sherlock', [_item('X', url)]), curated=[curated]) == []

    def test_invision_forums_use_the_exact_name_check(self):
        """找人搜索是前缀匹配:搜 alex 会把 alexander 也算上。换成检查名字是否被占用的接口。"""
        base = 'https://f.test/index.php?app=core&module='
        site, = bp.group_sites([('maigret', [_item(
            'F', base + 'search&controller=search&type=core_members&q={}', _rank=1,
            probe=base + 'system&controller=ajax&do=findMember&input={}', must_contain=['"id"'])])], [], [])
        v = site['variants'][0]
        assert v['probe'] == base + 'system&controller=ajax&do=usernameExists&input={}'
        assert (v['not_found'], v['must_contain']) == (['"result":"ok"'], [])

    def test_curated_sites_are_skipped(self):
        assert self._names(('sherlock', [_item('GH', 'https://www.github.com/{}')]), curated=['https://github.com/{}']) == []

    def test_unranked_maigret_sites_need_a_previous_entry(self):
        forum = _item('SmallForum', 'https://forum.test/{}', _rank=None)
        assert self._names(('maigret', [forum])) == []
        assert self._names(('maigret', [forum]), previous=[{'name': 'SmallForum', 'url': 'https://forum.test/{}'}]) == [('SmallForum', 1)]

    def test_popular_sites_come_first(self):
        assert self._names(('maigret', [_item('B', 'https://b.test/{}', _rank=900), _item('A', 'https://a.test/{}', _rank=3)]),
                           ('sherlock', [_item('C', 'https://c.test/{}')])) == [('A', 1), ('B', 1), ('C', 1)]

    @pytest.mark.parametrize('url', [
        'https://steam.test/groups/{}', 'https://npm.test/package/{}', 'https://web.archive.org/web/x/{}',
        'https://so.test/users/filter?search={}', 'https://s.test/find?q={}', 'https://s.test/channelsearch/{}'])
    def test_things_that_are_not_accounts_are_dropped(self, url):
        assert self._names(('sherlock', [_item('X', url)])) == []

    def test_same_name_on_different_sites_gets_the_host(self):
        assert self._names(('sherlock', [_item('Forum', 'https://a.test/{}'), _item('Forum', 'https://b.test/{}')])) == [
            ('Forum', 1), ('Forum (b.test)', 1)]

    def test_discourse_json_links_to_the_page(self):
        site, = bp.group_sites([('sherlock', [_item('D', 'https://d.test/u/{}/summary.json')])], [], [])
        assert (site['variants'][0]['url'], site['variants'][0]['probe']) == ('https://d.test/u/{}', 'https://d.test/u/{}/summary.json')


class TestKeepEntry:
    @pytest.mark.parametrize('verdict, rank, sources, kept', [
        ('ok', None, {'previous'}, True),
        ('blocked', 50, {'maigret'}, True),
        ('blocked', None, {'whatsmyname'}, True),
        ('blocked', None, {'previous'}, False),      # 没人维护规则、又验证不了
        ('same', 1, {'maigret'}, False),
        ('unreachable', 1, {'maigret'}, True),       # 换个网络也许能用
        ('unreachable', None, {'previous', 'maigret'}, False),
        ('dead', 1, {'whatsmyname'}, False),
    ])
    def test_keep(self, verdict, rank, sources, kept):
        assert bp.keep_entry({'verdict': verdict}, rank, sources) is kept


class TestUpstreamFields:
    def test_wmn_page_and_probe_are_separate(self):
        site = {'name': 'S', 'uri_check': 'https://api.s.test/{account}', 'uri_pretty': 'https://s.test/@{account}',
                'e_string': 'x', 'm_string': 'y', 'known': ['bob'], 'headers': {'Accept-Encoding': 'br', 'X-A': '1'}}
        item, = bp.parse_wmn({'sites': [site]})
        assert (item['url'], item['probe'], item['_known'], item['headers']) == (
            'https://s.test/@{}', 'https://api.s.test/{}', ['bob'], {'X-A': '1'})

    @pytest.mark.parametrize('extra', [{'activation': {'method': 'x'}}, {'requestPayload': {}, 'requestMethod': 'POST'}])
    def test_maigret_sites_needing_a_token_or_post_are_skipped(self, extra):
        assert bp.parse_maigret({'sites': {'S': {'url': 'https://s.test/{username}', **extra}}}) == []


class TestAtomicWrite:
    def test_writes_correctly(self, tmp_path):
        path = str(tmp_path / 'out.json')
        bp.atomic_write_json(path, {'k': 'v', 'n': [1, 2]})
        assert json.loads(open(path, encoding='utf-8').read()) == {'k': 'v', 'n': [1, 2]}

    def test_creates_parent_dir(self, tmp_path):
        path = str(tmp_path / 'sub' / 'out.json')
        bp.atomic_write_json(path, {'k': 'v'})
        assert os.path.exists(path)

    def test_temp_file_cleaned_on_failure(self, tmp_path):
        # 模拟 json.dump 失败，临时文件应被清理
        path = str(tmp_path / 'out.json')

        class Unserializable:
            pass

        with pytest.raises(TypeError):
            bp.atomic_write_json(path, {'k': Unserializable()})
        # 不应留下 .platforms.* 临时文件
        leftover = [f for f in os.listdir(tmp_path) if f.startswith('.platforms.')]
        assert leftover == [], f"临时文件未清理：{leftover}"


class TestFetchRetry:
    def test_succeeds_after_retry(self):
        attempts = {'count': 0}

        def flaky_get(url, timeout):
            attempts['count'] += 1
            if attempts['count'] < 2:
                import requests
                raise requests.RequestException('flaky')
            class R:
                def raise_for_status(self): pass
                def json(self): return {'ok': True}
            return R()

        with patch.object(bp.requests, 'get', side_effect=flaky_get):
            with patch.object(bp.time, 'sleep'):  # 跳过 backoff
                result = bp.fetch('https://x.com/d.json', retries=3)
        assert result == {'ok': True}
        assert attempts['count'] == 2

    def test_raises_after_max_retries(self):
        import requests as r

        def always_fail(url, timeout):
            raise r.RequestException('always')

        with patch.object(bp.requests, 'get', side_effect=always_fail):
            with patch.object(bp.time, 'sleep'):
                with pytest.raises(RuntimeError, match='fetch failed'):
                    bp.fetch('https://x.com/d.json', retries=2)


class TestNoFetchRequiresCacheDir:
    def test_main_rejects_no_fetch_without_cache(self):
        rc = bp.main(['--no-fetch'])
        assert rc == 2


class TestMaigretEngineRules:
    """回归:引擎站点的检测规则在 `engine.site` 里。engine 顶层的 presenseStrs 是「识别论坛软件」的指纹,
    该论坛每个页面都有。v1.1.0 ~ v1.8.7 把指纹当成 must_contain、又漏掉 engine.site 的规则,
    1110 个论坛条目因此要么只看状态码,要么带着一条永远成立的「必须包含」。"""

    ENGINES = {'XenForo': {
        'presenseStrs': ['XenForo'],
        'site': {'checkType': 'message',
                 'absenceStrs': ['The requested page could not be found.',
                                 'The specified member cannot be found'],
                 'presenseStrs': ['memberHeader'],
                 'url': '{urlMain}{urlSubpath}/members/?username={username}'}}}

    def _parse(self, site):
        return bp.parse_maigret({'engines': self.ENGINES, 'sites': {'SomeForum': site}})[0]

    def test_engine_site_rules_are_used(self):
        item = self._parse({'engine': 'XenForo', 'urlMain': 'https://forum.example.com/',
                            'urlSubpath': '/community'})
        assert item['url'] == 'https://forum.example.com/community/members/?username={}'
        assert item['not_found'] == ['The requested page could not be found.',
                                     'The specified member cannot be found']
        assert item['must_contain'] == ['memberHeader']

    def test_engine_fingerprint_is_not_a_detection_rule(self):
        item = self._parse({'engine': 'XenForo', 'urlMain': 'https://forum.example.com'})
        assert 'XenForo' not in item['must_contain']

    def test_site_rules_come_first_and_duplicates_collapse(self):
        item = self._parse({'engine': 'XenForo', 'urlMain': 'https://forum.example.com',
                            'absenceStrs': ['Usuario no encontrado', 'The requested page could not be found.'],
                            'presenseStrs': ['perfil']})
        assert item['not_found'] == ['Usuario no encontrado', 'The requested page could not be found.',
                                     'The specified member cannot be found']
        assert item['must_contain'] == ['perfil', 'memberHeader']

    def test_site_without_engine_is_unaffected(self):
        item = self._parse({'url': 'https://x.example.com/{username}', 'absenceStrs': ['nope']})
        assert (item['not_found'], item['must_contain']) == (['nope'], [])


class TestUnusableUrlTemplates:
    """回归:写出过 `{}.com`(Maigret 的 DNS 查询条目)和 `{urlMain}forum/...`(占位符没展开)
    这样的地址,运行时永远请求失败。"""

    @pytest.mark.parametrize('protocol', ['dns', 'tor', 'i2p'])
    def test_non_http_protocols_are_skipped(self, protocol):
        raw = {'sites': {'X': {'protocol': protocol, 'url': 'http://example.onion/u/{username}'}}}
        assert bp.parse_maigret(raw) == []

    def test_url_main_placeholder_expanded_for_plain_sites(self):
        raw = {'sites': {'Rutracker': {
            'urlMain': 'https://rutracker.org/',
            'url': '{urlMain}forum/profile.php?mode=viewprofile&u={username}'}}}
        assert bp.parse_maigret(raw)[0]['url'] == 'https://rutracker.org/forum/profile.php?mode=viewprofile&u={}'

    def test_template_without_scheme_is_dropped(self):
        assert bp.parse_maigret({'sites': {'{username}.com': {'url': '{username}.com'}}}) == []

    @pytest.mark.parametrize('url, ok', [
        ('https://x.com/{}', True),
        ('http://x.com/u?name={}', True),
        ('{}.com', False),
        ('https://x.com/profile', False),
        ('{urlMain}forum/{}', False),
        ('https://x.com/{}/{urlSubpath}', False),
        ('ftp://x.com/{}', False),
    ])
    def test_is_probeable_url(self, url, ok):
        assert bp.is_probeable_url(url) is ok


class TestBareCoIsNotSpanish:
    """回归:`.co` 被当成西语圈域名,HuggingFace、VSCO 等 27 个平台被归进「西语圈」。"""

    def test_bare_co_domains(self):
        assert bp.categorize('SomeSite', 'https://somesite.co/{}') != 'spanish'
        assert bp.get_tld('https://somesite.co/{}') not in bp.TLD_CATEGORY

    def test_com_co_is_still_spanish(self):
        assert bp.categorize('Tienda', 'https://tienda.com.co/{}') == 'spanish'


class TestBuildSanityChecks:
    """回归:上游改了数据格式时,解析结果会骤减甚至为空 —— 以前会照样写出一份残缺的 platforms.json。"""

    def _sites(self, n, prefix):
        return {f'{prefix}{i}': {'url': f'https://{prefix}{i}.example.com/{{username}}', 'alexaRank': i + 1} for i in range(n)}

    def _run(self, monkeypatch, tmp_path, raw, mins=None, total=None):
        out = tmp_path / 'platforms.json'
        out.write_text('"existing"')
        monkeypatch.setattr(bp, 'OUT_PATH', str(out))
        monkeypatch.setattr(bp, 'fetch_all', lambda **kw: raw)
        if mins is not None:
            monkeypatch.setattr(bp, 'MIN_PLATFORMS_PER_SOURCE', mins)
        if total is not None:
            monkeypatch.setattr(bp, 'MIN_PLATFORMS_TOTAL', total)
        monkeypatch.setattr(bp.verify_platforms, 'verify_sites', self._verify)
        self.verified: list = []
        return out

    def _verify(self, sites):
        self.verified.append([s['name'] for s in sites])
        return [{'name': s['name'], 'verdict': self.verdict,
                 'entry': {'name': s['name'], 'url': s['variants'][0]['url'], 'category': s['category']}} for s in sites]

    verdict = 'ok'

    def test_collapsed_source_aborts_and_keeps_existing_file(self, monkeypatch, tmp_path):
        raw = {'maigret': {'sites': self._sites(5, 'm')}, 'sherlock': {}, 'whatsmyname': {'sites': []}}
        out = self._run(monkeypatch, tmp_path, raw)
        with pytest.raises(RuntimeError, match='maigret'):
            bp.build()
        assert out.read_text() == '"existing"'
        assert bp.main([]) == 1

    def test_healthy_build_writes_file_without_unusable_urls(self, monkeypatch, tmp_path):
        sherlock = {f's{i}': {'url': f'https://s{i}.example.com/{{}}'} for i in range(3)}
        sherlock['Broken'] = {'url': '{urlMain}x/{}'}
        raw = {'maigret': {'sites': self._sites(4, 'm')}, 'sherlock': sherlock,
               'whatsmyname': {'sites': [{'name': 'W', 'uri_check': 'https://w.example.com/{account}'}]}}
        out = self._run(monkeypatch, tmp_path, raw,
                        mins={'maigret': 1, 'sherlock': 1, 'whatsmyname': 1}, total=5)
        assert bp.build() == 8
        import json
        names = {item['name'] for item in json.loads(out.read_text())}
        assert 'Broken' not in names and len(names) == 8

    def test_mostly_unreachable_means_our_network_is_down(self, monkeypatch, tmp_path):
        """代理断了的时候几乎全都连不上,不能据此把平台库删空。"""
        raw = {'maigret': {'sites': self._sites(9, 'm')}, 'sherlock': {'s': {'url': 'https://s.example.com/{}'}},
               'whatsmyname': {'sites': [{'name': 'W', 'uri_check': 'https://w.example.com/{account}'}]}}
        out = self._run(monkeypatch, tmp_path, raw, mins={'maigret': 1, 'sherlock': 1, 'whatsmyname': 1}, total=0)
        self.verdict = 'unreachable'
        with pytest.raises(RuntimeError, match='连不上'):
            bp.build()
        assert out.read_text() == '"existing"'

    def test_reuse_only_verifies_changed_sites(self, monkeypatch, tmp_path):
        raw = {'maigret': {'sites': self._sites(3, 'm')}, 'sherlock': {'s': {'url': 'https://s.example.com/{}'}},
               'whatsmyname': {'sites': [{'name': 'W', 'uri_check': 'https://w.example.com/{account}'}]}}
        self._run(monkeypatch, tmp_path, raw, mins={'maigret': 1, 'sherlock': 1, 'whatsmyname': 1}, total=1)
        cache = str(tmp_path / 'cache')
        os.makedirs(cache)
        assert bp.build(cache_dir=cache, reuse=True) == 5
        raw['sherlock']['s']['errorMsg'] = 'nope'
        assert bp.build(cache_dir=cache, reuse=True) == 5
        assert self.verified == [['m0', 'm1', 'm2', 's', 'W'], ['s']]

    def test_too_few_after_merge_aborts(self, monkeypatch, tmp_path):
        raw = {'maigret': {'sites': self._sites(2, 'm')}, 'sherlock': {'s': {'url': 'https://s.example.com/{}'}},
               'whatsmyname': {'sites': [{'name': 'W', 'uri_check': 'https://w.example.com/{account}'}]}}
        out = self._run(monkeypatch, tmp_path, raw,
                        mins={'maigret': 1, 'sherlock': 1, 'whatsmyname': 1}, total=50)
        with pytest.raises(RuntimeError):
            bp.build()
        assert out.read_text() == '"existing"'


class TestUrlTemplates:
    @pytest.mark.parametrize('url', ['https://Example.com/U/{}', 'http://www.example.com/u/{}/',
                                     'https://{}.example.com', 'https://example.com/a?b={}'])
    def test_url_key_matches_the_runtime_one(self, url):
        import spyeyes
        assert bp.url_key(url) == spyeyes._platform_url_key(url)

    @pytest.mark.parametrize('url', ['http://abcdefghijklmnop.onion/u/{}', 'http://forum.i2p/search.php?author={}'])
    def test_darknet_addresses_are_not_probeable(self, url):
        assert bp.is_probeable_url(url) is False
