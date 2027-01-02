"""SpyEyes 单元测试。

运行：
    pytest -q
"""

import json
import os
import re
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

# 让 tests/ 能 import 上层 spyeyes
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spyeyes as gt  # noqa: E402


# ------------------------------------------------------------------
# 纯函数：display_width
# ------------------------------------------------------------------
class TestDisplayWidth:
    def test_ascii(self):
        assert gt.display_width('hello') == 5

    def test_chinese(self):
        assert gt.display_width('中文') == 4

    def test_mixed(self):
        assert gt.display_width('IP 地址') == 2 + 1 + 4

    def test_empty(self):
        assert gt.display_width('') == 0

    def test_full_width_punctuation(self):
        assert gt.display_width('！？') == 4


# ------------------------------------------------------------------
# 纯函数：country_zh
# ------------------------------------------------------------------
class TestCountryZh:
    def test_known(self):
        assert gt.country_zh('US') == '美国'
        assert gt.country_zh('CN') == '中国'
        assert gt.country_zh('JP') == '日本'

    def test_lowercase_input(self):
        assert gt.country_zh('us') == '美国'

    def test_unknown(self):
        assert gt.country_zh('XX', 'fallback') == 'fallback'

    def test_none(self):
        assert gt.country_zh(None, 'unk') == 'unk'

    def test_empty(self):
        assert gt.country_zh('', 'fb') == 'fb'


# ------------------------------------------------------------------
# 纯函数：EMAIL_RE
# ------------------------------------------------------------------
class TestEmailRegex:
    @pytest.mark.parametrize('email', [
        'a@b.com', 'foo.bar@example.co.uk', 'user+tag@gmail.com',
        'a_b-c.d@sub.domain.org',
    ])
    def test_valid(self, email):
        assert gt.EMAIL_RE.match(email) is not None

    @pytest.mark.parametrize('email', [
        'no-at-sign', '@nouser.com', 'spaces in@email.com',
        'no-domain@', 'a@b', '中文@example.com',
    ])
    def test_invalid(self, email):
        assert gt.EMAIL_RE.match(email) is None


# ------------------------------------------------------------------
# track_phone：纯本地解析，无需 mock
# ------------------------------------------------------------------
class TestTrackPhone:
    def test_cn_number_with_plus(self):
        data = gt.track_phone('+8613800138000')
        assert '_error' not in data
        assert data['country_code'] == 86
        assert data['region_code'] == 'CN'
        assert data['is_valid'] is True
        assert data['number_type'] in ('移动电话', '固定/移动电话')

    def test_cn_number_without_prefix(self):
        data = gt.track_phone('13800138000', default_region='CN')
        assert data['country_code'] == 86
        assert data['e164'] == '+8613800138000'

    def test_us_number(self):
        data = gt.track_phone('+12025550100')
        assert '_error' not in data
        assert data['country_code'] == 1
        assert data['region_code'] == 'US'

    def test_invalid_input(self):
        data = gt.track_phone('not-a-number')
        assert '_error' in data

    def test_empty_input(self):
        data = gt.track_phone('')
        assert '_error' in data


# ------------------------------------------------------------------
# track_ip：mock requests
# ------------------------------------------------------------------
class TestTrackIp:
    def test_success(self):
        fake_response = MagicMock()
        fake_response.json.return_value = {
            'success': True, 'type': 'IPv4', 'country': 'United States',
            'country_code': 'US', 'city': 'Mountain View',
        }
        with patch.object(gt, 'safe_get', return_value=fake_response):
            data = gt.track_ip('8.8.8.8')
        assert '_error' not in data
        assert data['country_code'] == 'US'

    def test_network_failure(self):
        with patch.object(gt, 'safe_get', return_value=None):
            data = gt.track_ip('8.8.8.8')
        assert '_error' in data

    def test_api_error(self):
        """合法的公网 IP,但接口返回错误。"""
        fake_response = MagicMock()
        fake_response.json.return_value = {'success': False, 'message': '无效 IP'}
        with patch.object(gt, 'safe_get', return_value=fake_response):
            data = gt.track_ip('8.8.8.8')
        assert data['_error'] == '无效 IP'

    @pytest.mark.parametrize('ip, kind', [
        ('127.0.0.1', '本机回环地址'), ('::1', '本机回环地址'), ('10.1.2.3', '内网地址'), ('172.31.0.1', '内网地址'),
        ('192.168.1.1', '内网地址'), ('fd00::1', '内网地址'), ('169.254.1.1', '链路本地地址'), ('fe80::1', '链路本地地址'),
        ('100.100.1.1', '运营商内网地址'), ('224.0.0.1', '组播地址'), ('ff02::1', '组播地址'),
        ('192.0.2.1', '保留地址'), ('0.0.0.0', '保留地址'), ('255.255.255.255', '保留地址')])
    def test_non_public_addresses_are_explained_without_a_request(self, ip, kind):
        """回归:查内网地址会显示接口的英文报错「Reserved range」。"""
        with patch.object(gt, 'safe_get') as mock_get:
            assert f'{ip} 是{kind}' in gt.track_ip(ip)['_error']
        assert mock_get.call_count == 0

    @pytest.mark.parametrize('ip', ['8.8.8.8', '172.32.0.1', '100.63.0.1', '100.128.0.1', '2001:4860:4860::8888'])
    def test_public_addresses_are_looked_up(self, ip):
        with patch.object(gt, 'safe_get', return_value=None) as mock_get:
            gt.track_ip(ip)
        assert mock_get.call_count == 1

    def test_invalid_ip_rejected_without_api_call(self):
        """SSRF 防护：非合法 IP 在送进 URL 前被 ipaddress 校验拦截。"""
        with patch.object(gt, 'safe_get') as mock_get:
            data = gt.track_ip('garbage')
        assert mock_get.call_count == 0
        assert '_error' in data
        assert 'garbage' in data['_error']

    def test_path_traversal_in_ip_rejected(self):
        """SSRF：'../admin' 等路径穿越尝试必须被拒绝。"""
        with patch.object(gt, 'safe_get') as mock_get:
            data = gt.track_ip('../admin')
        assert mock_get.call_count == 0
        assert '_error' in data

    def test_query_string_in_ip_rejected(self):
        """SSRF：尝试附加 query string 污染必须被拒绝。"""
        with patch.object(gt, 'safe_get') as mock_get:
            data = gt.track_ip('8.8.8.8?key=leak')
        assert mock_get.call_count == 0
        assert '_error' in data

    def test_ipv6_accepted(self):
        """合法 IPv6 必须通过校验。"""
        fake = MagicMock()
        fake.json.return_value = {'success': True, 'type': 'IPv6', 'country_code': 'US'}
        with patch.object(gt, 'safe_get', return_value=fake):
            data = gt.track_ip('2001:4860:4860::8888')
        assert '_error' not in data

    def test_non_json_response(self):
        fake_response = MagicMock()
        fake_response.json.side_effect = ValueError('not JSON')
        with patch.object(gt, 'safe_get', return_value=fake_response):
            data = gt.track_ip('8.8.8.8')
        assert '_error' in data

    def test_empty_ip_returns_error_without_api_call(self):
        """空 IP 输入会让 ipwho.is 返回调用方 IP，必须早返回错误。"""
        with patch.object(gt, 'safe_get') as mock_get:
            data = gt.track_ip('')
            assert mock_get.call_count == 0
        assert '_error' in data

    def test_whitespace_ip_returns_error(self):
        with patch.object(gt, 'safe_get') as mock_get:
            data = gt.track_ip('   ')
            assert mock_get.call_count == 0
        assert '_error' in data


# ------------------------------------------------------------------
# username 检查（单平台）
# ------------------------------------------------------------------
class TestCheckUsername:
    def _make_platform(self, not_found=()):
        return gt.Platform('GitHub', 'https://github.com/{}', 'code', not_found)

    def test_found(self):
        fake = MagicMock(status_code=200, content=b'<html>real profile</html>')
        with patch.object(gt, 'safe_get', return_value=fake):
            p, url, _ = gt._check_username(self._make_platform(), 'user', 5)
        assert p.name == 'GitHub'
        assert url == 'https://github.com/user'

    def test_404(self):
        fake = MagicMock(status_code=404)
        with patch.object(gt, 'safe_get', return_value=fake):
            p, url, _ = gt._check_username(self._make_platform(), 'x', 5)
        assert url is None

    def test_content_pattern_says_not_found(self):
        # 新版 _check_username 用 stream=True + resp.raw.read()
        fake = MagicMock(status_code=200)
        fake.raw.read.return_value = b'<title>Page not found</title>'
        with patch.object(gt, 'safe_get', return_value=fake):
            p, url, _ = gt._check_username(self._make_platform((b'page not found',)), 'x', 5)
        assert url is None

    def test_network_error(self):
        with patch.object(gt, 'safe_get', return_value=None):
            p, url, _ = gt._check_username(self._make_platform(), 'u', 5)
        assert url is None

    def test_empty_username_no_network_call(self):
        """空 username 早返回 _error，不应触发任何 HTTP 请求。"""
        with patch.object(gt, 'safe_get') as mock_get:
            results = gt.track_username('')
            assert mock_get.call_count == 0
        assert '_error' in results

    def test_whitespace_username_no_network_call(self):
        with patch.object(gt, 'safe_get') as mock_get:
            results = gt.track_username('   ')
            assert mock_get.call_count == 0
        assert '_error' in results

    def test_check_username_handles_format_value_error(self):
        """str.format 的格式串错误（'{:d}' 等）必须被吞掉，不能崩溃。"""
        bad_platform = gt.Platform('BadFmt', 'https://x.com/{:d}', 'code')
        # 不需要 mock safe_get — 应在 .format() 处早返回
        p, url, _ = gt._check_username(bad_platform, 'alice', 5)
        assert url is None
        assert p.name == 'BadFmt'

    def test_track_username_survives_worker_exception(self):
        """单个 worker 抛任何异常不应让整个扫描崩溃。"""
        # 让 safe_get 总是抛 RuntimeError，模拟 worker 灾难
        with patch.object(gt, 'safe_get', side_effect=RuntimeError('simulated')):
            results = gt.track_username('alice', max_workers=5)
        # 必须返回正常的 dict，所有平台都是 None（因为全部失败）
        assert isinstance(results, dict)
        plat = gt._platform_only(results)
        assert len(plat) == len(gt.PLATFORMS)
        assert all(v is None for v in plat.values())

    def test_track_username_clamps_zero_workers(self):
        """传入 max_workers=0 不应崩溃。"""
        # 不实际跑（避免真的 query 网络），只验证不抛异常
        with patch.object(gt, 'safe_get', return_value=None):
            results = gt.track_username('x', max_workers=0)
        assert isinstance(results, dict)

    def test_empty_username_returns_error_dict(self):
        """audit P1#5: 空 username 返回 {'_error': ...}（与 track_ip 一致）。"""
        results = gt.track_username('')
        assert isinstance(results, dict)
        assert '_error' in results

    def test_unknown_category_returns_error(self):
        """audit P1#6: 未知 category 不应静默返回 0 结果，而是 _error。"""
        results = gt.track_username('alice', categories=['nonexistent_xyz'])
        assert '_error' in results
        # error message 应包含未知类别名 + 提示有效类别
        assert 'nonexistent_xyz' in results['_error']

    def test_known_categories_pass_validation(self):
        """有效 categories 不触发错误。"""
        with patch.object(gt, 'safe_get', return_value=None):
            results = gt.track_username('x', categories=['code'])
        assert '_error' not in results
        # 应只扫 code 类别的平台（filter out _statuses 等私有 key）
        code_count = sum(1 for p in gt.PLATFORMS if p.category == 'code')
        plat = gt._platform_only(results)
        assert len(plat) == code_count


class TestPlatformDedup:
    """audit P1#1: PLATFORMS 列表内不应有名字重复（即使大小写不同）。"""

    def test_no_duplicate_names_case_insensitive(self):
        names = [p.name.lower().strip() for p in gt.PLATFORMS]
        dups = [n for n in set(names) if names.count(n) > 1]
        assert not dups, f"Duplicate platform names: {dups}"

    def test_dedup_helper_works(self):
        plats = [
            gt.Platform('Foo', 'https://a/{}', 'code'),
            gt.Platform('FOO', 'https://b/{}', 'code'),  # 同名不同 URL
            gt.Platform('Bar', 'https://c/{}', 'code'),
        ]
        result = gt._dedup_platforms(plats)
        assert len(result) == 2
        assert result[0].url == 'https://a/{}'  # 保留先出现的


class TestPatternCleaning:
    """audit P1#4: 空 pattern (b'') 在 'in' 测试中永远 True，必须被过滤。"""

    def test_clean_filters_empty_strings(self):
        assert gt._clean_patterns(['valid', '', '  ', 'also valid']) == (
            b'valid', b'also valid')

    def test_clean_filters_empty_bytes(self):
        assert gt._clean_patterns([b'valid', b'', b'  ', b'also']) == (
            b'valid', b'also')

    def test_clean_handles_none(self):
        assert gt._clean_patterns(None) == ()

    def test_clean_handles_empty_list(self):
        assert gt._clean_patterns([]) == ()

    def test_empty_pattern_does_not_falsely_match(self):
        """实际行为测试：含空 pattern 的 Platform 不应误报命中。"""
        # 用 _clean_patterns 处理，空字符串应被滤掉
        cleaned = gt._clean_patterns(['', 'real pattern'])
        assert b'' not in cleaned


class TestMarkdownSafety:
    """audit P1#2: markdown 注入防护。"""

    def test_pipe_in_query_does_not_break_table(self):
        md = gt._to_markdown('ip_8.8.8.8|injected', {'country': 'US'})
        # query 应被转义
        assert '8.8.8.8\\|injected' in md

    def test_newline_in_query_does_not_inject_heading(self):
        md = gt._to_markdown('ip_evil\n## PWNED', {'country': 'US'})
        # 换行符必须被替换为空格，不能让任何行以 '## PWNED' 开头
        for line in md.split('\n'):
            assert not line.startswith('## PWNED'), f"Heading injection: {line}"

    def test_pipe_in_dict_key_escaped(self):
        md = gt._to_markdown('whois_x', {'reg|istrar': 'someone'})
        for line in md.split('\n'):
            if 'reg' in line and 'someone' in line:
                # 计算未转义的 | 数量（前面没有 \）
                import re
                unescaped = len(re.findall(r'(?<!\\)\|', line))
                assert unescaped == 3, f"Got {unescaped} unescaped | in: {line}"

    def test_md_escape_handles_none(self):
        assert gt._md_escape(None) == ''


class TestRecordHistoryDataNone:
    """_record_history 在 data=None 时不应崩溃，且必须正确写入摘要内容。"""

    def _read_record(self, path):
        with open(path, encoding='utf-8') as f:
            line = f.readline().strip()
        return json.loads(line)

    def test_ip_data_none_records_failure(self, tmp_path, monkeypatch):
        """data=None → ok=False（之前 '_error' not in {} 误返回 True 等同成功）"""
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        gt._record_history('ip', argparse.Namespace(target='1.2.3.4'), None)
        rec = self._read_record(history_file)
        assert rec['cmd'] == 'ip'
        assert rec['query'] == '1.2.3.4'
        assert rec['ok'] is False, "data=None 必须记为失败"

    def test_ip_data_with_error_records_failure(self, tmp_path, monkeypatch):
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        gt._record_history('ip', argparse.Namespace(target='1.2.3.4'),
                            {'_error': 'network'})
        rec = self._read_record(history_file)
        assert rec['ok'] is False

    def test_ip_data_success_records_ok(self, tmp_path, monkeypatch):
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        gt._record_history('ip', argparse.Namespace(target='8.8.8.8'),
                            {'country': 'US'})
        rec = self._read_record(history_file)
        assert rec['ok'] is True

    def test_myip_data_none(self, tmp_path, monkeypatch):
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        gt._record_history('myip', argparse.Namespace(), None)
        rec = self._read_record(history_file)
        assert rec['cmd'] == 'myip'
        assert rec['ok'] is False

    def test_email_data_none(self, tmp_path, monkeypatch):
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        gt._record_history('email', argparse.Namespace(address='a@b.com'), None)
        rec = self._read_record(history_file)
        assert rec['cmd'] == 'email'
        assert rec['query'] == 'a@b.com'

    def test_user_records_found_count(self, tmp_path, monkeypatch):
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        gt._record_history('user', argparse.Namespace(username='alice'),
                            {'GitHub': 'https://github.com/alice', 'Twitter': None})
        rec = self._read_record(history_file)
        assert rec['cmd'] == 'user'
        assert rec['query'] == 'alice'
        assert rec['found'] == 1
        assert rec['scanned'] == 2


class TestSession:
    """Sherlock-inspired: thread-local Session reuse + 跨线程隔离。"""

    def test_session_returns_session(self):
        s = gt._get_session()
        import requests
        assert isinstance(s, requests.Session)

    def test_session_reused_within_same_thread(self):
        s1 = gt._get_session()
        s2 = gt._get_session()
        assert s1 is s2  # 同线程必须复用

    def test_session_isolated_across_threads(self):
        """跨线程必须拿到不同 Session（thread-local 语义）。
        反向断言：如果 _thread_local 被改成全局变量，本测试会失败。"""
        import threading
        sessions = []

        def grab():
            sessions.append(gt._get_session())

        main_session = gt._get_session()
        t = threading.Thread(target=grab)
        t.start()
        t.join()
        assert sessions[0] is not main_session, "跨线程 Session 必须独立"

    def test_session_has_default_headers(self):
        s = gt._get_session()
        assert 'User-Agent' in s.headers
        assert 'Mozilla' in s.headers['User-Agent']


class TestRegexCheck:
    """Sherlock-inspired: regex pre-filter 跳过不可能的平台。"""

    def test_regex_mismatch_skips_network(self):
        """username 不匹配 regex → 不发请求，返回 invalid 状态。"""
        p = gt.Platform('Strict', 'https://x.com/{}', 'code',
                         regex_check=r'^[a-z]{1,5}$')  # 只允许 1-5 个小写字母
        with patch.object(gt, 'safe_get') as mock_get:
            plat, url, status = gt._check_username(p, 'TOO_LONG_USERNAME', 5)
        assert mock_get.call_count == 0  # 完全跳过网络
        assert url is None
        assert status == gt.STATUS_INVALID_USERNAME

    def test_regex_match_proceeds(self):
        """username 匹配 regex → 正常发请求。"""
        p = gt.Platform('Strict', 'https://x.com/{}', 'code',
                         regex_check=r'^[a-z]+$')
        fake = MagicMock(status_code=200)
        with patch.object(gt, 'safe_get', return_value=fake):
            plat, url, status = gt._check_username(p, 'alice', 5)
        assert status == gt.STATUS_FOUND

    def test_malformed_regex_does_not_crash(self):
        """坏的 regex 模式应被忽略，正常发请求。"""
        p = gt.Platform('Bad', 'https://x.com/{}', 'code',
                         regex_check=r'[invalid(regex')
        fake = MagicMock(status_code=200)
        with patch.object(gt, 'safe_get', return_value=fake):
            plat, url, status = gt._check_username(p, 'anyone', 5)
        # 应不崩，照常出结果
        assert status == gt.STATUS_FOUND

    def test_fullmatch_rejects_substring_injection(self):
        """audit P1#4: re.fullmatch 拒绝 username 含合法子串但带垃圾的注入。"""
        # Dealabs 风格未锚定的 regex：原本 re.search 会匹配子串
        p = gt.Platform('Loose', 'https://x.com/{}', 'code', regex_check=r'[a-z]{4,16}')
        fake = MagicMock(status_code=200)
        with patch.object(gt, 'safe_get', return_value=fake):
            plat, url, status = gt._check_username(p, 'AB; DROP TABLE; abc', 5)
        # re.search 会过（找到 "abc" 等子串），re.fullmatch 必须拒绝（含大写+空格+符号）
        assert status == gt.STATUS_INVALID_USERNAME

    def test_redos_heuristic_intentionally_removed(self):
        """_REDOS_RE 启发式（嵌套量词检测）已删除 —— 误报严重（合法 regex
        如 [a-z]+(-[a-z]+)* 也命中）。改用 MAX_USERNAME_LENGTH 限制输入长度
        作为 ReDoS 实际防护。"""
        assert not hasattr(gt, '_REDOS_RE')
        assert hasattr(gt, 'MAX_USERNAME_LENGTH')
        assert gt.MAX_USERNAME_LENGTH > 0

    def test_username_length_limit_blocks_redos(self):
        """超长 username 被拒，避免 (a+)+ 类 regex 触发指数回溯。"""
        long_name = 'a' * (gt.MAX_USERNAME_LENGTH + 1)
        result = gt.track_username(long_name, max_workers=1, show_progress=False)
        assert '_error' in result
        assert 'too long' in result['_error'].lower() or '过长' in result['_error']

    def test_username_at_length_limit_accepted(self, monkeypatch):
        """正好 MAX_USERNAME_LENGTH 长度应通过（边界 OK）。
        注意：PLATFORMS 通过 PEP 562 __getattr__ 懒加载，patch.object(gt, 'PLATFORMS', ...)
        无效；要 patch _PLATFORMS_CACHE 才能真正绕过 lazy load。"""
        monkeypatch.setattr(gt, '_PLATFORMS_CACHE', [
            gt.Platform('T', 'https://x.com/{}', 'code')
        ])
        with patch.object(gt, 'safe_get', return_value=None):
            result = gt.track_username('a' * gt.MAX_USERNAME_LENGTH,
                                        max_workers=1, show_progress=False)
        assert '_error' not in result

    def test_redos_short_input_completes_fast(self):
        """ReDoS 防护策略说明：
        - track_username 入口拦截 > MAX_USERNAME_LENGTH 的输入（已测）
        - _check_username 接收的 username 必经长度限制，所以恶意 (a+)+$ 类 regex
          在 ≤64 字符输入上 worst case 仍可能数十毫秒，但不会卡死线程池

        本测试用一个能触发回溯但很短（22 字符）的输入验证 re 在合理时间内返回。
        不用更长输入是因为 Python re 模块在 (a+)+$ 上仍会指数爆炸 —— 真正的
        长输入防护是 MAX_USERNAME_LENGTH 而非 _check_username 内部超时。"""
        import time
        p = gt.Platform('Evil', 'https://x.com/{}', 'code', regex_check=r'(a+)+$')
        fake = MagicMock(status_code=200)
        evil_input = 'a' * 22 + 'b'  # 2^22 ≈ 4M，秒级以内
        with patch.object(gt, 'safe_get', return_value=fake):
            t0 = time.time()
            gt._check_username(p, evil_input, 5)
            dt = time.time() - t0
        assert dt < 5.0, f"ReDoS 短输入超时：{dt*1000:.0f}ms"

    def test_no_regex_means_no_filter(self):
        """regex_check 为空字符串时不做过滤。"""
        p = gt.Platform('NoRegex', 'https://x.com/{}', 'code', regex_check='')
        fake = MagicMock(status_code=200)
        with patch.object(gt, 'safe_get', return_value=fake):
            plat, url, status = gt._check_username(p, 'whatever_user_name', 5)
        assert status == gt.STATUS_FOUND


class TestWAFDetection:
    """Sherlock-inspired: WAF 拦截识别。"""

    def test_cloudflare_block_detected(self):
        body = b'<html><title>just a moment...</title>cdn-cgi/challenge-platform</html>'
        assert gt._detect_waf(body) is True

    def test_aws_waf_detected(self):
        body = b'<html>aws-waf-token: xxx</html>'
        assert gt._detect_waf(body) is True

    def test_perimeterx_detected(self):
        # 用真实 PerimeterX/HUMAN 的特定标志（cookie 名 / URL 路径）
        body = b'<html>document.cookie = "_px3=abc";</html>'
        assert gt._detect_waf(body) is True

    def test_perimeterx_brand_alone_no_false_positive(self):
        """正常内容提到 perimeterx 一词不应误报。"""
        body = b'<html>I read a security blog about perimeterx today</html>'
        assert gt._detect_waf(body) is False

    def test_normal_content_with_access_denied_no_false_positive(self):
        """audit fix: 正常论坛贴含 'access denied' 字面量不应误报。"""
        body = b'<html>Forum thread: how to fix access denied error in Linux</html>'
        assert gt._detect_waf(body) is False

    def test_cloudflare_brand_alone_no_false_positive(self):
        """提到 cloudflare 一词的正常文章不应误报。"""
        body = b'<html>Hosted on Cloudflare since 2020.</html>'
        assert gt._detect_waf(body) is False

    def test_normal_content_not_flagged(self):
        body = b'<html><title>Real Profile</title>Welcome user!</html>'
        assert gt._detect_waf(body) is False

    def test_only_first_8kb_checked(self):
        # WAF 标志藏在 9000 字节后 → 不应被检测
        body = b'X' * 9000 + b'cdn-cgi/challenge-platform'
        assert gt._detect_waf(body) is False

    def test_waf_in_check_username_returns_waf_status(self):
        p = gt.Platform('Test', 'https://x.com/{}', 'code',
                         not_found=(b'no such user',))
        fake = MagicMock(status_code=200)
        # 用真实 Cloudflare challenge 标志
        fake.raw.read.return_value = b'<title>just a moment...</title>cdn-cgi/challenge-platform/h/g'
        with patch.object(gt, 'safe_get', return_value=fake):
            plat, url, status = gt._check_username(p, 'alice', 5)
        assert status == gt.STATUS_WAF
        assert url is None  # WAF 拦截 = 不报「找到」

    def test_platforms_count_meets_target(self):
        """对标 Maigret + Sherlock + WhatsMyName 合并，至少 2000 个平台。"""
        assert len(gt.PLATFORMS) >= 2000, f"got {len(gt.PLATFORMS)}"

    def test_chinese_region_coverage(self):
        chinese = [p for p in gt.PLATFORMS if p.category == 'chinese']
        assert len(chinese) >= 30, f"got {len(chinese)}"

    def test_spanish_region_coverage(self):
        spanish = [p for p in gt.PLATFORMS if p.category == 'spanish']
        assert len(spanish) >= 30, f"got {len(spanish)}"

    def test_all_categories_covered(self):
        cats = {p.category for p in gt.PLATFORMS}
        assert cats.issubset(set(gt.CATEGORY_ORDER))
        for cat in cats:
            assert cat in gt.CATEGORY_ORDER


class _FakeRaw:
    """最小的 urllib3 响应体替身：支持 read(n, decode_content=...) 和 close()。"""

    def __init__(self, body: bytes):
        import io
        self._buf = io.BytesIO(body)

    def read(self, amt=-1, decode_content=False):
        return self._buf.read(amt)

    def close(self):
        pass


def _real_response(status: int, body: bytes = b'', headers=None):
    """真实的 requests.Response（MagicMock 响应恒为真值、属性任取，测不出状态码语义）。"""
    import requests
    resp = requests.Response()
    resp.status_code = status
    resp.raw = _FakeRaw(body)
    resp.headers.update(headers or {})
    return resp


_CF_CHALLENGE = b'<html><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/g"></script>'


class TestBlockedResponseIsNotNotFound:
    """回归：非 200 的拦截页曾一律被报成「未找到」。
    拦截页恰恰很少是 200（Cloudflare 质询 403/503、限流 429），旧实现在读响应体之前就
    返回 STATUS_NOT_FOUND，WAF 识别等于从不生效 —— 用户分不清「没有账号」和「被挡了」。"""

    BODY_PLATFORM = gt.Platform('Body', 'https://x.test/{}', 'code', not_found=(b'no such user',))
    PLAIN_PLATFORM = gt.Platform('Plain', 'https://y.test/{}', 'code')

    @pytest.mark.parametrize('status', [403, 503])
    def test_body_platform_challenge_page_is_waf(self, status):
        resp = _real_response(status, _CF_CHALLENGE)
        with patch.object(gt, 'safe_get', return_value=resp):
            _, url, st = gt._check_username(self.BODY_PLATFORM, 'alice', 5)
        assert st == gt.STATUS_WAF
        assert url is None

    @pytest.mark.parametrize('status', [429, 999])
    def test_hard_block_status_is_waf_even_without_fingerprint(self, status):
        """429 限流 / 999（LinkedIn 反自动化）：状态码本身就说明对方拒绝回答。"""
        for platform in (self.BODY_PLATFORM, self.PLAIN_PLATFORM):
            with patch.object(gt, 'safe_get', return_value=_real_response(status, b'slow down')):
                _, url, st = gt._check_username(platform, 'alice', 5)
            assert st == gt.STATUS_WAF, platform.name
            assert url is None

    @pytest.mark.parametrize('status, verdict', [
        (401, gt.STATUS_WAF), (403, gt.STATUS_WAF), (406, gt.STATUS_WAF), (202, gt.STATUS_WAF),
        (500, gt.STATUS_NETWORK_ERROR), (502, gt.STATUS_NETWORK_ERROR), (503, gt.STATUS_NETWORK_ERROR)])
    def test_refusals_and_outages_are_not_reported_as_missing(self, status, verdict):
        """回归:403 / 503 没有拦截指纹时曾算「未找到」。实测乱码名返回 403 的站点里,真实账号也返回 403 的
        占 112 / 117 —— 这些状态码说的是「不让看」或「出故障」,和账号存不存在无关。"""
        for platform in (self.BODY_PLATFORM, self.PLAIN_PLATFORM):
            with patch.object(gt, 'safe_get', return_value=_real_response(status, b'<html>Forbidden</html>')):
                assert gt._check_username(platform, 'alice', 5) == (platform, None, verdict)

    @pytest.mark.parametrize('headers, verdict', [
        ({'server': 'cloudflare'}, gt.STATUS_NETWORK_ERROR),     # Cloudflare 连不上源站
        ({}, gt.STATUS_WAF)])                                    # 别家(CSDN)用 521 拦爬虫
    def test_521_depends_on_who_sends_it(self, headers, verdict):
        with patch.object(gt, 'safe_get', return_value=_real_response(521, b'<html></html>', headers=headers)):
            assert gt._check_username(self.PLAIN_PLATFORM, 'alice', 5)[2] == verdict

    def test_404_is_not_found_and_body_not_read(self):
        resp = _real_response(404, _CF_CHALLENGE)
        resp.raw.read = MagicMock(side_effect=AssertionError('404 不该读响应体'))
        with patch.object(gt, 'safe_get', return_value=resp):
            _, url, st = gt._check_username(self.BODY_PLATFORM, 'alice', 5)
        assert st == gt.STATUS_NOT_FOUND

    def test_every_platform_is_asked_with_one_get(self):
        """回归:只看状态码的平台以前用 HEAD。OK.ru、CamSoda 对不存在的用户 HEAD 也回 200(误报),
        Kaggle 对存在的用户 HEAD 回 404(漏报)。"""
        with patch.object(gt, 'safe_get', return_value=_real_response(200, b'<html>alice</html>')) as mock_get:
            assert gt._check_username(self.PLAIN_PLATFORM, 'alice', 5) == (
                self.PLAIN_PLATFORM, 'https://y.test/alice', gt.STATUS_FOUND)
        assert mock_get.call_count == 1
        assert mock_get.call_args.kwargs.get('method', 'GET') == 'GET'

    def test_200_challenge_page_is_waf(self):
        with patch.object(gt, 'safe_get', return_value=_real_response(200, _CF_CHALLENGE)):
            assert gt._check_username(self.PLAIN_PLATFORM, 'alice', 5) == (self.PLAIN_PLATFORM, None, gt.STATUS_WAF)

    @pytest.mark.parametrize('final_url', [
        'https://www.mercadolibre.com.ar/gz/account-verification?go=x', 'https://passport.weibo.com/visitor/visitor?a=enter'])
    def test_being_sent_to_a_verification_page_is_waf(self, final_url):
        resp = _real_response(200, b'<html>Hola</html>')
        resp.url = final_url
        with patch.object(gt, 'safe_get', return_value=resp):
            assert gt._check_username(self.PLAIN_PLATFORM, 'alice', 5)[2] == gt.STATUS_WAF

    def test_waf_header_detection_ignores_unrelated_values(self):
        assert gt._has_waf_headers(_real_response(403, headers={'x-amzn-waf-action': 'captcha'}))
        assert not gt._has_waf_headers(_real_response(403, headers={'cf-mitigated': 'none'}))
        assert not gt._has_waf_headers(_real_response(403, headers={'server': 'cloudflare'}))

    def test_blocked_counted_in_scan_statuses(self, monkeypatch):
        """端到端：track_username 的 _statuses 里拦截要记成 waf，供终端的提示行统计。"""
        monkeypatch.setattr(gt, '_PLATFORMS_CACHE', [self.BODY_PLATFORM])
        with patch.object(gt, 'safe_get', return_value=_real_response(403, _CF_CHALLENGE)):
            result = gt.track_username('alice', max_workers=1, show_progress=False)
        assert result['Body'] is None
        assert result['_statuses'] == {'Body': gt.STATUS_WAF}


class TestHitVerification:
    """回归：命中要用乱码用户名复查。
    近半数平台只看 HTTP 200；对「任何用户名都回 200」的站点（登录墙 / 软 404 / DNS 劫持），
    旧实现把每一次扫描都报成命中 —— 实测扫一个不存在的用户名，全库有数百个平台报「找到」。"""

    PLATFORM = gt.Platform('Site', 'https://site.test/{}', 'code')
    CONTROL = 'zqcontrol0001'

    def _scan(self, monkeypatch, fake_get, **kw):
        monkeypatch.setattr(gt, '_PLATFORMS_CACHE', [self.PLATFORM])
        monkeypatch.setattr(gt, '_make_control_username', lambda: self.CONTROL)
        with patch.object(gt, 'safe_get', side_effect=fake_get):
            return gt.track_username('alice', max_workers=1, show_progress=False, **kw)

    def test_site_that_says_yes_to_everything_is_unverifiable(self, monkeypatch):
        result = self._scan(monkeypatch, lambda url, **kw: _real_response(200))
        assert result['Site'] is None
        assert result['_statuses'] == {'Site': gt.STATUS_UNVERIFIABLE}

    def test_real_hit_survives_when_control_is_not_found(self, monkeypatch):
        def fake_get(url, **kw):
            return _real_response(200 if url.endswith('/alice') else 404)

        result = self._scan(monkeypatch, fake_get)
        assert result['Site'] == 'https://site.test/alice'
        assert result['_statuses'] == {'Site': gt.STATUS_FOUND}

    def test_inconclusive_control_keeps_the_hit(self, monkeypatch):
        """复查被拦 / 网络出错时下不了结论，不能因此丢掉真实命中。"""
        for control_resp in (None, _real_response(429)):
            def fake_get(url, _r=control_resp, **kw):
                return _real_response(200) if url.endswith('/alice') else _r

            result = self._scan(monkeypatch, fake_get)
            assert result['Site'] == 'https://site.test/alice'

    def test_miss_costs_no_extra_request(self, monkeypatch):
        calls = []

        def fake_get(url, **kw):
            calls.append(url)
            return _real_response(404)

        result = self._scan(monkeypatch, fake_get)
        assert result['Site'] is None
        assert calls == ['https://site.test/alice']

    def test_verify_hits_false_keeps_raw_verdict(self, monkeypatch):
        calls = []

        def fake_get(url, **kw):
            calls.append(url)
            return _real_response(200)

        result = self._scan(monkeypatch, fake_get, verify_hits=False)
        assert result['Site'] == 'https://site.test/alice'
        assert calls == ['https://site.test/alice']

    def test_control_username_is_valid_and_random(self):
        a, b = gt._make_control_username(), gt._make_control_username()
        assert a != b
        assert len(a) == 12 and a.isalnum() and a[0].isalpha()
        assert not gt._is_invalid_username(a)

    @pytest.mark.parametrize('lang, expected', [('zh', '无法确认'), ('en', 'unverifiable')])
    def test_unverifiable_shown_in_summary_note(self, monkeypatch, capsys, lang, expected):
        gt.set_lang(lang)
        result = self._scan(monkeypatch, lambda url, **kw: _real_response(200))
        gt.print_username_results(result, show_all=True)
        out = capsys.readouterr().out
        assert out.count(expected) == 2  # 摘要提示行 + --all 明细里的标签


class TestWmnRulesNotInverted:
    """回归：WhatsMyName 的 e_string 是「存在标志」、m_string 是「不存在标志」。
    v1.1.0 ~ v1.8.6 的构建脚本把两者接反，platforms.json 里 587 个平台对真实账号恒报
    「未找到」，对「不存在也回 200」的站点反而以最高可信度报「找到」。"""

    def test_must_contain_never_looks_like_a_not_found_message(self):
        """方向接反时最显眼的症状：「必须包含」里出现大量 'not found' 字样（修复前 200+ 条）。"""
        import re
        miss = re.compile(rb"not found|doesn.?t exist|does not exist|no such", re.I)
        suspicious = [p.name for p in gt._load_platforms_json(gt._PLATFORMS_JSON)
                      if any(miss.search(pat) for pat in p.must_contain)]
        assert len(suspicious) <= 10, f'{len(suspicious)} 条规则疑似接反: {suspicious[:20]}'

    def test_existing_account_is_found_end_to_end(self):
        """用发布的 Instapaper 规则走一遍真实判定:存在 → 找到,不存在 → 未找到。"""
        site = next(p for p in gt._load_platforms_json(gt._PLATFORMS_JSON) if p.name == 'Instapaper')
        with patch.object(gt, 'safe_get', return_value=_real_response(200, b'{"username":"alice","is_private":false}')):
            assert gt._check_username(site, 'alice', 5)[2] == gt.STATUS_FOUND
        with patch.object(gt, 'safe_get', return_value=_real_response(200, b'{"error":"no such user"}')):
            assert gt._check_username(site, 'zz', 5)[2] == gt.STATUS_NOT_FOUND


# ------------------------------------------------------------------
# email_validate
# ------------------------------------------------------------------
class TestEmailValidate:
    def test_invalid_format(self):
        result = gt.email_validate('not-an-email')
        assert result['syntax_valid'] is False
        assert '_error' in result

    def test_valid_format_with_mock_mx(self):
        with patch.object(gt, 'mx_lookup', return_value={
            'domain': 'gmail.com',
            'records': [{'preference': 5, 'exchange': 'gmail-smtp.l.google.com'}],
        }):
            result = gt.email_validate('user@gmail.com')
        assert result['syntax_valid'] is True
        assert result['mx_valid'] is True
        assert len(result['mx_records']) == 1

    def test_valid_format_no_mx(self):
        with patch.object(gt, 'mx_lookup', return_value={'_error': '没有 MX'}):
            result = gt.email_validate('user@nowhere.invalid')
        assert result['syntax_valid'] is True
        assert result['mx_valid'] is False
        assert 'mx_error' in result


# ------------------------------------------------------------------
# Color disable
# ------------------------------------------------------------------
class TestColor:
    """Color.disable 必须清空所有颜色属性，conftest 的 autouse fixture 负责恢复。"""

    def test_disable_blanks_all(self):
        gt.Color.disable()
        assert gt.Color.Re == ''
        assert gt.Color.Wh == ''
        assert gt.Color.Gr == ''
        assert gt.Color.Bl == ''
        assert gt.Color.Reset == ''
        assert gt.Color.enabled is False


# ------------------------------------------------------------------
# CLI parser smoke tests
# ------------------------------------------------------------------
class TestCliParser:
    def test_no_args(self):
        parser = gt.build_parser()
        args = parser.parse_args([])
        assert args.command is None

    def test_ip_subcommand(self):
        args = gt.build_parser().parse_args(['ip', '8.8.8.8'])
        assert args.command == 'ip'
        assert args.target == '8.8.8.8'

    def test_phone_with_region(self):
        args = gt.build_parser().parse_args(['phone', '13800138000', '--region', 'US'])
        assert args.region == 'US'

    def test_json_flag_before_subcommand(self):
        args = gt.build_parser().parse_args(['--json', 'myip'])
        assert getattr(args, 'json', False) is True

    def test_json_flag_after_subcommand(self):
        args = gt.build_parser().parse_args(['myip', '--json'])
        assert getattr(args, 'json', False) is True

    def test_json_flag_absent(self):
        args = gt.build_parser().parse_args(['myip'])
        assert getattr(args, 'json', False) is False

    def test_workers_rejects_zero(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['user', 'alice', '--workers', '0'])

    def test_workers_rejects_negative(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['user', 'alice', '--workers', '-5'])

    def test_workers_rejects_too_large(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['user', 'alice', '--workers', '500'])

    def test_workers_rejects_non_integer(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['user', 'alice', '--workers', 'abc'])

    def test_workers_accepts_valid(self):
        args = gt.build_parser().parse_args(['user', 'alice', '--workers', '50'])
        assert args.workers == 50


# ------------------------------------------------------------------
# _maybe_save 真写文件
# ------------------------------------------------------------------
class TestLoadEnvFile:
    """v1.6.8:~/.spyeyes/env 文件自动加载 API keys。"""

    def test_loads_simple_key_value(self, monkeypatch, tmp_path):
        env_file = tmp_path / 'env'
        env_file.write_text('FOO_KEY=bar123\nBAZ_KEY=qux\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'ENV_FILE', str(env_file))
        monkeypatch.delenv('FOO_KEY', raising=False)
        monkeypatch.delenv('BAZ_KEY', raising=False)
        n = gt._load_env_file()
        assert n == 2
        assert os.environ['FOO_KEY'] == 'bar123'
        assert os.environ['BAZ_KEY'] == 'qux'

    def test_handles_comments_and_blank_lines(self, monkeypatch, tmp_path):
        env_file = tmp_path / 'env'
        env_file.write_text('# 注释行\n\nFOO=val\n   \n# 又注释\nBAR=val2\n',
                            encoding='utf-8')
        monkeypatch.setattr(gt, 'ENV_FILE', str(env_file))
        monkeypatch.delenv('FOO', raising=False)
        monkeypatch.delenv('BAR', raising=False)
        n = gt._load_env_file()
        assert n == 2
        assert os.environ['FOO'] == 'val'
        assert os.environ['BAR'] == 'val2'

    def test_strips_quotes(self, monkeypatch, tmp_path):
        """支持双引号 / 单引号(里面可含空格 / 特殊字符)。"""
        env_file = tmp_path / 'env'
        env_file.write_text('A="hello world"\nB=\'foo bar\'\nC=plain\n',
                            encoding='utf-8')
        monkeypatch.setattr(gt, 'ENV_FILE', str(env_file))
        for k in ('A', 'B', 'C'):
            monkeypatch.delenv(k, raising=False)
        gt._load_env_file()
        assert os.environ['A'] == 'hello world'
        assert os.environ['B'] == 'foo bar'
        assert os.environ['C'] == 'plain'

    def test_existing_env_wins(self, monkeypatch, tmp_path):
        """已存在的 os.environ 不被文件覆盖(shell export 优先)。"""
        env_file = tmp_path / 'env'
        env_file.write_text('FOO=from_file\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'ENV_FILE', str(env_file))
        monkeypatch.setenv('FOO', 'from_shell')
        gt._load_env_file()
        assert os.environ['FOO'] == 'from_shell'  # shell 值赢

    def test_missing_file_returns_zero(self, monkeypatch, tmp_path):
        """文件不存在时静默返 0,不报错。"""
        monkeypatch.setattr(gt, 'ENV_FILE', str(tmp_path / 'nonexistent'))
        assert gt._load_env_file() == 0

    def test_malformed_lines_skipped(self, monkeypatch, tmp_path):
        """格式错的行(无 = 等)跳过,不影响其他行。"""
        env_file = tmp_path / 'env'
        env_file.write_text('VALID=ok\nno_equals_sign\n=no_key\nA_KEY=v\n',
                            encoding='utf-8')
        monkeypatch.setattr(gt, 'ENV_FILE', str(env_file))
        monkeypatch.delenv('VALID', raising=False)
        monkeypatch.delenv('A_KEY', raising=False)
        n = gt._load_env_file()
        assert n == 2  # 只有 VALID 和 A_KEY 被加载
        assert os.environ['VALID'] == 'ok'
        assert os.environ['A_KEY'] == 'v'

    def test_value_with_equals_sign(self, monkeypatch, tmp_path):
        """值里含 = 不被切断(用 partition 而不是 split)。"""
        env_file = tmp_path / 'env'
        env_file.write_text('TOKEN=abc=xyz=123\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'ENV_FILE', str(env_file))
        monkeypatch.delenv('TOKEN', raising=False)
        gt._load_env_file()
        assert os.environ['TOKEN'] == 'abc=xyz=123'


class TestFilterAliveOnly:
    """v1.6.5:智能 alive-only 过滤,wildcard 时自动严格防 DNS 劫持。"""

    def test_no_wildcard_keeps_all_alive(self):
        """正常场景(wildcard_suspect=False):所有 alive 留下。"""
        data = {
            'domain': 'example.com',
            'wildcard_suspect': False,
            'subdomains': [
                {'host': 'a.example.com', 'alive': True, 'cname': None,
                 'http_status': None, 'title': None},  # 只 DNS,无 HTTP
                {'host': 'b.example.com', 'alive': True, 'cname': None,
                 'http_status': 200, 'title': 'OK'},
                {'host': 'c.example.com', 'alive': False, 'cname': None,
                 'http_status': None},
            ],
        }
        out = gt._filter_alive_only(data)
        assert out['_filtered']['mode'] == 'alive_only'
        assert out['_filtered']['wildcard_suspect'] is False
        hosts = {s['host'] for s in out['subdomains']}
        assert hosts == {'a.example.com', 'b.example.com'}  # c 被过滤(alive=False)

    def test_wildcard_uses_strict_mode(self):
        """wildcard 场景:仅保留 HTTP 响应或真 CNAME 的 host。"""
        data = {
            'domain': 'akxan.com',
            'wildcard_suspect': True,
            'subdomains': [
                # 真站点 — HTTP 响应
                {'host': 'akxan.com', 'alive': True, 'cname': None,
                 'http_status': 200, 'title': 'Real'},
                # 真站点 — 有 CNAME
                {'host': 'cdn.akxan.com', 'alive': True,
                 'cname': 'd123.cloudfront.net.',
                 'http_status': None, 'title': None},
                # 劫持的 fake — DNS 但无 HTTP 响应
                {'host': 'about.akxan.com', 'alive': True, 'cname': None,
                 'http_status': None, 'title': None},
                {'host': 'admin.akxan.com', 'alive': True, 'cname': None,
                 'http_status': None, 'title': None},
            ],
        }
        out = gt._filter_alive_only(data)
        assert out['_filtered']['mode'] == 'alive_only_strict'
        assert out['_filtered']['wildcard_suspect'] is True
        assert out['_filtered']['hidden'] == 2  # about / admin 都被过滤
        hosts = {s['host'] for s in out['subdomains']}
        assert hosts == {'akxan.com', 'cdn.akxan.com'}

    def test_wildcard_keeps_4xx_5xx_responses(self):
        """wildcard 场景下,即使 HTTP 4xx/5xx 也算"真实站点"(只要有响应)。"""
        data = {
            'domain': 'example.com',
            'wildcard_suspect': True,
            'subdomains': [
                # 401 / 403 也保留 — 服务器在,只是要认证
                {'host': 'admin.example.com', 'alive': True, 'cname': None,
                 'http_status': 401, 'title': None},
                {'host': 'private.example.com', 'alive': True, 'cname': None,
                 'http_status': 403, 'title': None},
                {'host': 'broken.example.com', 'alive': True, 'cname': None,
                 'http_status': None, 'title': None},  # 假
            ],
        }
        out = gt._filter_alive_only(data)
        hosts = {s['host'] for s in out['subdomains']}
        assert hosts == {'admin.example.com', 'private.example.com'}

    def test_alive_false_always_filtered(self):
        """无论 wildcard 与否,alive=False 永远被过滤。"""
        for wc in (True, False):
            data = {
                'wildcard_suspect': wc,
                'subdomains': [
                    {'host': 'dead.example.com', 'alive': False,
                     'http_status': 200, 'cname': 'real.example.com'},
                    # 即使 http_status=200(残留)+ cname,alive=False 还是要过滤
                ],
            }
            out = gt._filter_alive_only(data)
            assert out['subdomains'] == []

    def test_invalid_input_returns_unchanged(self):
        """非 dict / 缺 subdomains key 时不报错,原样返回。"""
        assert gt._filter_alive_only('not a dict') == 'not a dict'
        assert gt._filter_alive_only({}) == {}
        assert gt._filter_alive_only({'foo': 'bar'}) == {'foo': 'bar'}

    def test_filtered_metadata_count_correct(self):
        """_filtered.hidden 应等于 原 subdomains 数 - 留下的数。"""
        data = {
            'wildcard_suspect': False,
            'subdomains': [
                {'host': f'h{i}.x.com', 'alive': i % 2 == 0,
                 'http_status': None, 'cname': None}
                for i in range(10)
            ],
        }
        out = gt._filter_alive_only(data)
        assert len(out['subdomains']) == 5  # 偶数 i = alive
        assert out['_filtered']['hidden'] == 5


class TestDefaultReportDir:
    """v1.8.0:智能默认 — 源码运行→项目根/Downloads/, 打包安装→~/Downloads/spyeyes/, env var 始终最高优先级。"""

    def test_source_install_uses_project_root_downloads(self, monkeypatch, tmp_path):
        """源码运行(__file__ 不在 site-packages 下) → <项目根>/Downloads/。"""
        monkeypatch.delenv('SPYEYES_REPORTS_DIR', raising=False)
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: False)
        # 临时把模块 __file__ 重定向到 tmp_path/fake_pkg/__init__.py 模拟源码运行
        fake_pkg = tmp_path / 'fake_project' / 'spyeyes'
        fake_pkg.mkdir(parents=True)
        fake_init = fake_pkg / '__init__.py'
        fake_init.write_text('')
        monkeypatch.setattr(gt, '__file__', str(fake_init))
        result = gt._default_report_dir()
        # 应该是 tmp_path/fake_project/Downloads
        expected = tmp_path / 'fake_project' / 'Downloads'
        assert result == str(expected)
        assert os.path.isdir(result)

    def test_packaged_install_uses_home_downloads_spyeyes(self, monkeypatch, tmp_path):
        """打包安装 → ~/Downloads/spyeyes/(绝不写 site-packages)。"""
        monkeypatch.delenv('SPYEYES_REPORTS_DIR', raising=False)
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: True)
        fake_home = tmp_path / 'home'
        fake_home.mkdir()
        # POSIX (Linux/macOS) 用 HOME; Windows expanduser 完全不读 HOME,
        # 优先 USERPROFILE,然后 HOMEDRIVE+HOMEPATH。两者都 patch 才跨平台正确。
        monkeypatch.setenv('HOME', str(fake_home))
        monkeypatch.setenv('USERPROFILE', str(fake_home))
        result = gt._default_report_dir()
        expected = fake_home / 'Downloads' / 'spyeyes'
        assert result == str(expected)
        assert os.path.isdir(result)

    def test_env_var_override(self, monkeypatch, tmp_path):
        """SPYEYES_REPORTS_DIR=path 始终最高优先级,无视安装方式。"""
        custom = tmp_path / 'my_reports'
        monkeypatch.setenv('SPYEYES_REPORTS_DIR', str(custom))
        result = gt._default_report_dir()
        assert result == str(custom)
        assert os.path.isdir(result)

    def test_env_var_creates_dir_if_missing(self, monkeypatch, tmp_path):
        """SPYEYES_REPORTS_DIR 指向不存在的路径 → 自动创建。"""
        custom = tmp_path / 'deep' / 'nested' / 'reports'
        monkeypatch.setenv('SPYEYES_REPORTS_DIR', str(custom))
        result = gt._default_report_dir()
        assert result == str(custom)
        assert os.path.isdir(result)

    def test_env_var_blank_falls_back_to_default(self, monkeypatch, tmp_path):
        """空字符串的 env var 不应触发 override(防止 'export X=' 误用)。"""
        monkeypatch.setenv('SPYEYES_REPORTS_DIR', '   ')  # 仅空白
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: False)
        fake_pkg = tmp_path / 'proj' / 'spyeyes'
        fake_pkg.mkdir(parents=True)
        fake_init = fake_pkg / '__init__.py'
        fake_init.write_text('')
        monkeypatch.setattr(gt, '__file__', str(fake_init))
        result = gt._default_report_dir()
        # 应走源码默认 → 项目根/Downloads/
        assert os.path.basename(result) == 'Downloads'
        assert os.path.dirname(result) == str(tmp_path / 'proj')

    def test_is_packaged_install_detects_site_packages(self, monkeypatch, tmp_path):
        """site-packages / dist-packages 任一标记出现即视为打包安装。"""
        # 模拟 pip install: __file__ 落在 .../site-packages/spyeyes/__init__.py
        fake = tmp_path / 'venv' / 'lib' / 'python3.12' / 'site-packages' / 'spyeyes' / '__init__.py'
        fake.parent.mkdir(parents=True)
        fake.write_text('')
        monkeypatch.setattr(gt, '__file__', str(fake))
        assert gt._is_packaged_install() is True

        # 模拟 debian apt python3-spyeyes: dist-packages
        fake2 = tmp_path / 'usr' / 'lib' / 'python3' / 'dist-packages' / 'spyeyes' / '__init__.py'
        fake2.parent.mkdir(parents=True)
        fake2.write_text('')
        monkeypatch.setattr(gt, '__file__', str(fake2))
        assert gt._is_packaged_install() is True

    def test_is_packaged_install_detects_source_run(self, monkeypatch, tmp_path):
        """源码 / editable install: __file__ 不在 site-packages 路径下。"""
        fake = tmp_path / 'my_project' / 'spyeyes' / '__init__.py'
        fake.parent.mkdir(parents=True)
        fake.write_text('')
        monkeypatch.setattr(gt, '__file__', str(fake))
        assert gt._is_packaged_install() is False


class TestUpdateCheck:
    """v1.8.0: 启动时静默 GitHub Release 检查 + 24h 缓存 + 完全离线降级。"""

    # ---------- 版本号解析 ----------

    def test_normalize_version_basic(self):
        assert gt._normalize_version('1.7.0') == (1, 7, 0)
        assert gt._normalize_version('v1.7.0') == (1, 7, 0)
        assert gt._normalize_version('V2.0') == (2, 0)

    def test_normalize_version_strips_prerelease_suffix(self):
        assert gt._normalize_version('v1.7.0-rc1') == (1, 7, 0)
        assert gt._normalize_version('1.7.0+build123') == (1, 7, 0)

    def test_normalize_version_invalid_returns_empty(self):
        assert gt._normalize_version('') == ()
        assert gt._normalize_version('not-a-version') == ()
        assert gt._normalize_version('1.x.0') == ()

    # ---------- 比较逻辑 ----------

    def test_is_newer_strict(self):
        assert gt._is_newer('v1.7.1', '1.7.0') is True
        assert gt._is_newer('v2.0.0', '1.99.99') is True
        assert gt._is_newer('v1.7.0', '1.7.0') is False  # 等于不算 newer
        assert gt._is_newer('v1.6.9', '1.7.0') is False

    def test_is_newer_unparseable_returns_false(self):
        """无法解析时保守返回 False(不打扰用户)。"""
        assert gt._is_newer('garbage', '1.7.0') is False
        assert gt._is_newer('v1.7.0', 'unknown') is False

    # ---------- 缓存读写 ----------

    def test_cache_round_trip(self, monkeypatch, tmp_path):
        cache_file = str(tmp_path / 'update.json')
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', cache_file)
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        payload = {'checked_at': 1234567890.0, 'latest': 'v1.8.0', 'url': 'https://x'}
        gt._write_update_cache(payload)
        assert gt._read_update_cache() == payload

    def test_read_cache_missing_returns_none(self, monkeypatch, tmp_path):
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'nope.json'))
        assert gt._read_update_cache() is None

    def test_read_cache_corrupt_returns_none(self, monkeypatch, tmp_path):
        cache_file = tmp_path / 'corrupt.json'
        cache_file.write_text('{ not json')
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(cache_file))
        assert gt._read_update_cache() is None

    # ---------- 禁用开关 ----------

    def test_disabled_via_env_var(self, monkeypatch, tmp_path):
        """SPYEYES_NO_UPDATE_CHECK=1 → get_cached_update_info 返回 None,即使缓存有新版本。"""
        monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', '1')
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        gt._write_update_cache({'checked_at': time.time(), 'latest': 'v99.0.0', 'url': 'x'})
        assert gt.get_cached_update_info() is None
        assert gt._is_update_check_disabled() is True

    def test_disabled_truthy_variants(self, monkeypatch):
        for v in ('1', 'true', 'TRUE', 'yes', 'Yes'):
            monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', v)
            assert gt._is_update_check_disabled() is True

    def test_not_disabled_default(self, monkeypatch):
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        assert gt._is_update_check_disabled() is False

    # ---------- get_cached_update_info ----------

    def test_get_cached_returns_info_when_newer(self, monkeypatch, tmp_path):
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setattr(gt, '__version__', '1.7.0')
        gt._write_update_cache({
            'checked_at': time.time(),
            'latest': 'v1.7.1',
            'url': 'https://github.com/Akxan/SpyEyes/releases/tag/v1.7.1',
        })
        info = gt.get_cached_update_info()
        assert info is not None
        assert info['latest'] == 'v1.7.1'
        assert info['current'] == '1.7.0'
        assert 'github.com' in info['url']

    def test_get_cached_returns_none_when_same_or_older(self, monkeypatch, tmp_path):
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setattr(gt, '__version__', '1.7.0')
        gt._write_update_cache({'checked_at': time.time(), 'latest': 'v1.7.0', 'url': 'x'})
        assert gt.get_cached_update_info() is None
        gt._write_update_cache({'checked_at': time.time(), 'latest': 'v1.6.0', 'url': 'x'})
        assert gt.get_cached_update_info() is None

    def test_get_cached_url_falls_back_to_template(self, monkeypatch, tmp_path):
        """缓存里 url 缺失时,用模板拼回去。"""
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setattr(gt, '__version__', '1.7.0')
        gt._write_update_cache({'checked_at': time.time(), 'latest': 'v1.8.0', 'url': None})
        info = gt.get_cached_update_info()
        assert info is not None
        assert info['url'] == 'https://github.com/Akxan/SpyEyes/releases/tag/v1.8.0'

    # ---------- 后台刷新 ----------

    def test_refresh_writes_cache_on_success(self, monkeypatch, tmp_path):
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: 'v9.9.9')
        gt.refresh_update_cache_sync()
        cache = gt._read_update_cache()
        assert cache is not None
        assert cache['latest'] == 'v9.9.9'
        assert cache['url'] == 'https://github.com/Akxan/SpyEyes/releases/tag/v9.9.9'
        assert isinstance(cache['checked_at'], float)

    def test_refresh_handles_network_failure_silently(self, monkeypatch, tmp_path):
        """fetch 返回 None → 不抛异常,**不覆盖旧 cache** (v1.8.2 post-release fix Bug #8)。

        旧行为 (v1.8.0): refresh 写 {latest: None} 到 cache → 覆盖之前 valid 数据。
        新行为: fetch 失败时不写 cache,保留旧 valid 数据。
        """
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: None)
        gt.refresh_update_cache_sync()  # 不抛
        cache = gt._read_update_cache()
        # 修复后: fetch 失败时不写 cache (文件未被创建)
        assert cache is None
        # 后续 get_cached_update_info 应静默返回 None(不通知用户)
        assert gt.get_cached_update_info() is None

    def test_refresh_skipped_when_disabled(self, monkeypatch, tmp_path):
        monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', '1')
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        called = {'n': 0}
        def fake_fetch():
            called['n'] += 1
            return 'v9.9.9'
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', fake_fetch)
        gt.refresh_update_cache_sync()
        assert called['n'] == 0  # 完全跳过 fetch
        assert gt._read_update_cache() is None

    def test_background_check_skips_when_cache_fresh(self, monkeypatch, tmp_path):
        """24h 内已查过的缓存 → 不发起新请求。"""
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        gt._write_update_cache({'checked_at': time.time(), 'latest': 'v1.7.0', 'url': None})
        called = {'n': 0}
        def fake_refresh():
            called['n'] += 1
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', fake_refresh)
        gt._start_background_update_check()
        # 守护线程存活短暂,主动 sleep 让它有机会跑(但应该立即 return,所以不会 +1)
        time.sleep(0.1)
        assert called['n'] == 0

    def test_background_check_runs_when_cache_stale(self, monkeypatch, tmp_path):
        monkeypatch.delenv('SPYEYES_NO_UPDATE_CHECK', raising=False)
        monkeypatch.setattr(gt, 'UPDATE_CACHE_FILE', str(tmp_path / 'u.json'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        # 25h 前的缓存 → 视为过期
        gt._write_update_cache({
            'checked_at': time.time() - 25 * 3600,
            'latest': 'v1.7.0',
            'url': None,
        })
        called = threading.Event()
        def fake_refresh():
            called.set()
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', fake_refresh)
        gt._start_background_update_check()
        # 线程一启动就会 set,正常情况下立刻返回;超时放宽只为繁忙的 CI 机器上线程调度慢时不误报
        assert called.wait(timeout=10.0) is True

    # ---------- print_update_notice ----------

    def test_print_update_notice_writes_to_stderr(self, monkeypatch, capsys):
        gt.set_lang('en')
        info = {'latest': 'v1.7.1', 'current': '1.7.0',
                'url': 'https://github.com/Akxan/SpyEyes/releases/tag/v1.7.1'}
        gt.print_update_notice(info)
        captured = capsys.readouterr()
        # stdout 应为空(避免污染 --json 管道)
        assert captured.out == ''
        # stderr 含核心信息
        assert 'v1.7.1' in captured.err
        assert '1.7.0' in captured.err
        assert 'github.com' in captured.err

    def test_print_update_notice_zh(self, monkeypatch, capsys):
        gt.set_lang('zh')
        gt.print_update_notice({'latest': 'v2.0.0', 'current': '1.7.0', 'url': 'X'})
        captured = capsys.readouterr()
        assert '可用' in captured.err
        assert 'v2.0.0' in captured.err

    def test_print_update_notice_source_install_shows_git_pull(self, monkeypatch, capsys):
        """源码运行(git clone / pip install -e .)用户应看到 git pull 指令。"""
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: False)
        gt.set_lang('en')
        gt.print_update_notice({'latest': 'v1.8.1', 'current': '1.8.0', 'url': 'X'})
        err = capsys.readouterr().err
        assert 'git pull' in err
        assert 'pip install -e' in err
        assert 'pip install --upgrade' not in err  # 不应混入打包指令

    def test_print_update_notice_packaged_install_points_to_upgrade_command(self, monkeypatch, capsys):
        """打包安装用户应被引导到 `spyeyes upgrade`(自动处理 pip / pipx / PEP 668),
        而不是照抄一条裸 pip 命令 —— 那在 Homebrew 等 PEP 668 环境下必然失败。"""
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: True)
        gt.set_lang('en')
        gt.print_update_notice({'latest': 'v1.8.1', 'current': '1.8.0', 'url': 'X'})
        err = capsys.readouterr().err
        assert 'spyeyes upgrade' in err
        assert 'pip install --upgrade' not in err
        assert 'git pull' not in err  # 打包用户没 repo,不应看到 git pull


class TestMaybeSave:
    def test_writes_json(self, tmp_path):
        gt._maybe_save(str(tmp_path), 'ip_8.8.8.8', {'a': 1, 'b': '中'})
        files = list(tmp_path.glob('*.json'))
        assert len(files) == 1
        loaded = json.loads(files[0].read_text(encoding='utf-8'))
        assert loaded == {'a': 1, 'b': '中'}

    def test_skip_when_no_dir(self, tmp_path):
        # save_dir=None 时不应该创建任何东西
        gt._maybe_save(None, 'foo', {'x': 1})
        assert list(tmp_path.iterdir()) == []

    def test_writes_md_file(self, tmp_path):
        out = tmp_path / 'r.md'
        gt._maybe_save(str(out), 'ip_8.8.8.8', {'country': 'US', 'city': 'MV'})
        assert out.exists()
        content = out.read_text(encoding='utf-8')
        # v1.4.1: Markdown 以 YAML frontmatter 开头
        assert content.startswith('---\n'), 'Markdown should start with YAML frontmatter'
        assert '\n# ' in content, 'Markdown should contain a top-level heading'
        assert '8.8.8.8' in content
        assert 'US' in content

    def test_writes_single_json_file(self, tmp_path):
        out = tmp_path / 'r.json'
        gt._maybe_save(str(out), 'ip_x', {'a': 1, 'b': '中'})
        loaded = json.loads(out.read_text(encoding='utf-8'))
        assert loaded == {'a': 1, 'b': '中'}

    def test_no_extension_treated_as_json_file(self, tmp_path):
        """关键 bug 回归：--save somefile（无后缀）必须当文件而非目录。
        之前会 os.makedirs 把文件名建成空目录。"""
        out = tmp_path / 'somefile'
        gt._maybe_save(str(out), 'ip_x', {'k': 'v'})
        assert out.is_file(), "无后缀路径必须创建为文件而非目录"
        loaded = json.loads(out.read_text(encoding='utf-8'))
        assert loaded == {'k': 'v'}

    def test_explicit_dir_with_trailing_slash(self, tmp_path):
        """显式以 / 结尾才创建目录。"""
        target = str(tmp_path) + os.sep
        gt._maybe_save(target, 'ip_x', {'k': 'v'})
        files = list(tmp_path.glob('*.json'))
        assert len(files) == 1

    def test_filters_private_keys_from_username_json(self, tmp_path):
        """username 扫描 JSON 输出过滤 _* 私有 key（保留 _error）。
        注意：仅 prefix='username_' 时过滤；mx/whois 不过滤（合法 _dmarc 子域）。"""
        out = tmp_path / 'r.json'
        gt._maybe_save(str(out), 'username_x', {
            'GitHub': 'https://github.com/x',
            '_statuses': {'GitHub': 'found'},  # 必须过滤
        })
        loaded = json.loads(out.read_text(encoding='utf-8'))
        assert '_statuses' not in loaded
        assert 'GitHub' in loaded


class TestEmailValidateInput:
    """email_validate 输入校验：None / 空字符串 / 空白。"""

    def test_none_input(self):
        result = gt.email_validate(None)
        assert result['syntax_valid'] is False
        assert '_error' in result

    def test_empty_string(self):
        result = gt.email_validate('')
        assert result['syntax_valid'] is False

    def test_whitespace_only(self):
        result = gt.email_validate('   ')
        assert result['syntax_valid'] is False


class TestWhoisLookup:
    """whois_lookup 防御性输入处理。"""

    def test_none_return_handled(self):
        """python-whois 在罕见 TLD 上可能返回 None 而非抛异常。"""
        if not gt.HAS_WHOIS:
            pytest.skip('whois 依赖未安装')
        with patch.object(gt.whois, 'whois', return_value=None), \
                patch.object(gt, '_rdap_query', return_value=(None, 'rdap_unsupported')):
            result = gt.whois_lookup('weird.tld', providers=False)
        assert '_error' in result

    def test_empty_domain(self):
        if not gt.HAS_WHOIS:
            pytest.skip('whois 依赖未安装')
        result = gt.whois_lookup('')
        assert '_error' in result

    def test_invalid_format_rejected_before_lookup(self):
        """非法 domain 不会进入 whois.whois，避免 internal traceback 泄漏。"""
        if not gt.HAS_WHOIS:
            pytest.skip('whois 依赖未安装')
        with patch.object(gt.whois, 'whois') as mock_whois:
            for bad in ('../etc/passwd', 'http://evil.com/', 'a\nb.com', 'no_dot'):
                result = gt.whois_lookup(bad)
                assert '_error' in result
        assert mock_whois.call_count == 0


class TestMxLookup:
    """mx_lookup 输入校验。"""

    def test_invalid_domain_rejected(self):
        """非法 domain 不会进入 dns.resolver.resolve。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        with patch.object(gt.dns.resolver, 'resolve') as mock_resolve:
            for bad in ('', '../admin', 'http://x', 'no_dot', 'a\nb'):
                result = gt.mx_lookup(bad)
                assert '_error' in result
        assert mock_resolve.call_count == 0


class TestNormalizeDomain:
    """_normalize_domain 单元测试（含 IDN 支持）。"""

    def test_valid_domains(self):
        for d in ('example.com', 'sub.example.com', 'EXAMPLE.COM', '  gmail.com  '):
            assert gt._normalize_domain(d) is not None

    def test_invalid_domains(self):
        for d in ('', '   ', 'no_dot', '../admin', 'http://x.com',
                  'a..b.com', '-bad.com', 'bad-.com', 'a\nb.com', None):
            assert gt._normalize_domain(d) is None, f"应拒绝 {d!r}"

    def test_normalizes_to_lowercase(self):
        assert gt._normalize_domain('GMAIL.COM') == 'gmail.com'

    def test_strips_whitespace(self):
        assert gt._normalize_domain('  gmail.com  ') == 'gmail.com'

    def test_idn_chinese_domain_to_punycode(self):
        """中文域名应转为 punycode（xn--）形式。"""
        result = gt._normalize_domain('中国.cn')
        assert result is not None
        assert result.startswith('xn--')

    def test_idn_japanese_domain(self):
        """日文域名同样支持。"""
        result = gt._normalize_domain('日本.jp')
        assert result is not None
        assert result.startswith('xn--')

    def test_idn_mixed_label(self):
        """混合 ASCII + Unicode label 也支持。"""
        result = gt._normalize_domain('mail.中国.cn')
        assert result is not None
        assert 'xn--' in result

    def test_already_punycode_passes_through(self):
        """已经是 punycode 形式的输入直接通过。"""
        result = gt._normalize_domain('xn--fiqs8s.cn')
        assert result == 'xn--fiqs8s.cn'


class TestEmailIDN:
    """email_validate 支持 IDN 域名（local 部分仍 ASCII）。"""

    def test_chinese_domain_email(self):
        with patch.object(gt, 'mx_lookup', return_value={
            'domain': 'xn--fiqs8s.cn',
            'records': [{'preference': 10, 'exchange': 'mx.example.com'}],
        }):
            r = gt.email_validate('user@中国.cn')
        assert r['syntax_valid'] is True

    def test_quote_in_local_part(self):
        """RFC 5321 允许 local 含 ' （之前 EMAIL_RE 拒绝了 o'malley@example.com）"""
        with patch.object(gt, 'mx_lookup', return_value={'_error': 'x', '_error_kind': gt.MX_ERR_NXDOMAIN}):
            r = gt.email_validate("o'malley@example.com")
        assert r['syntax_valid'] is True


class TestMxLookupErrorKind:
    """mx_lookup 返回稳定 _error_kind 枚举（替代 substring 嗅探）。"""

    def test_invalid_domain_kind(self):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        result = gt.mx_lookup('not_a_domain')
        assert result['_error_kind'] == gt.MX_ERR_INVALID_DOMAIN

    def test_nxdomain_kind(self):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        with patch.object(gt.dns.resolver, 'resolve',
                            side_effect=gt.dns.resolver.NXDOMAIN()):
            result = gt.mx_lookup('nonexistent.example')
        assert result['_error_kind'] == gt.MX_ERR_NXDOMAIN

    def test_no_mx_kind(self):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        with patch.object(gt.dns.resolver, 'resolve',
                            side_effect=gt.dns.resolver.NoAnswer()):
            result = gt.mx_lookup('example.com')
        assert result['_error_kind'] == gt.MX_ERR_NO_MX

    def test_dns_failed_kind_no_substring_misclassification(self):
        """关键：'NoNameservers' 含 'no' 之前会被错归为 no_mx，
        现在用稳定枚举不会再误判。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')

        class FakeNoNameservers(Exception):
            def __str__(self):
                return 'NoNameservers: All nameservers failed; no MX record cached'

        with patch.object(gt.dns.resolver, 'resolve',
                            side_effect=FakeNoNameservers()):
            result = gt.mx_lookup('example.com')
        assert result['_error_kind'] == gt.MX_ERR_DNS_FAILED, \
            "通用异常应归到 dns_failed，不能被 substring 'no' 误归 no_mx"


class TestPhoneIsValidSemantics:
    """track_phone 与 _record_history 的 is_valid 语义一致性。

    is_possible=True / is_valid=False 的号码现在不应被记为 ok=True
    （之前会，因为 _record_history 只查 _error）。"""

    def test_record_history_uses_is_valid(self, tmp_path, monkeypatch):
        """长度 OK 但号码段未分配 → is_valid=False → history 应记 ok=False。"""
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        # 模拟 track_phone 返回 is_possible=True 但 is_valid=False 的数据
        # （现实中，'+18005550199' 等保留号段可能触发）
        fake_data = {
            'is_valid': False,
            'is_possible': True,
            'country_code': 1,
            'national': 5550199,
        }
        gt._record_history('phone', argparse.Namespace(number='+15550199'), fake_data)
        with open(history_file, encoding='utf-8') as f:
            rec = json.loads(f.readline())
        assert rec['ok'] is False, "is_valid=False 应记为 ok=False"

    def test_record_history_valid_phone_records_ok(self, tmp_path, monkeypatch):
        history_file = str(tmp_path / 'h.jsonl')
        monkeypatch.setattr(gt, 'HISTORY_FILE', history_file)
        import argparse
        fake_data = {'is_valid': True, 'is_possible': True, 'country_code': 86}
        gt._record_history('phone', argparse.Namespace(number='+8613800138000'), fake_data)
        with open(history_file, encoding='utf-8') as f:
            rec = json.loads(f.readline())
        assert rec['ok'] is True


class TestNoHistoryEnvVar:
    """v1.0.x 加固：SPYEYES_NO_HISTORY=1 禁用历史记录（隐私选项）。
    SECURITY.md 承诺的「敏感场景禁用」必须真生效。"""

    def test_env_var_disables_history_write(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setenv('SPYEYES_NO_HISTORY', '1')
        gt.append_history('ip', '8.8.8.8', {'ok': True})
        # 文件不应被创建
        assert not h.exists()

    def test_env_var_disable_with_yes(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setenv('SPYEYES_NO_HISTORY', 'yes')
        gt.append_history('ip', '8.8.8.8', {'ok': True})
        assert not h.exists()

    def test_no_env_var_writes_normally(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.delenv('SPYEYES_NO_HISTORY', raising=False)
        gt.append_history('ip', '8.8.8.8', {'ok': True})
        assert h.exists()
        assert '8.8.8.8' in h.read_text(encoding='utf-8')


class TestUsernameC1ControlChars:
    """Round 9 加固：C1 控制字符 (0x80-0x9F) 也必须拒绝。
    含 NEL=0x85 / CSI=0x9B —— xterm 系终端解释为 ANSI escape 起始字节，
    可用于终端 escape injection。"""

    def test_c1_nel_rejected(self):
        """U+0085 (NEL) 被某些终端解释为换行。"""
        assert gt._is_invalid_username('foo\x85bar') is True

    def test_c1_csi_rejected(self):
        """U+009B (CSI) 是 ANSI escape 起始字节。"""
        assert gt._is_invalid_username('admin\x9b[31m') is True

    def test_c1_range_rejected(self):
        for c in ('\x80', '\x88', '\x90', '\x9f'):
            assert gt._is_invalid_username(f'a{c}b') is True

    def test_unicode_line_separator_rejected(self):
        """U+2028 / U+2029 / U+0085 在 markdown 中被视为换行 → 注入伪标题。"""
        assert gt._is_invalid_username('foo\u2028bar') is True
        assert gt._is_invalid_username('foo\u2029bar') is True


class TestMdEscapeUnicodeLineSeparators:
    """Round 9 加固：_md_escape 需替换 U+2028/U+2029/U+0085 为空格
    （str.splitlines() 视其为换行 → markdown 渲染注入伪标题）。"""

    def test_u2028_replaced(self):
        result = gt._md_escape('foo\u2028# fake header')
        assert '\u2028' not in result

    def test_u2029_replaced(self):
        assert '\u2029' not in gt._md_escape('a\u2029b')

    def test_nel_replaced(self):
        assert '\x85' not in gt._md_escape('a\x85b')


class TestSaveWhitespaceTarget:
    """Round 9 加固：_maybe_save 拒绝纯空白 target（' ' 是 truthy，会真创建文件）。"""

    def test_single_space_rejected(self, tmp_path, monkeypatch):
        # 切到 tmp 避免污染 cwd
        monkeypatch.chdir(tmp_path)
        gt._maybe_save(' ', 'ip_x', {'k': 'v'})
        # 空白 target 不应创建文件
        files = list(tmp_path.iterdir())
        assert ' ' not in [f.name for f in files], "纯空格 target 不应创建文件"

    def test_tab_only_rejected(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        gt._maybe_save('\t', 'ip_x', {'k': 'v'})
        files = list(tmp_path.iterdir())
        assert '\t' not in [f.name for f in files]


class TestUsernameControlChars:
    """Round 8 加固：控制字符（NUL / SOH / DEL 等）也应被拒绝。
    攻击场景：'admin\\x00garbage' 在某些日志聚合器中被截断为 'admin'，
    导致审计日志显示与实际查询不一致（防御性日志注入）。"""

    def test_nul_byte_rejected(self):
        assert gt._is_invalid_username('admin\x00') is True
        assert gt._is_invalid_username('a\x00b') is True

    def test_low_control_chars_rejected(self):
        for c in ('\x01', '\x02', '\x08', '\x0e', '\x1b', '\x1f'):
            assert gt._is_invalid_username(f'foo{c}bar') is True

    def test_del_char_rejected(self):
        assert gt._is_invalid_username('foo\x7fbar') is True

    def test_normal_unicode_still_accepted(self):
        """普通 Unicode（中文/日文）不应被控制字符检测误伤。"""
        assert gt._is_invalid_username('张三') is False
        assert gt._is_invalid_username('alice') is False


class TestLoadPlatformsJsonRobust:
    """Round 8 加固：_load_platforms_json 对损坏 / 恶意 JSON 必须不崩溃。"""

    def test_non_list_top_level_returns_empty(self, tmp_path):
        """JSON 顶层是 null / int / dict 时不应崩 TypeError。"""
        for content in ('null', '42', '"x"', 'true', '{"k": "v"}'):
            p = tmp_path / 'platforms.json'
            p.write_text(content, encoding='utf-8')
            assert gt._load_platforms_json(str(p)) == []

    def test_item_with_null_name_skipped(self, tmp_path):
        """单条 item name=null 不应让 _dedup_platforms 抛 AttributeError。"""
        p = tmp_path / 'platforms.json'
        p.write_text(json.dumps([
            {'name': None, 'url': 'https://x.com/{}'},
            {'name': 'GoodSite', 'url': 'https://good.com/{}'},
        ]), encoding='utf-8')
        result = gt._load_platforms_json(str(p))
        # 坏条被跳过，好条保留
        assert len(result) == 1
        assert result[0].name == 'GoodSite'

    def test_item_missing_name_skipped(self, tmp_path):
        p = tmp_path / 'platforms.json'
        p.write_text(json.dumps([
            {'url': 'https://x.com/{}'},  # 无 name
            {'name': 'OK', 'url': 'https://ok.com/{}'},
        ]), encoding='utf-8')
        result = gt._load_platforms_json(str(p))
        assert len(result) == 1

    def test_item_url_no_template_skipped(self, tmp_path):
        """url 不含 {} 占位符的条目跳过（无法 format username）。"""
        p = tmp_path / 'platforms.json'
        p.write_text(json.dumps([
            {'name': 'Bad', 'url': 'https://x.com/profile'},  # 无 {}
            {'name': 'OK', 'url': 'https://ok.com/{}'},
        ]), encoding='utf-8')
        result = gt._load_platforms_json(str(p))
        assert len(result) == 1
        assert result[0].name == 'OK'

    def test_non_dict_item_skipped(self, tmp_path):
        p = tmp_path / 'platforms.json'
        p.write_text(json.dumps([
            'string-not-dict',
            42,
            None,
            {'name': 'OK', 'url': 'https://ok.com/{}'},
        ]), encoding='utf-8')
        result = gt._load_platforms_json(str(p))
        assert len(result) == 1


class TestUsernameDotInjection:
    """Round 7 加固：username='.' / '..' / '.foo' / 'foo.' 拼到任意 URL 模板会
    触发假命中（github.com/. 返回首页 200 → 不含 not_found 模式 → 假报「找到」）。
    211 个 curated 平台无 regex_check，对此类输入完全没保护层。"""

    def test_single_dot_rejected(self):
        result = gt.track_username('.', max_workers=1, show_progress=False)
        assert '_error' in result, "'.' 拼到 URL 触发路径穿越，必须早返"

    def test_double_dot_rejected(self):
        result = gt.track_username('..', max_workers=1, show_progress=False)
        assert '_error' in result

    def test_dotdot_in_middle_rejected(self):
        result = gt.track_username('foo..bar', max_workers=1, show_progress=False)
        assert '_error' in result

    def test_leading_dot_rejected(self):
        result = gt.track_username('.foo', max_workers=1, show_progress=False)
        assert '_error' in result

    def test_trailing_dot_rejected(self):
        result = gt.track_username('foo.', max_workers=1, show_progress=False)
        assert '_error' in result

    def test_check_username_directly_also_rejects(self):
        """_check_username 也独立校验（深度防御）。"""
        p = gt.Platform('GitHub', 'https://github.com/{}', 'code')
        with patch.object(gt, 'safe_get') as mock_get:
            _, url, status = gt._check_username(p, '..', 5)
        assert mock_get.call_count == 0
        assert status == gt.STATUS_INVALID_USERNAME

    def test_normal_username_with_dot_in_middle_still_works(self):
        """合法 username 含点（非首尾、非连续）仍接受：bob.smith / a.b.c."""
        p = gt.Platform('X', 'https://x.com/{}', 'social')
        fake = MagicMock(status_code=200)
        with patch.object(gt, 'safe_get', return_value=fake):
            _, _, status = gt._check_username(p, 'bob.smith', 5)
        assert status == gt.STATUS_FOUND


class TestNormalizeDomainExtras:
    """Round 7 加固：trailing-dot FQDN + underscore-label OSINT 子域。"""

    def test_trailing_dot_fqdn_accepted(self):
        """'example.com.' 是合法 DNS FQDN，应被规范化为 'example.com'。"""
        assert gt._normalize_domain('example.com.') == 'example.com'

    def test_underscore_label_dmarc_accepted(self):
        """_dmarc.example.com 是合法 DKIM/DMARC 子域（OSINT 常用）。"""
        result = gt._normalize_domain('_dmarc.example.com')
        assert result == '_dmarc.example.com'

    def test_underscore_label_acme_accepted(self):
        """_acme-challenge.example.com 是合法 ACME 验证子域。"""
        result = gt._normalize_domain('_acme-challenge.example.com')
        assert result is not None
        assert '_acme-challenge' in result

    def test_dual_underscore_labels(self):
        """多个 _ label 都接受。"""
        assert gt._normalize_domain('_dmarc._domainkey.example.com') is not None


class TestWhoisDateFiltersNone:
    """Round 7 加固：_whois_date 过滤 list 内的 None / 异常元素。"""

    def test_list_with_none_filtered(self):
        import datetime as dt
        result = gt._whois_date([dt.datetime(2020, 1, 1), None, dt.datetime(2020, 6, 1)])
        assert result is not None
        assert len(result) == 2
        assert 'None' not in str(result), "不应有 'None' 字面字符串污染输出"

    def test_all_none_returns_none(self):
        result = gt._whois_date([None, None])
        assert result is None


class TestRecordHistoryUnknownCmd:
    """Round 7 加固：未知 cmd 不写空 entry 污染历史。"""

    def test_unknown_cmd_no_history_entry(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        gt._record_history('not_a_real_cmd', argparse.Namespace(), {})
        # 文件可能不存在或为空（早 return 不写）
        assert not h.exists() or h.read_text() == ''


class TestUsernameUrlInjection:
    """v1.0.x 加固：username 含 URL 元字符 / 空白时拒绝（防假阳性 + 主机劫持）。

    场景:
    - 'foo?x=1' 拼到 github.com/{} → 实际访问 /foo?x=1 → 假命中
    - 'a@b' 拼到 'https://{}.tumblr.com' → 主机变 b.tumblr.com
    - '../etc' 拼到任意模板 → 路径穿越
    """

    def test_question_mark_rejected(self):
        p = gt.Platform('GitHub', 'https://github.com/{}', 'code')
        with patch.object(gt, 'safe_get') as mock_get:
            _, url, status = gt._check_username(p, 'foo?bar=1', 5)
        assert mock_get.call_count == 0, "URL 元字符应在送进 platform.url.format 前被拦"
        assert status == gt.STATUS_INVALID_USERNAME

    def test_at_sign_rejected(self):
        p = gt.Platform('Tumblr', 'https://{}.tumblr.com', 'social')
        with patch.object(gt, 'safe_get') as mock_get:
            _, url, status = gt._check_username(p, 'a@evil.com', 5)
        assert mock_get.call_count == 0
        assert status == gt.STATUS_INVALID_USERNAME

    def test_path_traversal_rejected(self):
        p = gt.Platform('X', 'https://x.com/{}', 'social')
        with patch.object(gt, 'safe_get') as mock_get:
            _, url, status = gt._check_username(p, '../etc', 5)
        assert mock_get.call_count == 0
        assert status == gt.STATUS_INVALID_USERNAME

    def test_whitespace_rejected(self):
        p = gt.Platform('X', 'https://x.com/{}', 'social')
        with patch.object(gt, 'safe_get') as mock_get:
            _, url, status = gt._check_username(p, 'a b', 5)
        assert mock_get.call_count == 0
        assert status == gt.STATUS_INVALID_USERNAME

    def test_normal_username_still_accepted(self):
        """合法 username（字母数字 . - _ +）应正常通过。"""
        p = gt.Platform('X', 'https://x.com/{}', 'social')
        fake = MagicMock(status_code=200)
        with patch.object(gt, 'safe_get', return_value=fake):
            for name in ('alice', 'bob.smith', 'user-1', 'a_b', 'name+1'):
                _, _, status = gt._check_username(p, name, 5)
                assert status == gt.STATUS_FOUND, f"应接受合法 username {name!r}"


class TestSymlinkInstall:
    """_PLATFORMS_JSON 用 realpath 而非 abspath：通过 symlink 部署时仍能找到 data。"""

    def test_uses_realpath(self, tmp_path):
        """模拟 brew / pipx 的装法:包目录里的 __init__.py 是指向真实文件的符号链接,
        旁边没有 data/。用 abspath 会去链接所在目录找 platforms.json → 找不到 →
        静默只剩精选的 200 来个平台;realpath 才能找到真实目录里的数据。"""
        import subprocess
        real_init = os.path.realpath(gt.__file__)
        pkg = tmp_path / 'site' / 'spyeyes'
        pkg.mkdir(parents=True)
        try:
            os.symlink(real_init, pkg / '__init__.py')
        except (OSError, NotImplementedError):
            pytest.skip('当前环境不能创建符号链接')
        code = ('import sys; sys.path.insert(0, sys.argv[1]); import spyeyes; '
                'print(spyeyes.__file__); print(len(spyeyes.PLATFORMS))')
        env = {**os.environ, 'HOME': str(tmp_path), 'USERPROFILE': str(tmp_path),
               'SPYEYES_NO_UPDATE_CHECK': '1'}
        proc = subprocess.run([sys.executable, '-c', code, str(tmp_path / 'site')],
                              capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=60)
        assert proc.returncode == 0, proc.stderr
        loaded_from, count = proc.stdout.split()
        assert os.path.dirname(loaded_from) == str(pkg)          # 确实是从链接那边导入的
        assert int(count) > 2500, f'只加载到 {count} 个平台 —— data/ 没找到'


class TestReadHistoryEdgeCases:
    """v1.0.x 加固：limit≤0 返回空（与 argparse 校验一致）；UnicodeDecodeError 容错。"""

    def test_limit_zero_returns_empty(self, tmp_path, monkeypatch):
        """limit=0 应返回空（之前 entries[-0:] 退化为 entries[0:] 全返回反直觉）。
        argparse 用 _positive_int 已拒绝 0；这里是函数级深度防御。"""
        h = tmp_path / 'h.jsonl'
        h.write_text('\n'.join([
            json.dumps({'cmd': 'ip', 'query': '1.1.1.1', 'ok': True}),
            json.dumps({'cmd': 'ip', 'query': '8.8.8.8', 'ok': True}),
        ]) + '\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        assert gt.read_history(limit=0) == []

    def test_limit_negative_returns_empty(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        h.write_text(json.dumps({'cmd': 'ip', 'query': 'x'}) + '\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        assert gt.read_history(limit=-5) == []

    def test_argparse_rejects_zero_limit(self):
        """CLI 层 --limit 0 被 _positive_int 拒绝。"""
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['history', '--limit', '0'])

    def test_argparse_rejects_negative_limit(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['history', '--limit', '-1'])

    def test_non_utf8_bytes_handled(self, tmp_path, monkeypatch):
        """外部进程写入 GBK 字节让整个 read_history 不应挂。"""
        h = tmp_path / 'h.jsonl'
        h.write_bytes(b'{"cmd":"ip","query":"x","ok":true}\n\xff\xfe garbage\n')
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        # 不应抛 UnicodeDecodeError
        result = gt.read_history(limit=10)
        # 至少能拿到合法的第一条
        assert len(result) >= 1
        assert result[0]['query'] == 'x'


class TestLoadConfigUnicodeDecode:
    """config.json 含非 UTF-8 字节也不应让 load_config 挂。"""

    def test_non_utf8_returns_empty(self, tmp_path, monkeypatch):
        c = tmp_path / 'config.json'
        c.write_bytes(b'\xff\xfe garbage')
        monkeypatch.setattr(gt, 'CONFIG_FILE', str(c))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        # 不应抛 UnicodeDecodeError
        assert gt.load_config() == {}


class TestHistoryTimestampHasTimezone:
    """append_history 写入的 ts 应含时区（OSINT 跨时区分析需要 TZ 信息）。"""

    def test_ts_has_timezone_offset(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        gt.append_history('ip', '8.8.8.8', {'ok': True})
        line = h.read_text(encoding='utf-8').strip()
        rec = json.loads(line)
        ts = rec['ts']
        # 应该是 ISO 格式 + 时区（+HHMM 或 -HHMM）或 UTC Z
        # 至少不是裸的 'YYYY-MM-DDTHH:MM:SS'
        # 具体检查：长度应大于 19（裸格式只有 19 字符）
        assert len(ts) > 19 or ts.endswith('Z'), \
            f"ts '{ts}' 应包含时区偏移，否则无法跨时区追溯"


class TestMarkdownSubdomainNotStripped:
    """Round 15 加固：_to_markdown 通用 dict 分支也不应过滤 _dmarc 等合法子域。
    （之前 _maybe_save Round 7 修了，但 _to_markdown 内部仍用 _platform_only）"""

    def test_underscore_subdomain_kept_in_md(self):
        """模拟批量 mx 结果含 _dmarc 子域，写入 markdown 表格应保留。"""
        data = {
            '_dmarc.example.com': {'records': '1 mx1'},
            'normal.com': {'records': '5 mx2'},
        }
        # prefix 'mx_xxx' 不是 username_，应保留所有 key
        md = gt._to_markdown('mx_x', data)
        assert '_dmarc.example.com' in md, \
            "批量 mx/whois 写 markdown 时合法 _dmarc 子域不应被过滤"
        assert 'normal.com' in md

    def test_username_md_still_filters_private(self):
        """username 扫描结果仍过滤 _statuses 等私有 key。"""
        data = {
            'GitHub': 'https://github.com/x',
            '_statuses': {'GitHub': 'found'},
        }
        md = gt._to_markdown('username_x', data)
        # username 路径走专用分支（不是通用 dict），_statuses 仍不出现
        assert '_statuses' not in md or '\\_statuses' in md


class TestPrivateSubdomainSavedNotStripped:
    """v1.0.x 加固：批量 mx/whois 保存时不应过滤 _dmarc.x.com 等合法子域。
    （之前 _maybe_save 无条件套用 _platform_only → 数据丢失）"""

    def test_underscore_subdomain_kept_in_mx_save(self, tmp_path):
        """模拟批量 mx 结果：含 _dmarc 子域的合法 result。"""
        save_file = tmp_path / 'r.json'
        data = {
            '_dmarc.example.com': {'records': [{'preference': 1, 'exchange': 'mx1'}]},
            'normal.com': {'records': [{'preference': 5, 'exchange': 'mx2'}]},
        }
        # prefix 'mx_xxx' 不是 username_，所以应保留所有 key
        gt._maybe_save(str(save_file), 'mx_x', data)
        loaded = json.loads(save_file.read_text(encoding='utf-8'))
        assert '_dmarc.example.com' in loaded, \
            "批量 mx/whois 保存时合法 _dmarc 子域不应被过滤"
        assert 'normal.com' in loaded

    def test_username_save_still_filters_private_keys(self, tmp_path):
        """验证 username 路径仍过滤 _statuses 等私有 key。"""
        save_file = tmp_path / 'r.json'
        data = {
            'GitHub': 'https://github.com/x',
            '_statuses': {'GitHub': 'found'},
        }
        gt._maybe_save(str(save_file), 'username_x', data)
        loaded = json.loads(save_file.read_text(encoding='utf-8'))
        assert 'GitHub' in loaded
        assert '_statuses' not in loaded


class TestWhoisDateList:
    """python-whois 对某些 TLD 返回 list[datetime]，str() 会得到 repr 字符串。"""

    def test_list_datetime_serialized_as_list_of_strings(self):
        if not gt.HAS_WHOIS:
            pytest.skip('whois 依赖未安装')
        import datetime as dt
        fake_w = type('FakeWhois', (), {
            'domain_name': 'test.com',
            'registrar': 'Test',
            'creation_date': dt.datetime(2020, 1, 1),
            'expiration_date': dt.datetime(2030, 1, 1),
            'updated_date': [dt.datetime(2025, 1, 1), dt.datetime(2025, 6, 1)],
            'name_servers': ['ns1.test.com'],
            'status': 'ok',
            'emails': ['admin@test.com'],
            'org': 'Test Org',
            'country': 'US',
        })()
        with patch.object(gt.whois, 'whois', return_value=fake_w), \
                patch.object(gt, '_rdap_query', return_value=(None, 'network')):
            result = gt.whois_lookup('test.com', providers=False)
        assert isinstance(result['updated_date'], list), \
            "list[datetime] 应序列化为 list of str，不是 repr 字符串"
        assert len(result['updated_date']) == 2
        assert all(isinstance(d, str) for d in result['updated_date'])
        # 单个 datetime 仍是字符串
        assert isinstance(result['creation_date'], str)
        assert isinstance(result['expiration_date'], str)


class TestIPv6ScopeIdRejected:
    """v1.0.x 加固：fe80::1%eth0 等带 scope_id 的 IPv6 会让 URL 包含 % 触发
    urllib3 解析错误，最终用户只看到「网络错误」误导。直接拒绝。"""

    def test_ipv6_with_scope_id_rejected_without_api_call(self):
        with patch.object(gt, 'safe_get') as mock_get:
            data = gt.track_ip('fe80::1%eth0')
        assert mock_get.call_count == 0, "scope_id 应在送进 URL 前被拦"
        assert '_error' in data
        assert 'fe80' in data['_error']

    def test_normal_ipv6_still_accepted(self):
        fake = MagicMock()
        fake.json.return_value = {'success': True, 'type': 'IPv6'}
        with patch.object(gt, 'safe_get', return_value=fake):
            data = gt.track_ip('2001:4860:4860::8888')
        assert '_error' not in data


class TestEmailMxErrorMsgFriendly:
    """Round 29 加固：print_email 显示 i18n 友好消息而非英文枚举字符串。
    （之前用户看到 'nxdomain' 而不是「域名不存在：x.com」）"""

    def test_email_validate_includes_friendly_msg(self):
        """email_validate 返回 mx_error_msg（i18n 友好消息）+ mx_error（枚举）。"""
        with patch.object(gt, 'mx_lookup', return_value={
            '_error': '域名不存在：example.com',
            '_error_kind': gt.MX_ERR_NXDOMAIN,
        }):
            r = gt.email_validate('user@example.com')
        # 程序判定面：稳定枚举
        assert r['mx_error'] == 'nxdomain'
        # UI 显示面：i18n 友好消息
        assert r['mx_error_msg'] == '域名不存在：example.com'


class TestRunCli:
    """run_cli 端到端覆盖。
    autouse fixture 隔离 HISTORY_FILE / CONFIG_DIR，防止测试污染用户家目录
    （v1.0.x 加固：之前每次 pytest 都会在 ~/.spyeyes/history.jsonl 增条目）"""

    @pytest.fixture(autouse=True)
    def _isolate_history(self, tmp_path, monkeypatch):
        """每个 TestRunCli 测试都自动重定向 HISTORY_FILE/CONFIG_DIR 到 tmp。"""
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))

    def _make_args(self, **kwargs):
        import argparse
        return argparse.Namespace(**kwargs)

    def test_ip_success_returns_0(self, capsys, monkeypatch):
        monkeypatch.setattr(gt, 'track_ip', lambda x: {'country': 'US'})
        args = self._make_args(command='ip', target='8.8.8.8', json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        out = capsys.readouterr().out
        assert 'US' in out

    def test_ip_error_returns_1(self, capsys, monkeypatch):
        monkeypatch.setattr(gt, 'track_ip', lambda x: {'_error': 'invalid'})
        args = self._make_args(command='ip', target='garbage', json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 1

    def test_unknown_cmd_returns_2(self):
        args = self._make_args(command='not_a_real_cmd', json=False, save=None)
        rc = gt.run_cli(args)
        assert rc == 2

    def test_history_subcommand_returns_0(self, tmp_path, capsys):
        # HISTORY_FILE 已被 fixture 隔离
        args = self._make_args(command='history', limit=10, search=None,
                                json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0

    def test_history_save_actually_writes(self, tmp_path, capsys):
        """Round 24 加固: history --save 之前早 return 0 静默丢失。
        现在必须真写文件。"""
        save_path = str(tmp_path / 'h.json')
        # 先写一条历史
        gt.append_history('ip', '8.8.8.8', {'ok': True})
        args = self._make_args(command='history', limit=10, search=None,
                                json=True, save=save_path)
        rc = gt.run_cli(args)
        assert rc == 0
        assert os.path.exists(save_path), "history --save 必须真写文件，不能静默丢失"
        # 内容应是 list 含 1 条
        loaded = json.loads(open(save_path).read())
        assert isinstance(loaded, list) and len(loaded) >= 1

    def test_myip_network_failure_returns_1(self, capsys, monkeypatch):
        """v1.0.x 加固：myip 网络失败时 exit 1（之前 ip=None 仍 exit 0
        让 shell `spyeyes myip || handle` 误判成功）。"""
        monkeypatch.setattr(gt, 'lookup_my_ip', lambda direct: {'ip': None, '_error': 'x'})
        args = self._make_args(command='myip', json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 1

    def test_myip_success_returns_0(self, capsys, monkeypatch):
        monkeypatch.setattr(gt, 'lookup_my_ip', lambda direct: {'ip': '192.0.2.1', 'proxied': None})
        args = self._make_args(command='myip', json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0

    def test_batch_whois_dispatched_to_batch_lookup(self, monkeypatch):
        """多个 domain 时 run_cli 走 _batch_lookup 而非单次 whois_lookup。"""
        called = {'batch': 0, 'single': 0}

        def fake_batch(fn, items, max_workers=10):
            called['batch'] += 1
            return {item: {'domain': item} for item in items}

        def fake_single(d):
            called['single'] += 1
            return {'domain': d}

        monkeypatch.setattr(gt, '_batch_lookup', fake_batch)
        monkeypatch.setattr(gt, 'whois_lookup', fake_single)

        gt.run_cli(self._make_args(command='whois', domains=['example.com'],
                                    json=True, save=None))
        gt.run_cli(self._make_args(command='whois',
                                    domains=['example.com', 'test.com'],
                                    json=True, save=None))
        assert called['batch'] == 1
        assert called['single'] == 1

    def test_save_called_on_success(self, tmp_path, monkeypatch, capsys):
        save_path = str(tmp_path / 'r.json')
        monkeypatch.setattr(gt, 'track_ip', lambda x: {'country': 'US'})
        args = self._make_args(command='ip', target='8.8.8.8',
                                json=True, save=save_path)
        rc = gt.run_cli(args)
        assert rc == 0
        assert os.path.exists(save_path)


class TestPhoneInvalid:
    """track_phone 拒绝可解析但 not_possible 的号码。"""

    def test_parse_failure_rejected(self):
        """'+1' / '+86' 等极短输入直接 NumberParseException 路径被拒。"""
        for n in ('+1', '+86', '+861'):
            result = gt.track_phone(n)
            assert '_error' in result, f"应拒绝 {n}"

    def test_possible_but_invalid_rejected(self):
        """'+123' / '+1234' parse 成功但 is_possible_number=False —— 走新加的防御。
        没有这层防御 _record_history 会把它误记为成功（'_error' not in data）。"""
        for n in ('+123', '+1234', '+12345', '+8612', '+86123'):
            result = gt.track_phone(n)
            assert '_error' in result, f"应拒绝 is_possible=False 的 {n}"
            # 必须走新加的防御消息，不是 NumberParseException 消息
            assert ('不可解析' in result['_error']
                    or 'not a possible' in result['_error'].lower()), \
                f"{n} 应走 is_possible 防御，实际：{result['_error']}"

    def test_normal_number_still_works(self):
        result = gt.track_phone('+8613800138000')
        assert '_error' not in result
        assert result['is_valid'] is True


class TestMarkdownBacktickInjection:
    """v1.0.x 加固：防 backtick 跳出 inline code 注入 markdown。
    （之前测试用 'A or B' 短路逻辑形同虚设，已重写为独立断言）"""

    def test_user_input_backtick_is_escaped(self):
        """username 含 backtick 必须被 \\` 转义，不能原样进 markdown。"""
        md = gt._to_markdown('username_foo`bar`baz',
                              {'GitHub': 'https://github.com/foo'})
        # 关键断言：原始未转义的 backtick 不应在 query 字段出现（除了 ``` 三反引号代码块）
        # 用户输入区是 query (foo`bar`baz)，应已被 _md_escape 转义为 foo\`bar\`baz
        assert 'foo\\`bar\\`baz' in md, \
            f"username 中的 backtick 必须被 \\\\` 转义，实际 md:\n{md}"

    def test_dict_value_backtick_escaped(self):
        """dict value 含 backtick 也必须转义（不能跳出 inline code 注入 HTML）。"""
        md = gt._to_markdown('ip_8.8.8.8',
                              {'note': 'normal `dangerous` more'})
        # 真正的安全检查：原始 `dangerous` 必须被转义（出现 \\`dangerous\\`）
        assert '\\`dangerous\\`' in md, \
            f"dict value 中的 backtick 必须转义，实际 md:\n{md}"

    def test_md_escape_function_directly(self):
        """直接测 _md_escape 函数：所有 backtick 必须前置 \\\\."""
        result = gt._md_escape('a`b`c')
        assert result == 'a\\`b\\`c'
        # pipe / newline 也必须转义
        assert gt._md_escape('a|b') == 'a\\|b'
        assert gt._md_escape('a\nb') == 'a b'


class TestDirHasLazyPlatforms:
    """PEP 562 __getattr__ 不应破坏 introspection（IDE 自动补全等）。"""

    def test_platforms_visible_via_dir(self):
        assert 'PLATFORMS' in dir(gt)

    def test_other_attrs_still_visible(self):
        d = dir(gt)
        for attr in ('track_ip', 'track_username', 'whois_lookup',
                     '__version__', 'MAX_USERNAME_LENGTH'):
            assert attr in d, f"{attr} 应在 dir() 里"


class TestPlatformImmutable:
    """Platform NamedTuple 不可变性回归测试。"""

    def test_cannot_set_attribute(self):
        p = gt.Platform('X', 'https://x.com/{}', 'code')
        with pytest.raises(AttributeError):
            p.name = 'Y'  # type: ignore[misc]

    def test_default_fields_are_tuples(self):
        p = gt.Platform('X', 'https://x.com/{}', 'code')
        assert isinstance(p.not_found, tuple)
        assert isinstance(p.must_contain, tuple)


class TestDetectWafStringInput:
    """_detect_waf 防御性接受 str 输入（contract 是 bytes）。"""

    def test_str_input_handled(self):
        # 不应抛 TypeError
        assert gt._detect_waf('cdn-cgi/challenge-platform') is True

    def test_non_bytes_non_str_returns_false(self):
        assert gt._detect_waf(None) is False
        assert gt._detect_waf(123) is False


class TestHistoryCorruption:
    """守护：history.jsonl 单行损坏不应让整个 read_history 挂掉。"""

    def test_corrupted_line_skipped(self, tmp_path, monkeypatch):
        history_file = tmp_path / 'h.jsonl'
        history_file.write_text(
            '{"valid": 1}\n'
            '{garbage not json\n'
            '{"valid": 2}\n',
            encoding='utf-8',
        )
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(history_file))
        result = gt.read_history()
        # 应跳过损坏行，返回 2 条合法记录
        assert len(result) == 2
        assert all('valid' in r for r in result)

    def test_missing_file_returns_empty(self, tmp_path, monkeypatch):
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'nonexistent.jsonl'))
        assert gt.read_history() == []


class TestConfigCorruption:
    """守护：config.json 损坏不应让 load_config 挂掉。"""

    def test_corrupted_json_returns_empty_dict(self, tmp_path, monkeypatch):
        config_file = tmp_path / 'config.json'
        config_file.write_text('{not valid json', encoding='utf-8')
        monkeypatch.setattr(gt, 'CONFIG_FILE', str(config_file))
        # 也要重定向 CONFIG_DIR,不碰真实的配置目录
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        assert gt.load_config() == {}


class TestSavePermissionError:
    """v1.1.x 加固：_maybe_save 遇到 OSError 友好提示而非抛 traceback。
    用 mock 模拟而非真实 chmod —— Windows chmod(0o555) 是 no-op，跨平台不稳。"""

    def test_permission_denied_handled(self, tmp_path, capsys, monkeypatch):
        """open() 抛 PermissionError 时应打印错误而非崩溃。"""
        target = str(tmp_path / 'r.json')

        real_open = open

        def fake_open(path, *args, **kwargs):
            # 仅对目标文件抛错，其它（i18n 加载等）正常
            if str(path) == target:
                raise PermissionError(13, 'Permission denied')
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr('builtins.open', fake_open)
        # 不应抛 PermissionError
        gt._maybe_save(target, 'ip_x', {'k': 'v'})
        captured = capsys.readouterr()
        # 必须有错误提示（中英任意）
        combined = (captured.err + captured.out).lower()
        assert 'error' in combined or '错' in (captured.err + captured.out) or \
               'permission' in combined or '失败' in (captured.err + captured.out) or \
               '无法' in (captured.err + captured.out)

    def test_makedirs_failure_handled(self, tmp_path, capsys, monkeypatch):
        """os.makedirs 抛 OSError（如 NotADirectoryError）时应友好处理 + 必须有错误提示。"""
        def boom(*args, **kwargs):
            raise OSError(20, 'Not a directory')

        monkeypatch.setattr(gt.os, 'makedirs', boom)
        target = str(tmp_path / 'sub' / 'r.json')
        # 不应抛
        gt._maybe_save(target, 'ip_x', {'k': 'v'})
        # 必须有错误提示（不能静默吞）
        captured = capsys.readouterr()
        combined = captured.err + captured.out
        assert 'error' in combined.lower() or '错' in combined or '失败' in combined or '无法' in combined, \
            f"_maybe_save 静默吞错没提示，拿到：err={captured.err!r} out={captured.out!r}"


class TestEmailMxErrorEnum:
    """email_validate 的 mx_error 直接读 mx_lookup 返回的 _error_kind 枚举
    （v1.0.x 前用 substring 匹配 i18n msg 容易误判，已改为枚举）。"""

    def test_nxdomain_kind_propagated(self):
        with patch.object(gt, 'mx_lookup', return_value={
            '_error': 'NXDOMAIN: example.invalid',
            '_error_kind': gt.MX_ERR_NXDOMAIN,
        }):
            r = gt.email_validate('user@example.invalid')
        assert r['mx_error'] == 'nxdomain'

    def test_no_mx_kind_propagated(self):
        with patch.object(gt, 'mx_lookup', return_value={
            '_error': 'x.com has no MX records',
            '_error_kind': gt.MX_ERR_NO_MX,
        }):
            r = gt.email_validate('user@x.com')
        assert r['mx_error'] == 'no_mx'

    def test_invalid_domain_kind_propagated(self):
        with patch.object(gt, 'mx_lookup', return_value={
            '_error': '域名格式不合法：x',
            '_error_kind': gt.MX_ERR_INVALID_DOMAIN,
        }):
            r = gt.email_validate('user@x.com')
        assert r['mx_error'] == 'invalid_domain'

    def test_dns_failed_kind_propagated_no_ip_leak(self):
        """dns_failed 错误的 server IP 不应泄漏到 mx_error 枚举字段。
        但 mx_error_msg 保留原始 i18n msg 供 UI 显示（含 IP 是 dns lib 行为，
        不在我们 OSINT 工具的隐私防护范围内）。"""
        with patch.object(gt, 'mx_lookup', return_value={
            '_error': 'TimeoutError on 10.0.0.1:53',
            '_error_kind': gt.MX_ERR_DNS_FAILED,
        }):
            r = gt.email_validate('user@x.com')
        assert r['mx_error'] == 'dns_failed'
        # 关键：mx_error 枚举字段不含 IP（程序判定面）
        assert '10.0.0.1' not in r['mx_error']

    def test_missing_kind_falls_back_to_dns_failed(self):
        """旧式 mx_lookup 没返回 _error_kind 时，安全 fallback 为 dns_failed。"""
        with patch.object(gt, 'mx_lookup', return_value={'_error': 'something'}):
            r = gt.email_validate('user@x.com')
        assert r['mx_error'] == 'dns_failed'


# ====================================================================
# v1.1.0: permute_username 用户名变形生成器
# ====================================================================
class TestPermuteUsername:
    def test_empty_returns_empty(self):
        assert gt.permute_username('') == []
        assert gt.permute_username('   ') == []
        assert gt.permute_username(None) == []

    def test_single_word(self):
        out = gt.permute_username('torvalds')
        assert out == ['torvalds']

    def test_two_words_basic(self):
        out = gt.permute_username('John Doe')
        # 必含的关键变形
        assert 'johndoe' in out
        assert 'doejohn' in out
        assert 'john.doe' in out
        assert 'doe.john' in out
        assert 'jdoe' in out
        assert 'johnd' in out
        assert 'jd' in out

    def test_lowercase_normalized(self):
        out = gt.permute_username('JOHN DOE')
        assert all(s == s.lower() for s in out)

    def test_dot_separated_input(self):
        out = gt.permute_username('john.doe')
        assert 'johndoe' in out

    def test_underscore_separated_input(self):
        out = gt.permute_username('john_doe')
        assert 'johndoe' in out

    def test_comma_separated(self):
        out = gt.permute_username('John,Doe')
        assert 'johndoe' in out

    def test_strips_punctuation(self):
        # "John!" → 单片段 → ["john"]
        out = gt.permute_username('John!')
        assert 'john' in out

    def test_max_input_parts_truncated(self):
        # 5 个片段超过 PERMUTE_MAX_INPUT_PARTS=4，应截断而非崩溃
        out = gt.permute_username('a b c d e')
        assert out  # 不为空
        # 截断到 4 部分；不应包含第 5 个 'e' 单独
        assert isinstance(out, list)

    def test_output_capped(self):
        # 4 部分组合可能很多，但 PERMUTE_MAX_OUTPUT 限制
        out = gt.permute_username('alice bob carol dan')
        assert len(out) <= gt.PERMUTE_MAX_OUTPUT

    def test_unicode_chinese_falls_through(self):
        # 中文字符不被 \w 匹配为非字母数字 → 被剥离 → 空
        # 实际上 Python re \w 在 unicode 模式下匹配中文 → 应能保留
        out = gt.permute_username('张 三')
        # 非空结果是好的；主要是不能崩
        assert isinstance(out, list)

    def test_dedupe(self):
        # "ab ab" → 两个相同片段 → 不应有重复
        out = gt.permute_username('foo foo')
        assert len(out) == len(set(out))

    @pytest.mark.parametrize('name, best', [
        ('John Doe', ['johndoe', 'john.doe', 'john_doe', 'jdoe']),
        ('Guido van Rossum', ['guidorossum', 'guidovanrossum', 'guido.rossum', 'guido.van.rossum']),
        ('张 三', ['张三', '张.三', '张_三', '张-三']),
    ])
    def test_most_likely_names_come_first(self, name, best):
        """回归:以前按字母排,g-r、g.v 在最前,真正可能的 guidovanrossum 排到第 39 个。"""
        assert gt.permute_username(name)[:4] == best

    def test_initials_and_single_words_come_last(self):
        out = gt.permute_username('John Doe')
        assert set(out[-6:]) == {'dj', 'd.j', 'd_j', 'd-j', 'j-d', 'j_d'}
        assert out.index('john') > out.index('doe-john')

    def test_all_method_does_not_push_core_names_out(self):
        out = gt.permute_username('Guido van Rossum', method='all')
        assert len(out) == gt.PERMUTE_MAX_OUTPUT
        assert out[:2] == ['guidorossum', 'guidovanrossum'] and '_guidorossum' in out

    def test_accents_are_dropped_first_and_kept_later(self):
        """绝大多数网站的用户名只收英文字母:以前 María 只会得到 maría…,一个都扫不中。"""
        out = gt.permute_username('María José García')
        assert out[:2] == ['mariagarcia', 'mariajosegarcia']
        assert out.index('maríagarcía') > out.index('garcia-maria')

    @pytest.mark.parametrize('name, expected', [
        ('Groß', 'gross'), ('Łukasz', 'lukasz'), ('Søren', 'soren'), ('Jose\u0301', 'jose'),      # 最后一个是「e + 重音符」
    ])
    def test_letters_without_a_plain_accent_form(self, name, expected):
        assert gt.permute_username(name)[0] == expected

    @pytest.mark.parametrize('name', ['がく', '김민수', 'Дмитрий'])
    def test_other_scripts_are_left_alone(self, name):
        assert gt.permute_username(name) == [name.lower()]

    def test_decomposed_input_is_composed_first(self):
        """macOS 文件名里的 é 是「e + 重音符」,韩文是拆开的字母:不先合成一个字符就会丢掉或变成乱码。"""
        assert gt.permute_username('Jose\u0301') == ['jose', 'jos\u00e9']
        assert gt.permute_username('\u1100\u1175\u11b7') == ['\uae40']


# ====================================================================
# v1.1.0: recursive_track_username 与 _extract_usernames_from_text
# ====================================================================
class TestExtractUsernames:
    def test_at_handle(self):
        text = "Find me at @torvalds and @ kernel."
        out = gt._extract_usernames_from_text(text, set())
        assert 'torvalds' in out

    def test_twitter_url(self):
        text = "Check https://twitter.com/elonmusk for updates"
        out = gt._extract_usernames_from_text(text, set())
        assert 'elonmusk' in out

    def test_github_url(self):
        text = "https://github.com/torvalds/linux"
        out = gt._extract_usernames_from_text(text, set())
        assert 'torvalds' in out

    def test_excludes_known(self):
        text = "@alice @bob @alice"
        out = gt._extract_usernames_from_text(text, {'bob'})
        assert 'alice' in out
        assert 'bob' not in out

    def test_dedupe(self):
        text = "@alice @alice @ALICE"
        out = gt._extract_usernames_from_text(text, set())
        # 都小写化后 dedupe
        assert out.count('alice') == 1

    def test_skips_short(self):
        text = "@a @ab @abc"  # <3 chars filtered
        out = gt._extract_usernames_from_text(text, set())
        assert 'a' not in out
        assert 'ab' not in out
        assert 'abc' in out

    def test_skips_too_long(self):
        long_name = '@' + 'a' * 50
        out = gt._extract_usernames_from_text(long_name, set())
        assert not out

    def test_skips_invalid(self):
        # 含 URL 元字符的不应通过 _is_invalid_username
        # @ 后必须是字母开头（regex 限制）—— 这里测的是 _is_invalid_username 兜底
        text = "@valid_user"
        out = gt._extract_usernames_from_text(text, set())
        # valid_user 通过验证
        assert 'valid_user' in out

    def test_empty_input(self):
        assert gt._extract_usernames_from_text('', set()) == []
        assert gt._extract_usernames_from_text(None, set()) == []


class TestRecursiveTrackUsername:
    def test_depth_zero_acts_like_track_username(self):
        # depth=0 → 仅扫初始 username，不递归
        with patch.object(gt, 'track_username',
                          return_value={'GitHub': 'https://github.com/x', '_statuses': {}}) as mock_track:
            result = gt.recursive_track_username('alice', max_depth=0,
                                                 show_progress=False)
        assert mock_track.call_count == 1
        assert '_recursive' in result
        assert result['_recursive']['levels'][0]['username'] == 'alice'
        assert result['_recursive']['depth_reached'] == 0

    def test_depth_clamped_to_max(self):
        """每一层的命中页都能再挖出一个新用户名(alice → user1 → user2 → user3 …),
        max_depth=99 也只能走到 RECURSIVE_MAX_DEPTH 层。"""
        chain = ['alice'] + [f'user{i}' for i in range(1, 8)]
        scanned = []

        def fake_track(name, **kw):
            scanned.append(name)
            return {'Site': f'https://site.test/{name}', '_statuses': {'Site': 'found'}}

        def fake_get(url, **kw):
            nxt = chain[chain.index(url.rsplit('/', 1)[1]) + 1]
            return MagicMock(text=f'<p>follow @{nxt}</p>')

        with patch.object(gt, 'track_username', side_effect=fake_track), \
             patch.object(gt, 'safe_get', side_effect=fake_get):
            r = gt.recursive_track_username('alice', max_depth=99, show_progress=False)
        assert scanned == chain[:gt.RECURSIVE_MAX_DEPTH + 1]
        assert r['_recursive']['depth_reached'] == gt.RECURSIVE_MAX_DEPTH

    def test_error_in_initial_scan(self):
        with patch.object(gt, 'track_username',
                          return_value={'_error': 'bad input'}):
            r = gt.recursive_track_username('!!!', max_depth=2, show_progress=False)
        levels = r['_recursive']['levels']
        assert levels[0].get('error') == 'bad input'

    def test_visited_dedup(self):
        """同一个用户名不应在多层中被重复扫描。"""
        call_log: list = []

        def fake_track(name, **kw):
            call_log.append(name)
            return {'GitHub': f'https://github.com/{name}', '_statuses': {}}

        # mock safe_get to return body that mentions same user
        fake_resp = MagicMock()
        fake_resp.text = '@alice @alice @alice'
        with patch.object(gt, 'track_username', side_effect=fake_track), \
             patch.object(gt, 'safe_get', return_value=fake_resp):
            gt.recursive_track_username('alice', max_depth=2,
                                        show_progress=False)
        # 'alice' 只该被扫一次（visited 去重）
        assert call_log.count('alice') == 1


# ====================================================================
# v1.1.0: PDF 报告输出
# ====================================================================
@pytest.mark.skipif(not gt.HAS_REPORTLAB, reason="reportlab not installed")
class TestPdfReport:
    def test_basic_ip_pdf(self, tmp_path):
        out = tmp_path / "report.pdf"
        err = gt._to_pdf('ip_8.8.8.8', {'country': 'US', 'city': 'X'}, str(out))
        assert err is None
        assert out.exists()
        # PDF magic header
        assert out.read_bytes().startswith(b'%PDF')

    def test_username_scan_pdf(self, tmp_path):
        out = tmp_path / "user.pdf"
        data = {
            'GitHub': 'https://github.com/x',
            'Twitter': None,
            '_statuses': {},
        }
        err = gt._to_pdf('username_torvalds', data, str(out))
        assert err is None
        assert out.exists()

    def test_error_in_data(self, tmp_path):
        out = tmp_path / "err.pdf"
        err = gt._to_pdf('ip_x', {'_error': 'bad'}, str(out))
        assert err is None
        assert out.exists()

    def test_pipe_in_value_escaped(self, tmp_path):
        """用户输入含 | 不应破坏 PDF 表格。"""
        out = tmp_path / "esc.pdf"
        err = gt._to_pdf('ip_x', {'org': 'a|b|c'}, str(out))
        assert err is None
        assert out.exists()


class TestPdfWithoutReportlab:
    def test_returns_error_when_no_reportlab(self, tmp_path, monkeypatch):
        monkeypatch.setattr(gt, 'HAS_REPORTLAB', False)
        err = gt._to_pdf('ip_x', {'a': 1}, str(tmp_path / 'r.pdf'))
        assert err is not None
        assert 'reportlab' in err

    def _run(self, *argv):
        return gt.run_cli(gt.build_parser().parse_args(list(argv)))

    def test_checked_before_the_query_runs(self, tmp_path, monkeypatch, capsys):
        """没装 reportlab 时不能等整个扫描跑完才说存不了,退出码也不能是 0。"""
        monkeypatch.setattr(gt, 'HAS_REPORTLAB', False)
        asked = []
        monkeypatch.setattr(gt, 'track_ip', lambda ip: asked.append(ip) or {'ip': ip})
        assert self._run('ip', '192.0.2.1', '--save', str(tmp_path / 'r.pdf')) == 2
        assert asked == []
        assert 'reportlab' in capsys.readouterr().err
        assert self._run('ip', '192.0.2.1', '--save', str(tmp_path / 'r.txt')) == 0
        assert asked == ['192.0.2.1']

    def test_batch_checked_before_the_scan(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(gt, 'HAS_REPORTLAB', False)
        asked = []
        monkeypatch.setattr(gt, 'enumerate_subdomains',
                            lambda d, **kw: asked.append(d) or {'domain': d, 'subdomains': [], '_stats': {}})
        names = tmp_path / 'd.txt'
        names.write_text('example.com\n')
        batch = ['subdomain', '--batch', str(names), '--save', 'r.pdf']
        assert self._run(*batch, '--batch-save-dir', str(tmp_path / 'out')) == 2
        assert asked == []
        # 没给保存目录时 --save 本来就不生效,不该因此拦住扫描
        assert self._run(*batch) == 0
        assert asked == ['example.com']

    @pytest.mark.parametrize('mode, managed, user_site, expected', [
        ('packaged-pipx', False, False, 'pipx inject spyeyes reportlab'),
        ('packaged-pip', True, False, '/opt/py/bin/python3 -m pip install --break-system-packages reportlab'),
        ('packaged-pip', False, True, '/opt/py/bin/python3 -m pip install --user reportlab'),
        ('source', False, False, '/opt/py/bin/python3 -m pip install reportlab'),
    ])
    def test_install_command_fits_the_environment(self, monkeypatch, mode, managed, user_site, expected):
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: mode)
        monkeypatch.setattr(gt, '_is_externally_managed', lambda: managed)
        monkeypatch.setattr(gt, '_is_user_site_install', lambda: user_site)
        monkeypatch.setattr(gt.sys, 'executable', '/opt/py/bin/python3')
        assert gt._pdf_install_command() == expected


class TestSaveFailureExitCode:
    """报告没存成时退出码是 2:以前是 0,脚本会以为文件已经写好。"""

    @pytest.fixture
    def blocked(self, tmp_path):
        """一个写不进去的路径:上级目录的位置已经是一个文件。"""
        (tmp_path / 'file').write_text('x')
        return str(tmp_path / 'file' / 'r.json')

    def _run(self, *argv):
        return gt.run_cli(gt.build_parser().parse_args(list(argv)))

    def test_single_query(self, blocked, tmp_path, monkeypatch):
        monkeypatch.setattr(gt, 'track_ip', lambda ip: {'ip': ip})
        assert self._run('ip', '192.0.2.1', '--save', blocked) == 2
        assert self._run('ip', '192.0.2.1', '--save', str(tmp_path / 'r.json')) == 0
        assert self._run('ip', '192.0.2.1') == 0

    def test_failed_query_still_returns_1(self, blocked, monkeypatch):
        monkeypatch.setattr(gt, 'track_ip', lambda ip: {'_error': 'down'})
        assert self._run('ip', '192.0.2.1', '--save', blocked) == 1

    def test_history_and_diff(self, blocked, tmp_path):
        assert self._run('history', '--save', blocked) == 2
        assert self._run('history') == 0
        scan = tmp_path / 's.json'
        scan.write_text(json.dumps({'domain': 'example.com', 'subdomains': []}))
        assert self._run('diff', str(scan), str(scan), '--save', blocked) == 2
        assert self._run('diff', str(scan), str(scan)) == 0

    def test_batch_reports_one_lost_file(self, tmp_path, monkeypatch):
        monkeypatch.setattr(gt, 'enumerate_subdomains',
                            lambda d, **kw: {'domain': d, 'subdomains': [], '_stats': {}})
        names = tmp_path / 'd.txt'
        names.write_text('a.example.com\nb.example.com\n')
        out = tmp_path / 'out'
        real = gt._to_html

        def disk_full_for_a(prefix, data):
            if prefix == 'subdomain_a.example.com':
                raise OSError('disk full')
            return real(prefix, data)

        monkeypatch.setattr(gt, '_to_html', disk_full_for_a)
        args = ('subdomain', '--batch', str(names), '--batch-save-dir', str(out))
        assert self._run(*args) == 2
        assert (out / 'subdomain_b.example.com.html').is_file()


# ====================================================================
# v1.1.0: _maybe_save 识别 .pdf 扩展名
# ====================================================================
class TestMaybeSavePdf:
    @pytest.mark.skipif(not gt.HAS_REPORTLAB, reason="reportlab not installed")
    def test_pdf_extension_creates_pdf(self, tmp_path, capsys):
        out = tmp_path / "report.pdf"
        gt._maybe_save(str(out), 'ip_8.8.8.8', {'country': 'US'})
        assert out.exists()
        assert out.read_bytes().startswith(b'%PDF')

    def test_pdf_without_reportlab_friendly_error(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(gt, 'HAS_REPORTLAB', False)
        out = tmp_path / "report.pdf"
        gt._maybe_save(str(out), 'ip_x', {'a': 1})
        # 没生成 PDF
        assert not out.exists()
        # 应有错误提示输出到 stderr
        captured = capsys.readouterr()
        assert 'reportlab' in captured.err.lower() or 'pdf' in captured.err.lower()


# ====================================================================
# v1.1.0: CLI 解析 —— permute / user --recursive
# ====================================================================
class TestCliPermute:
    def test_permute_subcommand_exists(self):
        parser = gt.build_parser()
        args = parser.parse_args(['permute', 'John Doe'])
        assert args.command == 'permute'
        assert args.name == 'John Doe'

    def test_permute_scan_flag(self):
        parser = gt.build_parser()
        args = parser.parse_args(['permute', 'X', '--scan', '--workers', '50'])
        assert args.scan is True
        assert args.workers == 50

    def test_user_recursive_flag(self):
        parser = gt.build_parser()
        args = parser.parse_args(['user', 'torvalds', '--recursive', '--depth', '1'])
        assert args.recursive is True
        assert args.depth == 1

    def test_user_recursive_default_depth(self):
        parser = gt.build_parser()
        args = parser.parse_args(['user', 'torvalds', '--recursive'])
        assert args.depth == 2  # default


class TestRunCliPermute:
    def test_run_permute_no_scan(self, capsys):
        parser = gt.build_parser()
        args = parser.parse_args(['permute', 'foo bar', '--lang', 'en'])
        # set required defaults that run_cli expects
        gt.set_lang('en')
        rc = gt.run_cli(args)
        assert rc == 0
        out = capsys.readouterr().out
        assert 'foo' in out.lower() or 'bar' in out.lower()

    def test_run_permute_json(self, capsys):
        parser = gt.build_parser()
        args = parser.parse_args(['permute', 'foo bar', '--json'])
        rc = gt.run_cli(args)
        assert rc == 0
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data['name'] == 'foo bar'
        assert isinstance(data['permutations'], list)
        assert 'foobar' in data['permutations']

    def test_run_permute_empty_input(self, capsys):
        parser = gt.build_parser()
        args = parser.parse_args(['permute', '   ', '--json'])
        rc = gt.run_cli(args)
        # 空输入返回 _error → 非零退出
        assert rc == 1
        out = capsys.readouterr().out
        data = json.loads(out)
        assert '_error' in data


# ====================================================================
# v1.1.0: 翻译键完整性（防止某语言漏键导致 UI 退化为 key 字符串）
# ====================================================================
class TestNewTranslationKeys:
    def test_v110_keys_exist_in_both_langs(self):
        new_keys = [
            'permute.generated', 'permute.scan_top',
            'err.permute_empty',
            'recursive.title', 'msg.recursive_done',
            'err.no_pdf', 'err.pdf_failed',
        ]
        for key in new_keys:
            assert key in gt.TRANSLATIONS['en'], f"Missing en: {key}"
            assert key in gt.TRANSLATIONS['zh'], f"Missing zh: {key}"

    def test_t_returns_localized(self):
        gt.set_lang('en')
        en_msg = gt.t('recursive.title')
        gt.set_lang('zh')
        zh_msg = gt.t('recursive.title')
        # 不同语言应返回不同字符串
        assert en_msg != zh_msg
        # 都不应是 key 本身（fallback 失败）
        assert en_msg != 'recursive.title'
        assert zh_msg != 'recursive.title'


# ====================================================================
# v1.3.0: 子域名枚举(被动多源 + DNS + HTTP probe)
# ====================================================================
class TestSubdomainCleanCandidates:
    """归一化逻辑:小写、过滤 wildcard、过滤跨域、字符白名单。"""

    def test_basic_filter(self):
        out = gt._clean_subdomain_candidates(['API.example.com', 'mail.example.com'],
                                              'example.com')
        assert 'api.example.com' in out
        assert 'mail.example.com' in out

    def test_wildcard_prefix_stripped(self):
        out = gt._clean_subdomain_candidates(['*.example.com'], 'example.com')
        assert out == {'example.com'}

    def test_cross_domain_filtered(self):
        """被动源串域(返回 evil.com)必须丢弃 — 防数据污染。"""
        out = gt._clean_subdomain_candidates(
            ['api.example.com', 'evil.com', 'sub.evil.com'], 'example.com')
        assert out == {'api.example.com'}

    def test_invalid_chars_rejected(self):
        out = gt._clean_subdomain_candidates(
            ['api.example.com', 'a b.example.com', 'a/b.example.com'], 'example.com')
        assert out == {'api.example.com'}

    def test_overly_long_rejected(self):
        long_host = 'a' * 254 + '.example.com'
        out = gt._clean_subdomain_candidates([long_host], 'example.com')
        assert out == set()

    def test_trailing_dot_normalized(self):
        out = gt._clean_subdomain_candidates(['api.example.com.'], 'example.com')
        assert 'api.example.com' in out

    def test_non_string_filtered(self):
        out = gt._clean_subdomain_candidates(['api.example.com', None, 42, ''], 'example.com')
        assert out == {'api.example.com'}

    def test_non_iterable_returns_empty(self):
        assert gt._clean_subdomain_candidates(None, 'example.com') == set()
        assert gt._clean_subdomain_candidates('string', 'example.com') == set()

    def test_newlines_in_host_skipped(self):
        """crt.sh name_value 含 \\n 是上层负责按行 split,这里防御性拒收剩余的换行。"""
        out = gt._clean_subdomain_candidates(['a.example.com\nb.example.com'], 'example.com')
        assert out == set()


class TestSubdomainParsers:
    """4 个被动数据源的 mock 测试。"""

    def test_crtsh_parses_name_value(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = [
            {'name_value': 'api.example.com\nmail.example.com'},
            {'common_name': 'blog.example.com'},
        ]
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._src_crtsh('example.com')
        assert {'api.example.com', 'mail.example.com', 'blog.example.com'} <= out

    def test_crtsh_handles_non_json(self):
        fake = MagicMock(status_code=200)
        fake.json.side_effect = ValueError('not JSON')
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._src_crtsh('example.com') == set()

    def test_crtsh_network_failure(self):
        with patch.object(gt, 'safe_get', return_value=None):
            assert gt._src_crtsh('example.com') == set()

    def test_hackertarget_csv_format(self):
        fake = MagicMock(status_code=200,
                         text='api.example.com,1.2.3.4\nmail.example.com,5.6.7.8\n')
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._src_hackertarget('example.com')
        assert 'api.example.com' in out
        assert 'mail.example.com' in out

    def test_hackertarget_rate_limit_returns_empty(self):
        fake = MagicMock(status_code=200, text='API count exceeded - rate limit reached')
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._src_hackertarget('example.com') == set()

    def test_otx_parses_passive_dns(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = {
            'passive_dns': [
                {'hostname': 'api.example.com'},
                {'hostname': 'mail.example.com'},
                {'no_hostname': 'irrelevant'},
            ]
        }
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._src_otx('example.com')
        assert {'api.example.com', 'mail.example.com'} <= out

    def test_otx_handles_non_dict(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = ['unexpected', 'list', 'format']
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._src_otx('example.com') == set()

    def test_subfinder_no_binary_returns_empty(self, monkeypatch):
        """v1.4.8:没装 subfinder 时 silent 返 empty set(不破坏主流程)。"""
        monkeypatch.setattr(gt, '_SUBFINDER_BIN', None)
        monkeypatch.setattr(gt, '_SUBFINDER_CHECKED', True)
        result = gt._src_subfinder('example.com')
        assert result == set()

    def test_subfinder_parses_json_output(self, monkeypatch):
        """v1.4.8:有 subfinder 时解析 JSON Lines 输出 + 跨域过滤。"""
        monkeypatch.setattr(gt, '_SUBFINDER_BIN', '/usr/local/bin/subfinder')
        monkeypatch.setattr(gt, '_SUBFINDER_CHECKED', True)
        # subfinder -json 输出 JSONL 格式:每行一个 {"host": "..."} 对象
        fake_output = (
            '{"host":"api.example.com","input":"example.com","source":"crtsh"}\n'
            '{"host":"mail.example.com","input":"example.com","source":"chaos"}\n'
            '{"host":"evil.com","input":"example.com","source":"chaos"}\n'  # 跨域,应过滤
            '\n'  # 空行
            'invalid-not-json\n'  # 老版本可能直接 plain text
        )

        class FakeProc:
            returncode = 0
            stdout = fake_output
            stderr = ''
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: FakeProc())
        result = gt._src_subfinder('example.com')
        # api / mail 通过,evil.com 跨域被过滤,invalid-not-json 通过 _clean(非合法 hostname 被拒)
        assert 'api.example.com' in result
        assert 'mail.example.com' in result
        assert 'evil.com' not in result

    def test_subfinder_timeout_returns_empty(self, monkeypatch):
        """subfinder 超时时返空,不让单源拖垮整体。"""
        import subprocess
        monkeypatch.setattr(gt, '_SUBFINDER_BIN', '/usr/local/bin/subfinder')
        monkeypatch.setattr(gt, '_SUBFINDER_CHECKED', True)

        def fake_run(*a, **kw):
            raise subprocess.TimeoutExpired(cmd='subfinder', timeout=90)
        monkeypatch.setattr('subprocess.run', fake_run)
        result = gt._src_subfinder('example.com')
        assert result == set()

    def test_subfinder_nonzero_exit_returns_empty(self, monkeypatch):
        """subfinder 异常退出时返空。"""
        monkeypatch.setattr(gt, '_SUBFINDER_BIN', '/usr/local/bin/subfinder')
        monkeypatch.setattr(gt, '_SUBFINDER_CHECKED', True)

        class FakeProc:
            returncode = 1
            stdout = ''
            stderr = 'error: invalid domain'
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: FakeProc())
        assert gt._src_subfinder('example.com') == set()

    def test_subfinder_in_sources_dict(self):
        """SUBDOMAIN_SOURCES 含 'subfinder' key(v1.4.8 加的第 5 源)。"""
        assert 'subfinder' in gt.SUBDOMAIN_SOURCES

    def test_wayback_parses_cdx_response(self):
        """v1.4.9:Wayback CDX JSON 响应抽 hostname。"""
        fake = MagicMock(status_code=200)
        # CDX 格式:第一行 header,后续每行 [original_url]
        fake.json.return_value = [
            ['original'],
            ['https://api.example.com/v1/users'],
            ['http://blog.example.com/post/1'],
            ['https://www.example.com/'],
            ['https://attacker.com/evil'],  # 跨域应过滤
            ['malformed-no-scheme.example.com/x'],  # 无 scheme,_src_wayback 自动加 http://
        ]
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._src_wayback('example.com')
        assert 'api.example.com' in out
        assert 'blog.example.com' in out
        assert 'www.example.com' in out
        assert 'attacker.com' not in out

    def test_wayback_handles_empty_response(self):
        """空 CDX(只有 header 或 None)返空 set。"""
        fake = MagicMock(status_code=200)
        fake.json.return_value = [['original']]  # 仅 header,无数据
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._src_wayback('example.com') == set()

    def test_wayback_handles_rate_limit(self):
        """Wayback 限速返非 200,silent 返空(不破坏其他源)。"""
        fake = MagicMock(status_code=429)
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._src_wayback('example.com') == set()

    def test_wayback_in_sources_dict(self):
        """SUBDOMAIN_SOURCES 含 'wayback'(v1.4.9 加的第 6 源)。"""
        assert 'wayback' in gt.SUBDOMAIN_SOURCES


class TestBruteforce:
    """v1.4.9:DNS 字典爆破生成器。"""

    def test_generates_candidates_from_builtin(self):
        """内置词典(~220 词)生成 prefix.domain 候选。"""
        out = gt._generate_bruteforce_candidates('example.com')
        # 内置词典必然包含这几个高命中率前缀
        assert 'www.example.com' in out
        assert 'mail.example.com' in out
        assert 'api.example.com' in out
        assert 'admin.example.com' in out
        # 全是合法子域,且至少有 200 个(内置词典规模)
        assert len(out) >= 200
        for h in out:
            assert h.endswith('.example.com')

    def test_empty_domain_returns_empty(self):
        """空 domain 返空 set,不抛。"""
        assert gt._generate_bruteforce_candidates('') == set()
        assert gt._generate_bruteforce_candidates('   ') == set()

    def test_custom_wordlist_overrides_builtin(self, monkeypatch, tmp_path):
        """SPYEYES_DNS_WORDLIST=path 覆盖内置词典。"""
        wl = tmp_path / 'mywords.txt'
        wl.write_text('alpha\nbeta\n# this is comment\n\ngamma\n', encoding='utf-8')
        monkeypatch.setenv('SPYEYES_DNS_WORDLIST', str(wl))
        out = gt._generate_bruteforce_candidates('example.com')
        assert out == {'alpha.example.com', 'beta.example.com', 'gamma.example.com'}

    def test_custom_wordlist_missing_falls_back(self, monkeypatch):
        """指定的字典文件不存在时 silent fall back 到内置词典。"""
        monkeypatch.setenv('SPYEYES_DNS_WORDLIST', '/nonexistent/path/foo.txt')
        out = gt._generate_bruteforce_candidates('example.com')
        # 内置词典生效
        assert 'www.example.com' in out
        assert len(out) >= 200


class TestJsExtract:
    """v1.4.9:从 HTML/JS body 提取硬编码的子域名引用。"""

    def test_extracts_inline_script_references(self):
        body = (b'<html><body><script>'
                b"fetch('https://api.example.com/v1/users');"
                b"const cdn='https://cdn.example.com/lib.js';"
                b'</script></body></html>')
        out = gt._extract_hosts_from_body(body, 'example.com')
        assert 'api.example.com' in out
        assert 'cdn.example.com' in out

    def test_extracts_attribute_references(self):
        body = (b'<a href="//cdn.example.com/x">y</a>'
                b'<img src="https://images.example.com/p.png">'
                b'<link href="https://static.example.com/style.css">')
        out = gt._extract_hosts_from_body(body, 'example.com')
        assert {'cdn.example.com', 'images.example.com', 'static.example.com'} <= out

    def test_filters_cross_domain_references(self):
        body = (b'<a href="https://attacker.com/x">x</a>'
                b'<script>fetch("https://gtag.googletagmanager.com/")</script>'
                b'<img src="https://api.example.com/p.png">')
        out = gt._extract_hosts_from_body(body, 'example.com')
        assert out == {'api.example.com'}
        assert 'attacker.com' not in out
        assert 'gtag.googletagmanager.com' not in out

    def test_empty_or_missing_inputs(self):
        assert gt._extract_hosts_from_body(b'', 'example.com') == set()
        assert gt._extract_hosts_from_body(b'<html></html>', '') == set()

    def test_caps_at_5000_to_prevent_oom(self):
        """页面里塞了上万个不同的 host 引用时,只取前 5000 个左右就停。"""
        body = b' '.join(b'h%d.example.com' % i for i in range(12000))
        out = gt._extract_hosts_from_body(body, 'example.com')
        assert 5000 <= len(out) <= 5001
        assert 'h0.example.com' in out and 'h11999.example.com' not in out

    def test_certspotter_parses_dns_names(self):
        """v1.4.4: CertSpotter 替代 ThreatCrowd 死站。"""
        fake = MagicMock(status_code=200)
        fake.json.return_value = [
            {'dns_names': ['api.example.com', 'mail.example.com']},
            {'dns_names': ['admin.example.com', 'evil.com']},  # evil.com 跨域应过滤
        ]
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._src_certspotter('example.com')
        assert {'api.example.com', 'mail.example.com', 'admin.example.com'} <= out
        assert 'evil.com' not in out


class TestPassiveCollectSubdomains:
    """多源并发汇总:任何单源失败不影响整体。"""

    def test_all_sources_succeed(self, monkeypatch):
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'crtsh',
                            lambda d: {'api.example.com', 'mail.example.com'})
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'hackertarget',
                            lambda d: {'api.example.com', 'blog.example.com'})
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'otx', lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'certspotter',
                            lambda d: {'cdn.example.com'})
        # v1.4.8:subfinder 也要 mock,否则装了 subfinder 的环境会跑真实查询
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'subfinder', lambda d: set())
        # v1.4.9:wayback 也要 mock,否则会真实查 web.archive.org
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'wayback', lambda d: set())
        result = gt.passive_collect_subdomains('example.com')
        assert result['candidates'] == {'api.example.com', 'mail.example.com',
                                         'blog.example.com', 'cdn.example.com'}
        assert result['sources']['crtsh'] == 2
        assert result['errors'] == {}

    def test_one_source_throws_does_not_break_others(self, monkeypatch):
        def boom(d):
            raise RuntimeError('source down')
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'crtsh', boom)
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'hackertarget',
                            lambda d: {'good.example.com'})
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'otx', lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'certspotter', lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'subfinder', lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'wayback', lambda d: set())
        result = gt.passive_collect_subdomains('example.com')
        assert 'good.example.com' in result['candidates']
        assert result['errors'] == {'crtsh': 'RuntimeError'}


class TestEnumerateSubdomains:
    """主流程 mock 测试 — 跳过真实网络。"""

    def test_invalid_domain_rejected(self):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        result = gt.enumerate_subdomains('http://bad/x')
        assert '_error' in result

    def test_full_flow(self, monkeypatch):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': {'api.example.com', 'mail.example.com'},
            'sources': {'crtsh': 2, 'hackertarget': 0, 'otx': 0, 'certspotter': 0},
            'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)

        def fake_resolve(host, dns_timeout=3.0):
            return {'host': host, 'alive': True, 'a': ['1.2.3.4'],
                    'aaaa': [], 'cname': None}
        monkeypatch.setattr(gt, '_resolve_one_subdomain', fake_resolve)

        # v1.4.9:_probe_one_subdomain 加了 parent_domain 第 3 参数
        def fake_probe(host, timeout=5.0, parent_domain=None):
            return {'http_status': 200, 'title': 'Example', 'scheme': 'https',
                    'extracted_hosts': set()}
        monkeypatch.setattr(gt, '_probe_one_subdomain', fake_probe)

        result = gt.enumerate_subdomains('example.com', show_progress=False)
        assert result['domain'] == 'example.com'
        assert result['_stats']['total'] == 2
        assert result['_stats']['alive'] == 2
        assert result['_stats']['probed'] == 2
        assert all(s.get('http_status') == 200 for s in result['subdomains'])
        # 输出按字母序排序
        hosts = [s['host'] for s in result['subdomains']]
        assert hosts == sorted(hosts)

    def test_no_probe_skips_http(self, monkeypatch):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': {'api.example.com'},
            'sources': {'crtsh': 1}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda host, dns_timeout=3.0: {
            'host': host, 'alive': True, 'a': ['1.2.3.4'], 'aaaa': [], 'cname': None
        })
        called = {'probe': 0}

        def fake_probe(host, timeout=5.0, parent_domain=None):
            called['probe'] += 1
            return {}
        monkeypatch.setattr(gt, '_probe_one_subdomain', fake_probe)

        result = gt.enumerate_subdomains('example.com', probe=False, show_progress=False)
        assert called['probe'] == 0, '--no-probe 时不应调 _probe_one_subdomain'
        assert result['_stats']['probed'] == 0

    def test_wildcard_flag_propagated(self, monkeypatch):
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': set(), 'sources': {'crtsh': 0}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: True)
        result = gt.enumerate_subdomains('example.com', show_progress=False)
        assert result['wildcard_suspect'] is True

    def test_max_results_truncation(self, monkeypatch):
        """超过 SUBDOMAIN_MAX_RESULTS 时只解析前 N 条,防 wildcard 域刷爆资源。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        # 临时调小 MAX 加快测试
        monkeypatch.setattr(gt, 'SUBDOMAIN_MAX_RESULTS', 3)
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': {f'h{i}.example.com' for i in range(10)},
            'sources': {'crtsh': 10}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda host, dns_timeout=3.0: {
            'host': host, 'alive': False, 'a': [], 'aaaa': [], 'cname': None
        })
        result = gt.enumerate_subdomains('example.com', probe=False, show_progress=False)
        assert result['_stats']['total'] == 3

    def test_bruteforce_flag_injects_wordlist(self, monkeypatch):
        """v1.4.9:--bruteforce 时把字典 prefix 加入 candidates。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        # 被动源返空,bruteforce 必须独立贡献候选
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': set(), 'sources': {}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        # 用小 wordlist 替代内置 220 词,加速测试
        monkeypatch.setattr(gt, '_load_bruteforce_wordlist', lambda: ('foo', 'bar'))
        resolved_hosts = []
        def fake_resolve(host, dns_timeout=3.0):
            resolved_hosts.append(host)
            return {'host': host, 'alive': False, 'a': [], 'aaaa': [], 'cname': None}
        monkeypatch.setattr(gt, '_resolve_one_subdomain', fake_resolve)
        result = gt.enumerate_subdomains('example.com', probe=False,
                                          bruteforce=True, show_progress=False)
        # bruteforce 把 foo.example.com / bar.example.com 加进 candidates
        assert {'foo.example.com', 'bar.example.com'} <= set(resolved_hosts)
        assert result['_stats']['bruteforce_added'] == 2

    def test_bruteforce_off_by_default(self, monkeypatch):
        """默认 bruteforce=False,不引入字典候选。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': {'api.example.com'}, 'sources': {'crtsh': 1}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        # 防止误调用 bruteforce 字典
        monkeypatch.setattr(gt, '_load_bruteforce_wordlist',
                            lambda: pytest.fail('bruteforce wordlist 不应被加载'))
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda host, dns_timeout=3.0: {
            'host': host, 'alive': False, 'a': [], 'aaaa': [], 'cname': None
        })
        result = gt.enumerate_subdomains('example.com', probe=False, show_progress=False)
        assert result['_stats']['bruteforce_added'] == 0

    def test_bruteforce_env_var_enables(self, monkeypatch):
        """SPYEYES_BRUTEFORCE=1 等价于 --bruteforce flag。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setenv('SPYEYES_BRUTEFORCE', '1')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': set(), 'sources': {}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        monkeypatch.setattr(gt, '_load_bruteforce_wordlist', lambda: ('test',))
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda host, dns_timeout=3.0: {
            'host': host, 'alive': False, 'a': [], 'aaaa': [], 'cname': None
        })
        result = gt.enumerate_subdomains('example.com', probe=False, show_progress=False)
        assert result['_stats']['bruteforce_added'] == 1

    def test_js_extract_finds_new_hosts(self, monkeypatch):
        """v1.4.9:js_extract=True 时从 probe body 抽 host,二轮 DNS 验证。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': {'www.example.com'}, 'sources': {'crtsh': 1}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda host, dns_timeout=3.0: {
            'host': host, 'alive': True, 'a': ['1.2.3.4'], 'aaaa': [], 'cname': None
        })
        # probe www → 返发现 api.example.com / cdn.example.com
        # probe api / cdn → 返空(防递归)
        def fake_probe(host, timeout=5.0, parent_domain=None):
            extracted = set()
            if host == 'www.example.com' and parent_domain == 'example.com':
                extracted = {'api.example.com', 'cdn.example.com'}
            return {'http_status': 200, 'title': host, 'scheme': 'https',
                    'extracted_hosts': extracted}
        monkeypatch.setattr(gt, '_probe_one_subdomain', fake_probe)
        result = gt.enumerate_subdomains('example.com', show_progress=False)
        hosts = {s['host'] for s in result['subdomains']}
        # api / cdn 通过 JS 提取被发现并验证
        assert {'www.example.com', 'api.example.com', 'cdn.example.com'} <= hosts
        assert result['_stats']['js_extracted'] == 2

    def test_js_extract_disabled_with_flag(self, monkeypatch):
        """js_extract=False 时不传 parent_domain 给 probe,不做二轮。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr(gt, 'passive_collect_subdomains', lambda d, **kw: {
            'candidates': {'www.example.com'}, 'sources': {'crtsh': 1}, 'errors': {},
        })
        monkeypatch.setattr(gt, '_detect_wildcard_dns', lambda d, dns_timeout=3.0: False)
        monkeypatch.setattr(gt, '_resolve_one_subdomain', lambda host, dns_timeout=3.0: {
            'host': host, 'alive': True, 'a': ['1.2.3.4'], 'aaaa': [], 'cname': None
        })
        captured = {'parent': 'unset'}
        def fake_probe(host, timeout=5.0, parent_domain=None):
            captured['parent'] = parent_domain
            return {'http_status': 200, 'title': host, 'scheme': 'https',
                    'extracted_hosts': set()}
        monkeypatch.setattr(gt, '_probe_one_subdomain', fake_probe)
        result = gt.enumerate_subdomains('example.com', js_extract=False,
                                          show_progress=False)
        # js_extract=False 时,parent_domain 显式传 None → probe 不触发提取
        assert captured['parent'] is None
        assert result['_stats']['js_extracted'] == 0


class TestSubdomainProbe:
    def test_probe_extracts_title(self):
        fake = MagicMock(status_code=200)
        fake.raw.read.return_value = b'<html><head><title>Example Site</title></head>'
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._probe_one_subdomain('api.example.com')
        assert out['http_status'] == 200
        assert out['title'] == 'Example Site'
        assert out['scheme'] == 'https'

    def test_probe_handles_unicode_title(self):
        fake = MagicMock(status_code=200)
        fake.raw.read.return_value = '<title>中文标题</title>'.encode('utf-8')
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._probe_one_subdomain('api.example.com')
        assert out['title'] == '中文标题'

    @pytest.mark.parametrize('raw, expected', [
        (b'Infra Analytics &mdash; PSF', 'Infra Analytics — PSF'),
        (b'\n  Two\r\n lines &amp; more ', 'Two lines & more'),
        (b'safe\x1b]0;pwned\x07\x1b[2J&#27;[31m', 'safe]0;pwned[2J[31m'),     # 终端控制序列失效
        (b'x' * 200, 'x' * 120),
        (b'bad \xff byte', 'bad \ufffd byte'),
    ])
    def test_title_is_readable_and_cannot_control_the_terminal(self, raw, expected):
        with patch.object(gt, 'safe_get', return_value=_real_response(200, b'<title>' + raw + b'</title>')):
            assert gt._probe_one_subdomain('api.example.com')['title'] == expected

    def test_probe_extracts_title_for_4xx_v167(self):
        """v1.6.7:4xx/5xx title 也提取(用户反馈 CF 'Just a moment...' 是有用情报)。"""
        # 真实 Response:4xx 的 Response 是 falsy,`if resp is None` 若被写成 `if not resp` 这里会红
        fake = _real_response(403, b'<html><head><title>Just a moment...</title></head></html>')
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._probe_one_subdomain('admin.example.com')
        assert out['http_status'] == 403
        assert out['title'] == 'Just a moment...'

    def test_probe_extracts_title_for_404(self):
        """v1.6.7:404 也提取 title(可能是真 404 vs CF 拦截 vs 默认页,信息价值大)。"""
        fake = _real_response(404, b'<title>Page Not Found</title>')
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._probe_one_subdomain('missing.example.com')
        assert out['http_status'] == 404
        assert out['title'] == 'Page Not Found'

    def test_probe_no_title_extracted_when_body_empty(self):
        """body 没 <title> 标签时 title 仍为 None(各状态码一致)。"""
        fake = MagicMock(status_code=403)
        fake.raw.read.return_value = b''
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._probe_one_subdomain('api.example.com')
        assert out['title'] is None

    def test_probe_https_fail_falls_back_to_http(self):
        responses = [None]  # https 失败
        fake_http = MagicMock(status_code=200)
        fake_http.raw.read.return_value = b''
        responses.append(fake_http)

        def fake_get(url, **kwargs):
            return responses.pop(0)
        with patch.object(gt, 'safe_get', side_effect=fake_get):
            out = gt._probe_one_subdomain('api.example.com')
        assert out['scheme'] == 'http'
        assert out['http_status'] == 200

    def test_probe_total_failure_returns_empty_status(self):
        with patch.object(gt, 'safe_get', return_value=None):
            out = gt._probe_one_subdomain('api.example.com')
        assert out['http_status'] is None


class TestSubdomainCli:
    """CLI argparse + run_cli 路由。"""

    def test_subdomain_subcommand_parses(self):
        args = gt.build_parser().parse_args(['subdomain', 'example.com'])
        assert args.command == 'subdomain'
        assert args.domain == 'example.com'
        assert args.no_probe is False

    def test_no_probe_flag(self):
        args = gt.build_parser().parse_args(['subdomain', 'example.com', '--no-probe'])
        assert args.no_probe is True

    def test_alive_only_flag(self):
        args = gt.build_parser().parse_args(['subdomain', 'example.com', '--alive-only'])
        assert args.alive_only is True

    def test_workers_validation(self):
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['subdomain', 'example.com', '--workers', '0'])

    def test_run_cli_subdomain_json(self, monkeypatch, capsys, tmp_path):
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        fake_result = {
            'domain': 'example.com',
            'sources': {'crtsh': 1},
            'wildcard_suspect': False,
            'subdomains': [{'host': 'api.example.com', 'alive': True,
                            'a': ['1.2.3.4'], 'aaaa': [], 'cname': None,
                            'http_status': 200, 'title': 'API', 'scheme': 'https'}],
            '_stats': {'total': 1, 'alive': 1, 'probed': 1, 'errors': {}},
        }
        monkeypatch.setattr(gt, 'enumerate_subdomains',
                            lambda *a, **kw: fake_result)
        import argparse
        args = argparse.Namespace(command='subdomain', domain='example.com',
                                   no_probe=False, workers=30, timeout=5.0,
                                   alive_only=False, json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data['domain'] == 'example.com'
        assert len(data['subdomains']) == 1

    def test_alive_only_filters_json_output(self, monkeypatch, capsys, tmp_path):
        """v1.4.10:--alive-only 现在也过滤 JSON 输出(之前仅终端)。"""
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        # 1 alive + 2 dead
        fake_result = {
            'domain': 'example.com',
            'sources': {'crtsh': 3}, 'wildcard_suspect': False,
            'subdomains': [
                {'host': 'api.example.com', 'alive': True,
                 'a': ['1.2.3.4'], 'aaaa': [], 'cname': None,
                 'http_status': 200, 'title': 'API', 'scheme': 'https'},
                {'host': 'dead1.example.com', 'alive': False,
                 'a': [], 'aaaa': [], 'cname': None,
                 'http_status': None, 'title': None, 'scheme': None},
                {'host': 'dead2.example.com', 'alive': False,
                 'a': [], 'aaaa': [], 'cname': None,
                 'http_status': None, 'title': None, 'scheme': None},
            ],
            '_stats': {'total': 3, 'alive': 1, 'probed': 1, 'errors': {}},
        }
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda *a, **kw: fake_result)
        import argparse
        args = argparse.Namespace(command='subdomain', domain='example.com',
                                   no_probe=False, workers=30, timeout=5.0,
                                   alive_only=True, json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        data = json.loads(capsys.readouterr().out)
        assert len(data['subdomains']) == 1
        assert data['subdomains'][0]['host'] == 'api.example.com'
        # _filtered 元数据告知报告生成器"过滤了 2 条"
        assert data['_filtered']['mode'] == 'alive_only'
        assert data['_filtered']['hidden'] == 2
        # _stats 保持原始 total/alive(让用户知道全集)
        assert data['_stats']['total'] == 3
        assert data['_stats']['alive'] == 1

    def test_alive_only_filters_saved_report(self, monkeypatch, tmp_path):
        """v1.4.10:--alive-only 也影响 --save 写出的报告(关键修复)。"""
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        fake_result = {
            'domain': 'example.com', 'sources': {'crtsh': 2},
            'wildcard_suspect': False,
            'subdomains': [
                {'host': 'api.example.com', 'alive': True, 'a': ['1.2.3.4'],
                 'aaaa': [], 'cname': None, 'http_status': 200,
                 'title': 'API', 'scheme': 'https'},
                {'host': 'dead.example.com', 'alive': False, 'a': [],
                 'aaaa': [], 'cname': None, 'http_status': None,
                 'title': None, 'scheme': None},
            ],
            '_stats': {'total': 2, 'alive': 1, 'probed': 1, 'errors': {}},
        }
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda *a, **kw: fake_result)
        save_path = str(tmp_path / 'r.html')
        import argparse
        args = argparse.Namespace(command='subdomain', domain='example.com',
                                   no_probe=False, workers=30, timeout=5.0,
                                   alive_only=True, json=False, save=save_path)
        rc = gt.run_cli(args)
        assert rc == 0
        html = open(save_path, encoding='utf-8').read()
        assert 'api.example.com' in html
        # dead 子域不应出现在保存的 HTML 报告里
        assert 'dead.example.com' not in html

    def test_alive_only_disabled_keeps_full_data(self, monkeypatch, capsys, tmp_path):
        """没传 --alive-only 时,JSON 输出含全部 subdomains(向后兼容)。"""
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        fake_result = {
            'domain': 'example.com', 'sources': {'crtsh': 2},
            'wildcard_suspect': False,
            'subdomains': [
                {'host': 'api.example.com', 'alive': True, 'a': ['1.2.3.4'],
                 'aaaa': [], 'cname': None, 'http_status': 200,
                 'title': 'API', 'scheme': 'https'},
                {'host': 'dead.example.com', 'alive': False, 'a': [],
                 'aaaa': [], 'cname': None, 'http_status': None,
                 'title': None, 'scheme': None},
            ],
            '_stats': {'total': 2, 'alive': 1, 'probed': 1, 'errors': {}},
        }
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda *a, **kw: fake_result)
        import argparse
        args = argparse.Namespace(command='subdomain', domain='example.com',
                                   no_probe=False, workers=30, timeout=5.0,
                                   alive_only=False, json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        data = json.loads(capsys.readouterr().out)
        assert len(data['subdomains']) == 2
        assert '_filtered' not in data


class TestSubdomainDiff:
    """v1.5.0:子域名 diff 模式 — 对比两次扫描挖出新增/消失/变更。"""

    def _make(self, subs):
        return {'domain': 'example.com', 'subdomains': subs,
                '_stats': {'total': len(subs), 'alive': sum(1 for s in subs if s.get('alive'))}}

    def test_added_only(self):
        old = self._make([{'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']}])
        new = self._make([
            {'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']},
            {'host': 'b.example.com', 'alive': True, 'a': ['2.2.2.2']},
        ])
        d = gt.diff_subdomain_results(old, new)
        assert d['_stats']['added'] == 1
        assert d['_stats']['removed'] == 0
        assert d['_stats']['changed'] == 0
        assert d['added'][0]['host'] == 'b.example.com'

    def test_removed_only(self):
        old = self._make([
            {'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']},
            {'host': 'gone.example.com', 'alive': True, 'a': ['9.9.9.9']},
        ])
        new = self._make([{'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']}])
        d = gt.diff_subdomain_results(old, new)
        assert d['_stats']['removed'] == 1
        assert d['removed'][0]['host'] == 'gone.example.com'

    def test_changed_ip(self):
        old = self._make([{'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']}])
        new = self._make([{'host': 'a.example.com', 'alive': True, 'a': ['2.2.2.2']}])
        d = gt.diff_subdomain_results(old, new)
        assert d['_stats']['changed'] == 1
        c = d['changed'][0]
        assert c['host'] == 'a.example.com'
        assert 'a' in c['changes']
        assert c['changes']['a'] == {'before': ['1.1.1.1'], 'after': ['2.2.2.2']}

    def test_changed_http_status(self):
        old = self._make([{'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1'],
                            'http_status': 200, 'title': 'Old'}])
        new = self._make([{'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1'],
                            'http_status': 401, 'title': 'Old'}])
        d = gt.diff_subdomain_results(old, new)
        assert d['_stats']['changed'] == 1
        assert 'http_status' in d['changed'][0]['changes']

    def test_unchanged_skipped(self):
        same = [{'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1'],
                 'aaaa': [], 'cname': None, 'http_status': 200, 'title': 'X'}]
        d = gt.diff_subdomain_results(self._make(same), self._make(same))
        assert d['_stats']['changed'] == 0
        assert d['_stats']['unchanged'] == 1

    def test_list_order_independence(self):
        """A 记录列表顺序不同但内容一致 → 不算变更。"""
        old = self._make([{'host': 'a.example.com', 'alive': True,
                            'a': ['1.1.1.1', '2.2.2.2']}])
        new = self._make([{'host': 'a.example.com', 'alive': True,
                            'a': ['2.2.2.2', '1.1.1.1']}])
        d = gt.diff_subdomain_results(old, new)
        assert d['_stats']['changed'] == 0

    def test_invalid_inputs(self):
        d = gt.diff_subdomain_results('not-a-dict', {})
        assert '_error' in d

    def test_diff_cli_subcommand(self, monkeypatch, tmp_path, capsys):
        """CLI:spyeyes diff old.json new.json"""
        old_file = tmp_path / 'old.json'
        new_file = tmp_path / 'new.json'
        old_file.write_text(json.dumps(self._make([
            {'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']}])))
        new_file.write_text(json.dumps(self._make([
            {'host': 'a.example.com', 'alive': True, 'a': ['1.1.1.1']},
            {'host': 'b.example.com', 'alive': True, 'a': ['2.2.2.2']}])))
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        args = argparse.Namespace(command='diff', old=str(old_file), new=str(new_file),
                                   json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out['_stats']['added'] == 1
        assert out['_stats']['removed'] == 0


class TestSubdomainBatch:
    """v1.5.0:--batch domains.txt 批量扫描。"""

    def test_batch_reads_domains_skips_comments(self, monkeypatch, tmp_path):
        """空行 / # 注释行被忽略,有效域名传给 enumerate_subdomains。"""
        wl = tmp_path / 'd.txt'
        wl.write_text('# 注释行\nexample.com\n\n   \n# another\nexample.org\n', encoding='utf-8')
        captured: list = []
        monkeypatch.setattr(gt, 'enumerate_subdomains',
                            lambda d, **kw: captured.append(d) or {
                                'domain': d, 'subdomains': [],
                                '_stats': {'total': 0, 'alive': 0}})
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        args = argparse.Namespace(command='subdomain', domain=None,
                                   batch_file=str(wl), batch_save_dir=None,
                                   no_probe=True, workers=30, timeout=4.0,
                                   alive_only=False, bruteforce=False,
                                   no_js_extract=True, json=False, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        assert captured == ['example.com', 'example.org']

    def test_batch_writes_per_domain_files(self, monkeypatch, tmp_path):
        """--batch-save-dir 时每个 domain 写一份独立报告。"""
        wl = tmp_path / 'd.txt'
        wl.write_text('a.com\nb.com\n', encoding='utf-8')
        save_dir = tmp_path / 'out'
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda d, **kw: {
            'domain': d,
            'subdomains': [{'host': f'www.{d}', 'alive': True,
                            'a': ['1.2.3.4'], 'aaaa': [], 'cname': None,
                            'http_status': 200, 'title': d, 'scheme': 'https'}],
            '_stats': {'total': 1, 'alive': 1, 'probed': 1},
            'sources': {}, 'wildcard_suspect': False,
        })
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        args = argparse.Namespace(command='subdomain', domain=None,
                                   batch_file=str(wl), batch_save_dir=str(save_dir),
                                   no_probe=False, workers=30, timeout=4.0,
                                   alive_only=False, bruteforce=False,
                                   no_js_extract=True, json=False, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        files = sorted(p.name for p in save_dir.iterdir())
        assert files == ['subdomain_a.com.html', 'subdomain_b.com.html']

    def test_batch_missing_file_returns_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        args = argparse.Namespace(command='subdomain', domain=None,
                                   batch_file='/nonexistent/foo.txt',
                                   batch_save_dir=None,
                                   no_probe=True, workers=30, timeout=4.0,
                                   alive_only=False, bruteforce=False,
                                   no_js_extract=True, json=False, save=None)
        rc = gt.run_cli(args)
        assert rc == 2

    def test_batch_empty_file_returns_error(self, tmp_path, monkeypatch):
        wl = tmp_path / 'empty.txt'
        wl.write_text('# 全是注释\n# 没有实际 domain\n\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        args = argparse.Namespace(command='subdomain', domain=None,
                                   batch_file=str(wl), batch_save_dir=None,
                                   no_probe=True, workers=30, timeout=4.0,
                                   alive_only=False, bruteforce=False,
                                   no_js_extract=True, json=False, save=None)
        rc = gt.run_cli(args)
        assert rc == 2

    def test_batch_alive_only_filters_each_domain(self, monkeypatch, tmp_path):
        """--alive-only 在 batch 模式下也对每个 domain 过滤。"""
        wl = tmp_path / 'd.txt'
        wl.write_text('a.com\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda d, **kw: {
            'domain': d, 'subdomains': [
                {'host': f'a.{d}', 'alive': True, 'a': ['1.1.1.1']},
                {'host': f'b.{d}', 'alive': False, 'a': []}],
            '_stats': {'total': 2, 'alive': 1}, 'sources': {},
        })
        save_dir = tmp_path / 'out'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        args = argparse.Namespace(command='subdomain', domain=None,
                                   batch_file=str(wl), batch_save_dir=str(save_dir),
                                   no_probe=False, workers=30, timeout=4.0,
                                   alive_only=True, bruteforce=False,
                                   no_js_extract=True, json=False, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        html = (save_dir / 'subdomain_a.com.html').read_text(encoding='utf-8')
        assert 'a.a.com' in html  # alive 留下
        assert 'b.a.com' not in html  # dead 被过滤


class TestSubdomainReports:
    """8 种报告生成器在 subdomain 数据上不崩 + 关键内容存在。"""

    @pytest.fixture
    def sample_data(self):
        return {
            'domain': 'example.com',
            'sources': {'crtsh': 2, 'otx': 1},
            'wildcard_suspect': False,
            'subdomains': [
                {'host': 'api.example.com', 'alive': True,
                 'a': ['1.2.3.4'], 'aaaa': [], 'cname': None,
                 'http_status': 200, 'title': 'API', 'scheme': 'https'},
                {'host': 'old.example.com', 'alive': False,
                 'a': [], 'aaaa': [], 'cname': None,
                 'http_status': None, 'title': None, 'scheme': None},
            ],
            '_stats': {'total': 2, 'alive': 1, 'probed': 1, 'errors': {}},
        }

    def test_markdown_renders_subdomain_table(self, sample_data):
        md = gt._to_markdown('subdomain_example.com', sample_data)
        assert 'api.example.com' in md
        assert 'old.example.com' in md
        # 命中行含 IP
        assert '1.2.3.4' in md
        # 含 markdown 表头
        assert '|' in md and '---' in md

    def test_html_renders_anchor_for_all_hosts(self, sample_data):
        """v1.4.6:所有 host(alive/dead)都可点击(用户期望直接尝试访问 dead 子域)。"""
        html = gt._to_html('subdomain_example.com', sample_data)
        assert 'api.example.com' in html
        # alive 子域 anchor
        assert 'href="https://api.example.com/"' in html
        # dead 子域也加 anchor(默认 https,用户可直接尝试)
        assert 'href="https://old.example.com/"' in html
        # 没解析到的放在紧凑的清单里,不占表格行
        table, names = html[html.index('<table'):html.index('</table>')], html[html.index('<ul class="names">'):]
        assert 'api.example.com' in table and 'old.example.com' not in table
        assert 'old.example.com' in names

    def test_txt_renders(self, sample_data):
        txt = gt._to_txt('subdomain_example.com', sample_data)
        assert 'api.example.com' in txt
        assert 'old.example.com' in txt

    def test_csv_columns(self, sample_data):
        csv = gt._to_csv('subdomain_example.com', sample_data)
        # CSV 有 7 列
        first = csv.split('\n')[0]
        assert first.count(',') == 6
        assert 'api.example.com' in csv
        assert 'old.example.com' in csv

    def test_xmind_creates_file(self, sample_data, tmp_path):
        out = tmp_path / 'r.xmind'
        err = gt._to_xmind('subdomain_example.com', sample_data, str(out))
        assert err is None
        assert out.exists()
        # 验证是合法 zip
        import zipfile
        with zipfile.ZipFile(str(out)) as zf:
            assert 'content.xml' in zf.namelist()
            content = zf.read('content.xml').decode('utf-8')
            assert 'api.example.com' in content

    def test_graph_html_has_root_and_subs(self, sample_data):
        html = gt._to_graph_html('subdomain_example.com', sample_data)
        assert 'href="https://api.example.com/"' in html and '1.2.3.4' in html
        # 没解析到的不画(大站有几千个),只写明数量
        assert 'old.example.com' not in html
        assert gt._html_escape(gt.t('graph.unresolved', n=1)) in html

    def test_wildcard_warning_in_reports(self, sample_data):
        sample_data['wildcard_suspect'] = True
        for fn in (gt._to_markdown, gt._to_html, gt._to_txt):
            out = fn('subdomain_example.com', sample_data)
            # 应含警告(中或英版本)
            assert 'wildcard' in out.lower() or '通配符' in out

    @pytest.mark.skipif(not gt.HAS_REPORTLAB, reason="reportlab not installed")
    def test_pdf_renders(self, sample_data, tmp_path):
        out = tmp_path / 'r.pdf'
        err = gt._to_pdf('subdomain_example.com', sample_data, str(out))
        assert err is None
        assert out.exists()
        assert out.read_bytes().startswith(b'%PDF')


class TestSubdomainHistoryRecord:
    def test_record_history_subdomain(self, tmp_path, monkeypatch):
        h = tmp_path / 'h.jsonl'
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(h))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        import argparse
        gt._record_history('subdomain',
                           argparse.Namespace(domain='example.com'),
                           {'_stats': {'total': 5, 'alive': 3},
                            'wildcard_suspect': False,
                            'subdomains': []})
        line = h.read_text(encoding='utf-8').strip()
        rec = json.loads(line)
        assert rec['cmd'] == 'subdomain'
        assert rec['query'] == 'example.com'
        assert rec['total'] == 5
        assert rec['alive'] == 3


class TestSubdomainI18nKeys:
    """i18n 完整性:新增 13 个 subdomain.* 与 menu.subdomain 键中英都齐。"""

    def test_subdomain_keys_exist_both_langs(self):
        new_keys = [
            'menu.subdomain', 'section.subdomain',
            'subdomain.title', 'subdomain.summary',
            'subdomain.wildcard_warn', 'subdomain.no_results',
            'subdomain.source_breakdown',
            'subdomain.alive_section', 'subdomain.dead_section',
            'subdomain.col_host', 'subdomain.col_ip', 'subdomain.col_cname',
            'subdomain.col_status', 'subdomain.col_title',
            'prompt.input_subdomain', 'prompt.subdomain_probe',
        ]
        for key in new_keys:
            assert key in gt.TRANSLATIONS['en'], f"Missing en: {key}"
            assert key in gt.TRANSLATIONS['zh'], f"Missing zh: {key}"


# ====================================================================
# v1.3.2: 电话运营商 MNP-aware (block-allocated disclaimer + 实时 HLR API)
# ====================================================================
class TestPhoneCarrierMNP:
    """v1.3.2: track_phone 输出 carrier_note 提示号段所属(MNP 不感知),
    可选实时 HLR API 查询补充准确数据。"""

    def test_carrier_note_present_by_default(self):
        """每次 track_phone 都应返回 carrier_note disclaimer 让用户理解局限。"""
        data = gt.track_phone('+8613800138000')
        assert '_error' not in data
        assert 'carrier_note' in data
        assert data['carrier_note']  # 非空
        # disclaimer 必含 MNP 概念(中或英)
        note = data['carrier_note'].lower()
        assert 'mnp' in note or '携号' in data['carrier_note'] or 'port' in note

    def test_carrier_note_localized(self):
        """carrier_note 跟随 UI 语言。"""
        gt.set_lang('en')
        en_data = gt.track_phone('+8613800138000')
        gt.set_lang('zh')
        zh_data = gt.track_phone('+8613800138000')
        assert en_data['carrier_note'] != zh_data['carrier_note']
        assert 'port' in en_data['carrier_note'].lower()
        assert '携号' in zh_data['carrier_note'] or '号段' in zh_data['carrier_note']

    def test_carrier_field_remains_block_carrier(self):
        """carrier 字段保留号段所属(向后兼容,只是标签变更)。"""
        data = gt.track_phone('+8613800138000')
        # 中国移动号段 13800 应仍报 China Mobile
        assert ('Mobile' in data['carrier'] or '移动' in data['carrier']
                or 'China' in data['carrier'])

    def test_realtime_hint_when_no_api_key(self, monkeypatch):
        """没设 SPYEYES_PHONE_API_KEY 时,carrier_realtime=None + 给出 hint。"""
        monkeypatch.delenv('SPYEYES_PHONE_API_KEY', raising=False)
        data = gt.track_phone('+8613800138000')
        assert data.get('carrier_realtime') is None
        assert data.get('carrier_realtime_hint')
        # hint 应提到 SPYEYES_PHONE_API_KEY env var
        assert 'SPYEYES_PHONE_API_KEY' in data['carrier_realtime_hint']

    def test_realtime_disabled_explicitly(self, monkeypatch):
        """lookup_realtime=False 时,即使 env 设了也不调用,且不出 hint。"""
        monkeypatch.setenv('SPYEYES_PHONE_API_KEY', 'numverify:fakekey')
        with patch.object(gt, '_resolve_phone_realtime') as mock_lookup:
            data = gt.track_phone('+8613800138000', lookup_realtime=False)
        assert mock_lookup.call_count == 0
        # 不该出现 carrier_realtime_* 字段
        assert 'carrier_realtime' not in data
        assert 'carrier_realtime_hint' not in data

    def test_realtime_success_via_env(self, monkeypatch):
        """env var 设了 numverify:key,假装 API 返回 'Jazztel',应进 carrier_realtime。
        注意:_resolve_phone_realtime 通过 _PHONE_PROVIDERS dict 查 fn,
        必须 monkeypatch.setitem(dict) 而非 patch.object(module, fn_name)。"""
        monkeypatch.setenv('SPYEYES_PHONE_API_KEY', 'numverify:fakekey')
        monkeypatch.setitem(gt._PHONE_PROVIDERS, 'numverify',
                            lambda e164, key: {'carrier': 'Jazztel'})
        data = gt.track_phone('+34600320351', default_region='ES')
        assert data.get('carrier_realtime') == 'Jazztel'
        assert 'carrier_realtime_error' not in data
        # 号段层仍是 Vodafone(phonenumbers 数据);realtime 给出真实运营商
        assert 'Vodafone' in data['carrier']

    def test_realtime_provider_failure_graceful(self, monkeypatch):
        """API 调用抛异常 → carrier_realtime=None + carrier_realtime_error 字段,主流程不受影响。"""
        monkeypatch.setenv('SPYEYES_PHONE_API_KEY', 'numverify:fakekey')

        def boom(e164, key):
            raise RuntimeError('rate limit exceeded')
        monkeypatch.setitem(gt._PHONE_PROVIDERS, 'numverify', boom)
        data = gt.track_phone('+8613800138000')
        assert '_error' not in data  # 主流程仍成功
        assert data.get('carrier_realtime') is None
        assert 'rate limit' in data.get('carrier_realtime_error', '')

    def test_realtime_unknown_provider(self, monkeypatch):
        """env 写错 provider → 优雅报错,不影响主流程。"""
        monkeypatch.setenv('SPYEYES_PHONE_API_KEY', 'unknownprovider:key')
        data = gt.track_phone('+8613800138000')
        assert '_error' not in data
        err = data.get('carrier_realtime_error', '')
        assert 'unsupported provider' in err or 'unknownprovider' in err

    def test_realtime_malformed_env(self, monkeypatch):
        """env 没冒号或缺 key/provider → 视为未配置(走 hint 分支)。"""
        for malformed in ('numverify', ':keyonly', 'numverify:', ''):
            monkeypatch.setenv('SPYEYES_PHONE_API_KEY', malformed)
            data = gt.track_phone('+8613800138000')
            assert data.get('carrier_realtime') is None
            assert data.get('carrier_realtime_hint'), \
                f'malformed {malformed!r} 应出 hint'


class TestNumverifyProvider:
    """numverify provider HTTP 行为单测(纯 mock)。"""

    def test_success_extracts_carrier(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = {
            'success': True, 'valid': True,
            'carrier': 'Jazztel S.A.U.', 'country_code': 'ES',
        }
        with patch.object(gt, 'safe_get', return_value=fake):
            r = gt._phone_provider_numverify('+34600320351', 'fakekey')
        assert r['carrier'] == 'Jazztel S.A.U.'

    def test_strips_plus_in_url(self):
        captured = {}

        def fake_get(url, **kw):
            captured['url'] = url
            fake = MagicMock(status_code=200)
            fake.json.return_value = {'success': True, 'carrier': 'X'}
            return fake
        with patch.object(gt, 'safe_get', side_effect=fake_get):
            gt._phone_provider_numverify('+34600320351', 'KEY')
        # E.164 number 必须不带 + 进 numverify
        assert 'number=34600320351' in captured['url']
        assert 'access_key=KEY' in captured['url']

    def test_api_error_response(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = {
            'success': False, 'error': {'type': 'invalid_access_key',
                                         'info': 'Bad key'}
        }
        with patch.object(gt, 'safe_get', return_value=fake):
            with pytest.raises(RuntimeError, match='Bad key|invalid'):
                gt._phone_provider_numverify('+34600320351', 'badkey')

    def test_http_failure(self):
        with patch.object(gt, 'safe_get', return_value=None):
            with pytest.raises(RuntimeError):
                gt._phone_provider_numverify('+34600320351', 'k')

    def test_http_500(self):
        fake = MagicMock(status_code=500)
        with patch.object(gt, 'safe_get', return_value=fake):
            with pytest.raises(RuntimeError, match='500'):
                gt._phone_provider_numverify('+34600320351', 'k')

    def test_non_json(self):
        fake = MagicMock(status_code=200)
        fake.json.side_effect = ValueError('not JSON')
        with patch.object(gt, 'safe_get', return_value=fake):
            with pytest.raises(RuntimeError, match='non-JSON'):
                gt._phone_provider_numverify('+34600320351', 'k')

    def test_empty_carrier_returns_none(self):
        """API 响应中 carrier 字段为空字符串 → 返回 None(不报错)。"""
        fake = MagicMock(status_code=200)
        fake.json.return_value = {'success': True, 'carrier': ''}
        with patch.object(gt, 'safe_get', return_value=fake):
            r = gt._phone_provider_numverify('+34600320351', 'k')
        assert r['carrier'] is None


class TestSubdomainStageProgress:
    """v1.3.3:子域名枚举各阶段反馈(消除"卡顿期"困惑)。
    由于 _stage_log 仅在 stderr.isatty() 时输出,这里 patch isatty=True 验证。"""

    def test_passive_collect_emits_per_source_lines(self, monkeypatch, capsys):
        """每个源完成后立即输出一行到 stderr。"""
        monkeypatch.setattr('sys.stderr.isatty', lambda: True)
        # 修复 CI:必须 mock 全部源,否则 wayback/subfinder 跑真实网络在 CI 超时
        for name in gt.SUBDOMAIN_SOURCES:
            monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, name, lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'crtsh',
                            lambda d: {'a.example.com', 'b.example.com'})
        gt.passive_collect_subdomains('example.com', show_progress=True)
        err = capsys.readouterr().err
        # 每个源都应该有一行,用正式名称,数字对齐
        assert sorted(err.splitlines(), key=str.lower) == [
            '   AlienVault OTX       0 个', '   Cert Spotter         0 个', '   crt.sh               2 个',
            '   HackerTarget         0 个', '   subfinder            0 个', '   Wayback Machine      0 个']

    def test_missing_tool_is_not_shown_as_zero_results(self, monkeypatch, capsys):
        """没装 subfinder 和「subfinder 没找到」是两回事。"""
        monkeypatch.setattr('sys.stderr.isatty', lambda: True)
        for name in gt.SUBDOMAIN_SOURCES:
            monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, name, lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'subfinder', lambda d: gt._source_fail('not_installed'))
        result = gt.passive_collect_subdomains('example.com', show_progress=True)
        line = next(x for x in capsys.readouterr().err.splitlines() if 'subfinder' in x)
        assert line == '   subfinder       ' + gt.t('source.not_installed')
        assert result['skipped'] == {'subfinder': 'not_installed'} and result['sources']['subfinder'] == 0

    def test_passive_collect_silent_when_progress_off(self, monkeypatch, capsys):
        """show_progress=False 时不写 stderr(测试场景需要)。"""
        monkeypatch.setattr('sys.stderr.isatty', lambda: True)
        # 修复 CI:必须 mock 全部源
        for name in gt.SUBDOMAIN_SOURCES:
            monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, name, lambda d: set())
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'crtsh', lambda d: {'a.example.com'})
        gt.passive_collect_subdomains('example.com', show_progress=False)
        err = capsys.readouterr().err
        assert err == ''

    def test_passive_collect_errors_show_up(self, monkeypatch, capsys):
        """单源抛异常 → 在 stderr 显示 error 行 + 继续其它源。"""
        monkeypatch.setattr('sys.stderr.isatty', lambda: True)
        # 修复 CI:必须 mock 全部源(否则 wayback/subfinder 跑真实网络)
        for name in gt.SUBDOMAIN_SOURCES:
            monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, name, lambda d: set())

        def boom(d):
            raise RuntimeError('rate limit')
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'crtsh', boom)
        monkeypatch.setitem(gt.SUBDOMAIN_SOURCES, 'hackertarget',
                            lambda d: {'good.example.com'})
        result = gt.passive_collect_subdomains('example.com', show_progress=True)
        err = capsys.readouterr().err
        assert '   crt.sh          没查到：rate limit' in err.splitlines()
        # 主流程不受影响
        assert 'good.example.com' in result['candidates']

    def test_stage_log_silent_when_not_tty(self, monkeypatch, capsys):
        """stderr 不是 TTY(管道场景)时 _stage_log 静默 — 防污染 jq pipeline。"""
        monkeypatch.setattr('sys.stderr.isatty', lambda: False)
        gt._stage_log('this should not appear')
        err = capsys.readouterr().err
        assert 'this should not appear' not in err

    def test_enumerate_emits_all_4_stage_headers(self, monkeypatch, capsys):
        """enumerate_subdomains 跑完应输出 4 个 stage header。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr('sys.stderr.isatty', lambda: True)
        monkeypatch.setattr(gt, 'passive_collect_subdomains',
                            lambda d, show_progress=True: {
                                'candidates': {'api.example.com'},
                                'sources': {'crtsh': 1}, 'errors': {}})
        monkeypatch.setattr(gt, '_detect_wildcard_dns',
                            lambda d, dns_timeout=3.0: False)
        monkeypatch.setattr(gt, '_resolve_one_subdomain',
                            lambda h, dns_timeout=3.0: {
                                'host': h, 'alive': True, 'a': ['1.2.3.4'],
                                'aaaa': [], 'cname': None})
        monkeypatch.setattr(gt, '_probe_one_subdomain',
                            lambda h, timeout=5.0, parent_domain=None: {
                                'http_status': 200, 'title': 't', 'scheme': 'https'})
        gt.enumerate_subdomains('example.com', show_progress=True)
        err = capsys.readouterr().err
        # 4 个 stage header 关键词:'1/4'..'4/4'
        for stage in ('1/4', '2/4', '3/4', '4/4'):
            assert stage in err, f'missing stage {stage} in: {err}'

    def test_enumerate_silent_when_progress_off(self, monkeypatch, capsys):
        """show_progress=False 时,enumerate_subdomains 不写任何 stage 反馈。"""
        if not gt.HAS_DNS:
            pytest.skip('dns 依赖未安装')
        monkeypatch.setattr('sys.stderr.isatty', lambda: True)
        monkeypatch.setattr(gt, 'passive_collect_subdomains',
                            lambda d, show_progress=True: {
                                'candidates': set(),
                                'sources': {'crtsh': 0}, 'errors': {}})
        monkeypatch.setattr(gt, '_detect_wildcard_dns',
                            lambda d, dns_timeout=3.0: False)
        gt.enumerate_subdomains('example.com', show_progress=False)
        err = capsys.readouterr().err
        for stage in ('1/4', '2/4', '3/4', '4/4'):
            assert stage not in err


class TestSubdomainStageI18n:
    """v1.3.3 stage 反馈 i18n 键完整性。"""

    def test_stage_keys_in_both_langs(self):
        keys = ['subdomain.stage_passive', 'subdomain.stage_wildcard',
                'subdomain.stage_dns', 'subdomain.stage_probe',
                'subdomain.source_done', 'subdomain.source_err',
                'subdomain.wildcard_yes', 'subdomain.wildcard_no']
        for k in keys:
            assert k in gt.TRANSLATIONS['en'], f"Missing en: {k}"
            assert k in gt.TRANSLATIONS['zh'], f"Missing zh: {k}"

    def test_stage_localized(self):
        gt.set_lang('en')
        en = gt.t('subdomain.stage_passive')
        gt.set_lang('zh')
        zh = gt.t('subdomain.stage_passive')
        assert en != zh
        assert 'Step 1/4' in en
        assert '第 1/4 步' in zh


# ====================================================================
# v1.4.0: 域名邮箱枚举(多源 OSINT + 深度爬取 + 可选模式 + 可选 SMTP)
# ====================================================================
class TestEmailRelevance:
    """_is_email_relevant: 仅接受 target domain 或子域,排除 fake/示例域。"""

    def test_main_domain(self):
        assert gt._is_email_relevant('a@example.com', 'example.com') is True

    def test_subdomain(self):
        assert gt._is_email_relevant('admin@mail.example.com', 'example.com') is True

    def test_other_domain_rejected(self):
        assert gt._is_email_relevant('a@evil.com', 'example.com') is False

    def test_partial_match_rejected(self):
        """notexample.com 不应匹配 example.com。"""
        assert gt._is_email_relevant('a@notexample.com', 'example.com') is False

    def test_fake_example_filtered(self):
        """example.com 的 example.com 邮箱仍属合法,但 example.org 之类应被
        视为示例。这里我们直接限定排除常见示例 — 输入 example.com 时其它
        example.* 域的邮箱本来也不属于 example.com。"""
        assert gt._is_email_relevant('foo@yourdomain.com', 'example.com') is False

    def test_no_at_rejected(self):
        assert gt._is_email_relevant('not-an-email', 'example.com') is False

    def test_empty(self):
        assert gt._is_email_relevant('', 'example.com') is False


class TestEmailExtractFromText:
    def test_mailto_link(self):
        text = '<a href="mailto:contact@example.com">Email us</a>'
        out = gt._extract_emails_from_text(text, 'example.com')
        assert 'contact@example.com' in out

    def test_plain_text(self):
        text = 'Reach out to support@example.com or admin@example.com'
        out = gt._extract_emails_from_text(text, 'example.com')
        assert out == {'support@example.com', 'admin@example.com'}

    def test_filters_other_domains(self):
        text = 'Internal: x@example.com / External: x@gmail.com'
        out = gt._extract_emails_from_text(text, 'example.com')
        assert out == {'x@example.com'}

    def test_subdomain_emails_kept(self):
        text = 'Mail: ops@mail.example.com / Web: web@example.com'
        out = gt._extract_emails_from_text(text, 'example.com')
        assert 'ops@mail.example.com' in out
        assert 'web@example.com' in out

    def test_lookbehind_prevents_truncation(self):
        """正则 lookbehind 防 'abc@example.com' 被切成 'bc@example.com'。"""
        text = 'visit prefixabc@example.com today'  # 没有空格前缀
        out = gt._extract_emails_from_text(text, 'example.com')
        # 完整 'prefixabc@example.com' 而非裸 'abc@example.com'
        assert 'prefixabc@example.com' in out
        assert 'abc@example.com' not in out

    def test_empty_input(self):
        assert gt._extract_emails_from_text('', 'example.com') == set()
        assert gt._extract_emails_from_text(None, 'example.com') == set()


class TestEmailPatternGeneration:
    def test_single_name(self):
        out = gt._generate_email_patterns('John Doe', 'example.com')
        assert 'john.doe@example.com' in out
        assert 'jdoe@example.com' in out
        assert 'john@example.com' in out
        assert 'doe@example.com' in out
        assert 'jd@example.com' in out

    def test_multiple_names(self):
        out = gt._generate_email_patterns('John Doe, Jane Smith', 'example.com')
        assert any('john' in e for e in out)
        assert any('jane' in e for e in out)

    def test_empty_input(self):
        assert gt._generate_email_patterns('', 'example.com') == []
        assert gt._generate_email_patterns(None, 'example.com') == []

    def test_dedup(self):
        out = gt._generate_email_patterns('John Doe, John Doe', 'example.com')
        assert len(out) == len(set(out))

    def test_unicode(self):
        """中文姓名会被剥离非 word 字符,得到拼音前的字母名(可能空)。"""
        out = gt._generate_email_patterns('张 三', 'example.com')
        # 至少不抛异常
        assert isinstance(out, list)


class TestRobotsTxt:
    def test_extract_sitemap_and_disallow(self):
        fake = MagicMock(status_code=200, text=(
            "User-agent: *\n"
            "Disallow: /private/\n"
            "Disallow: /admin\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        ))
        with patch.object(gt, 'safe_get', return_value=fake):
            sm, dis = gt._fetch_robots_txt('https', 'example.com')
        assert sm == {'https://example.com/sitemap.xml'}
        assert '/private/' in dis
        assert '/admin' in dis

    def test_404_returns_empty(self):
        fake = MagicMock(status_code=404)
        with patch.object(gt, 'safe_get', return_value=fake):
            sm, dis = gt._fetch_robots_txt('https', 'example.com')
        assert sm == set() and dis == []

    def test_disallow_match(self):
        assert gt._is_path_disallowed('https://example.com/admin/x',
                                       ['/admin']) is True
        assert gt._is_path_disallowed('https://example.com/public',
                                       ['/admin']) is False
        # '/' 全站禁
        assert gt._is_path_disallowed('https://example.com/anything',
                                       ['/']) is True


class TestSitemapParsing:
    def test_extract_locs(self):
        fake = MagicMock(status_code=200, text=(
            '<?xml version="1.0"?><urlset>'
            '<url><loc>https://example.com/page1</loc></url>'
            '<url><loc>https://example.com/page2</loc></url>'
            '<url><loc>https://evil.com/notmine</loc></url>'  # 跨域应被过滤
            '</urlset>'
        ))
        with patch.object(gt, 'safe_get', return_value=fake):
            urls = gt._fetch_sitemap_urls('https://example.com/sitemap.xml',
                                           'example.com')
        assert 'https://example.com/page1' in urls
        assert 'https://example.com/page2' in urls
        assert 'https://evil.com/notmine' not in urls


class TestEmailsFromCrtsh:
    def test_extracts_from_name_value(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = [
            {'name_value': 'admin@example.com\nfoo@example.com',
             'common_name': 'support@example.com'},
        ]
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._emails_from_crtsh('example.com')
        assert {'admin@example.com', 'foo@example.com',
                'support@example.com'} <= out

    def test_handles_non_list(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = {}
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._emails_from_crtsh('example.com') == set()


class TestEnumerateDomainEmails:
    """主入口集成测试 — mock 各组件验证流程编排正确。"""

    def test_invalid_domain_rejected(self):
        result = gt.enumerate_domain_emails('http://bad/x')
        assert '_error' in result

    def _stub_all_sources_empty(self, monkeypatch):
        """v1.6.0:测试辅助 — 把 6 个被动源全部 stub 成 empty,避免真实网络请求。"""
        for name in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, name, lambda d: set())

    def test_passive_only_no_crawl(self, monkeypatch):
        """crawl=False 时不调爬虫,只用被动源。"""
        self._stub_all_sources_empty(monkeypatch)
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'crtsh',
                            lambda d: {'a@example.com'})
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'whois',
                            lambda d: {'admin@example.com'})
        called = {'crawl': 0}

        def fake_crawl(*a, **kw):
            called['crawl'] += 1
            return {'emails': set(), 'page_map': {}, 'pages_crawled': 0,
                    'sitemap_found': False, 'robots_disallows': 0}
        monkeypatch.setattr(gt, '_crawl_domain_for_emails', fake_crawl)
        r = gt.enumerate_domain_emails('example.com', crawl=False,
                                        show_progress=False)
        assert called['crawl'] == 0
        addrs = {e['address'] for e in r['emails']}
        assert addrs == {'a@example.com', 'admin@example.com'}

    def test_full_flow_with_crawl(self, monkeypatch):
        self._stub_all_sources_empty(monkeypatch)
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'crtsh',
                            lambda d: {'a@example.com'})
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'whois',
                            lambda d: {'admin@example.com'})

        def fake_crawl(target, **kw):
            return {'emails': {'web@example.com'},
                    'page_map': {'web@example.com': 'https://example.com/'},
                    'pages_crawled': 5, 'sitemap_found': True,
                    'robots_disallows': 0}
        monkeypatch.setattr(gt, '_crawl_domain_for_emails', fake_crawl)
        # include_subdomains=False → 不调 enumerate_subdomains
        r = gt.enumerate_domain_emails('example.com', include_subdomains=False,
                                        show_progress=False)
        addrs = {e['address'] for e in r['emails']}
        assert {'a@example.com', 'admin@example.com', 'web@example.com'} <= addrs
        assert r['_stats']['pages_crawled'] == 5
        assert r['_stats']['sitemap_found'] is True

    def test_pattern_generation(self, monkeypatch):
        self._stub_all_sources_empty(monkeypatch)
        r = gt.enumerate_domain_emails('example.com', crawl=False,
                                        guess_names='John Doe',
                                        show_progress=False)
        addrs = {e['address'] for e in r['emails']}
        assert 'john.doe@example.com' in addrs
        # source 标记是 pattern
        for e in r['emails']:
            if e['address'] == 'john.doe@example.com':
                assert 'pattern' in e['sources']

    def test_smtp_verify_off_by_default(self, monkeypatch):
        self._stub_all_sources_empty(monkeypatch)
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'crtsh',
                            lambda d: {'a@example.com'})
        with patch.object(gt, '_verify_smtp') as mock_verify:
            gt.enumerate_domain_emails('example.com', crawl=False,
                                        show_progress=False)
        assert mock_verify.call_count == 0


class TestDomainEmailNewSources:
    """v1.6.0:Bing / DDG / Wayback / GitHub 4 个新邮箱源测试。"""

    def test_bing_extracts_emails_from_serp(self):
        fake = MagicMock(status_code=200)
        # 模拟 Bing 返的 HTML 页面含目标邮箱
        fake.text = '<html><a href="mailto:contact@example.com">x</a> ' \
                    'Random text mentioning support@example.com here</html>'
        with patch.object(gt, 'safe_get', return_value=fake):
            with patch.object(gt.time, 'sleep'):  # 跳过延迟
                out = gt._emails_from_bing('example.com')
        assert 'contact@example.com' in out
        assert 'support@example.com' in out

    def test_bing_handles_captcha(self):
        """Bing 触发 captcha 返非 200 → silent 返空。"""
        fake = MagicMock(status_code=403)
        with patch.object(gt, 'safe_get', return_value=fake):
            with patch.object(gt.time, 'sleep'):
                assert gt._emails_from_bing('example.com') == set()

    def test_ddg_extracts_emails(self):
        fake = MagicMock(status_code=200)
        fake.text = 'Contact us at hello@example.com or admin@example.com'
        with patch.object(gt, 'safe_get', return_value=fake):
            with patch.object(gt.time, 'sleep'):
                out = gt._emails_from_ddg('example.com')
        assert 'hello@example.com' in out
        assert 'admin@example.com' in out

    def test_ddg_handles_failure(self):
        with patch.object(gt, 'safe_get', return_value=None):
            with patch.object(gt.time, 'sleep'):
                assert gt._emails_from_ddg('example.com') == set()

    def test_wayback_fetches_cdx_then_snapshots(self):
        # 先返 CDX 列表,再对每个 URL 返 snapshot HTML
        cdx_resp = MagicMock(status_code=200)
        cdx_resp.json.return_value = [
            ['timestamp', 'original'],  # header
            ['20200101000000', 'http://example.com/contact'],
            ['20210101000000', 'http://example.com/about'],
        ]
        snap_resp = MagicMock(status_code=200)
        snap_resp.text = '<html>Email: ceo@example.com</html>'
        with patch.object(gt, 'safe_get',
                          side_effect=[cdx_resp, snap_resp, snap_resp]):
            out = gt._emails_from_wayback('example.com')
        assert 'ceo@example.com' in out

    def test_wayback_handles_empty_cdx(self):
        cdx_resp = MagicMock(status_code=200)
        cdx_resp.json.return_value = [['timestamp', 'original']]  # 只有 header
        with patch.object(gt, 'safe_get', return_value=cdx_resp):
            assert gt._emails_from_wayback('example.com') == set()

    def test_wayback_priority_pages_first(self):
        """contact/about/team 等高邮箱密度页面优先抓。"""
        cdx_resp = MagicMock(status_code=200)
        cdx_resp.json.return_value = [
            ['timestamp', 'original'],
            ['20200101000000', 'http://example.com/random/page1'],
            ['20200201000000', 'http://example.com/random/page2'],
            ['20200301000000', 'http://example.com/contact'],  # 应该优先
        ]
        urls_fetched = []

        def fake_get(url, **kw):
            urls_fetched.append(url)
            r = MagicMock(status_code=200)
            r.text = '<html></html>'
            r.json.return_value = cdx_resp.json.return_value
            return r
        with patch.object(gt, 'safe_get', side_effect=fake_get):
            gt._emails_from_wayback('example.com')
        # CDX 第 1 个,然后 contact 应是 snapshot 列表里的第一个
        assert any('contact' in u for u in urls_fetched[1:2])

    def test_github_search_commit_authors(self):
        fake = MagicMock(status_code=200)
        fake.json.return_value = {
            'items': [
                {'commit': {'author': {'email': 'dev1@example.com'},
                            'committer': {'email': 'dev2@example.com'}}},
                {'commit': {'author': {'email': 'dev3@example.com'},
                            'committer': {'email': 'noreply@github.com'}}},
                # 跨域邮箱(非目标 domain)应过滤
                {'commit': {'author': {'email': 'evil@attacker.com'}}},
            ]
        }
        with patch.object(gt, 'safe_get', return_value=fake):
            out = gt._emails_from_github('example.com')
        assert {'dev1@example.com', 'dev2@example.com',
                'dev3@example.com'} <= out
        assert 'evil@attacker.com' not in out
        assert 'noreply@github.com' not in out

    def test_github_handles_rate_limit(self):
        """GitHub 未认证 rate limit 后返 403 → silent 返空。"""
        fake = MagicMock(status_code=403)
        with patch.object(gt, 'safe_get', return_value=fake):
            assert gt._emails_from_github('example.com') == set()

    def test_github_uses_token_when_set(self, monkeypatch):
        """SPYEYES_GITHUB_TOKEN 设置时附加 Authorization header。"""
        monkeypatch.setenv('SPYEYES_GITHUB_TOKEN', 'test-token-123')
        captured = {}

        def fake_get(url, **kw):
            captured.update(kw.get('headers', {}))
            r = MagicMock(status_code=200)
            r.json.return_value = {'items': []}
            return r
        with patch.object(gt, 'safe_get', side_effect=fake_get):
            gt._emails_from_github('example.com')
        assert captured.get('Authorization') == 'Bearer test-token-123'


class TestDomainEmailSourcesParallelism:
    """v1.6.0:测被动源并发执行 + 单源失败不影响其他。"""

    def test_one_source_failure_does_not_kill_others(self, monkeypatch):
        def boom(d):
            raise RuntimeError('网络挂了')
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'crtsh', boom)
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'whois',
                            lambda d: {'good@example.com'})
        for n in ('bing', 'ddg', 'wayback', 'github'):
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, n, lambda d: set())
        monkeypatch.setattr(gt, '_crawl_domain_for_emails',
                            lambda *a, **kw: {'emails': set(), 'page_map': {},
                                              'pages_crawled': 0, 'sitemap_found': False,
                                              'robots_disallows': 0})
        r = gt.enumerate_domain_emails('example.com', crawl=False,
                                        include_subdomains=False,
                                        show_progress=False)
        addrs = {e['address'] for e in r['emails']}
        assert 'good@example.com' in addrs
        # _stats 里应有 errors 标记 crtsh 挂了

    def test_all_six_sources_in_dict(self):
        """v1.6.0 必须有 6 个源(crtsh/whois/bing/ddg/wayback/github)。"""
        assert set(gt.DOMAIN_EMAIL_SOURCES.keys()) == {
            'crtsh', 'whois', 'bing', 'ddg', 'wayback', 'github'}

    def test_smtp_verify_when_opted_in(self, monkeypatch):
        # v1.6.0:用 setitem 在 dict 上 mock(setattr 不再生效)
        for n in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, n, lambda d: set())
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'crtsh',
                            lambda d: {'a@example.com', 'b@example.com'})

        def fake_verify(em, **kw):
            return (em == 'a@example.com', 'mocked')
        monkeypatch.setattr(gt, '_verify_smtp', fake_verify)
        r = gt.enumerate_domain_emails('example.com', crawl=False,
                                        verify_smtp=True, show_progress=False)
        verified = [e for e in r['emails'] if e['verified'] is True]
        not_verified = [e for e in r['emails'] if e['verified'] is False]
        assert len(verified) == 1
        assert verified[0]['address'] == 'a@example.com'
        assert len(not_verified) == 1


class TestDomainEmailsCli:
    def test_subcommand_parses(self):
        args = gt.build_parser().parse_args(['domain-emails', 'example.com'])
        assert args.command == 'domain-emails'
        assert args.domain == 'example.com'
        assert args.no_crawl is False

    def test_all_flags(self):
        args = gt.build_parser().parse_args([
            'domain-emails', 'example.com',
            '--no-crawl', '--no-include-subdomains',
            '--max-pages', '100', '--crawl-depth', '3',
            '--ignore-robots', '--guess', 'John Doe',
            '--verify-smtp',
        ])
        assert args.no_crawl is True
        assert args.no_include_subdomains is True
        assert args.max_pages == 100
        assert args.crawl_depth == 3
        assert args.ignore_robots is True
        assert args.guess_names == 'John Doe'
        assert args.verify_smtp is True

    def test_run_cli(self, monkeypatch, capsys, tmp_path):
        monkeypatch.setattr(gt, 'HISTORY_FILE', str(tmp_path / 'h.jsonl'))
        monkeypatch.setattr(gt, 'CONFIG_DIR', str(tmp_path))
        monkeypatch.setattr(gt, 'enumerate_domain_emails', lambda d, **kw: {
            'domain': 'example.com',
            'emails': [{'address': 'a@example.com', 'sources': ['crtsh'],
                        'page': None, 'verified': None, 'verify_reason': None}],
            '_stats': {'total': 1, 'by_source': {'crtsh': 1},
                       'pages_crawled': 0, 'sitemap_found': False, 'verified': 0},
        })
        import argparse
        args = argparse.Namespace(command='domain-emails', domain='example.com',
                                   no_crawl=True, no_include_subdomains=True,
                                   max_pages=100, crawl_depth=3,
                                   ignore_robots=False, guess_names=None,
                                   verify_smtp=False, json=True, save=None)
        rc = gt.run_cli(args)
        assert rc == 0
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data['domain'] == 'example.com'
        assert len(data['emails']) == 1


class TestDomainEmailsReports:
    """8 种报告生成器在 domain-emails 数据上不崩 + 关键内容存在。"""

    @pytest.fixture
    def sample(self):
        return {
            'domain': 'example.com',
            'emails': [
                {'address': 'admin@example.com', 'sources': ['whois'],
                 'page': None, 'verified': None, 'verify_reason': None},
                {'address': 'support@example.com', 'sources': ['crawl'],
                 'page': 'https://example.com/contact',
                 'verified': True, 'verify_reason': 'rcpt accepted'},
                {'address': 'john.doe@example.com', 'sources': ['pattern'],
                 'page': None, 'verified': False, 'verify_reason': 'rejected'},
            ],
            '_stats': {'total': 3, 'by_source': {'whois': 1, 'crawl': 1, 'pattern': 1},
                       'pages_crawled': 12, 'sitemap_found': True, 'verified': 1},
        }

    def test_markdown(self, sample):
        md = gt._to_markdown('domain-emails_example.com', sample)
        assert 'admin@example.com' in md
        assert 'support@example.com' in md
        assert 'john.doe@example.com' in md
        assert '|' in md  # table

    def test_html(self, sample):
        html = gt._to_html('domain-emails_example.com', sample)
        assert 'mailto:admin@example.com' in html
        assert 'support@example.com' in html

    def test_txt(self, sample):
        txt = gt._to_txt('domain-emails_example.com', sample)
        marks = {e['address']: {True: '✓', False: '✗', None: ''}[e.get('verified')] for e in sample['emails']}
        assert 'admin@example.com' in marks and len(set(marks.values())) > 1
        for address, mark in marks.items():
            line = next(x for x in txt.splitlines() if address in x)
            assert ('✓' in line, '✗' in line) == (mark == '✓', mark == '✗')

    def test_csv(self, sample):
        csv = gt._to_csv('domain-emails_example.com', sample)
        first = csv.split('\n')[0]
        # 4 列
        assert first.count(',') == 3
        assert 'admin@example.com' in csv

    def test_xmind(self, sample, tmp_path):
        out = tmp_path / 'r.xmind'
        err = gt._to_xmind('domain-emails_example.com', sample, str(out))
        assert err is None
        assert out.exists()

    def test_graph(self, sample):
        html = gt._to_graph_html('domain-emails_example.com', sample)
        assert 'admin@example.com' in html
        assert 'mailto:' in html

    @pytest.mark.skipif(not gt.HAS_REPORTLAB, reason="reportlab not installed")
    def test_pdf(self, sample, tmp_path):
        out = tmp_path / 'r.pdf'
        err = gt._to_pdf('domain-emails_example.com', sample, str(out))
        assert err is None
        assert out.read_bytes().startswith(b'%PDF')


class TestDomainEmailsI18n:
    def test_keys_in_both_langs(self):
        keys = ['menu.domain_emails', 'section.demails',
                'demails.title', 'demails.summary', 'demails.no_results',
                'demails.col_address', 'demails.col_sources',
                'demails.col_page', 'demails.col_verified',
                'demails.stage_passive', 'demails.stage_collect',
                'demails.subdomains_planned', 'demails.crawled', 'demails.stage_guess',
                'demails.stage_smtp', 'demails.smtp_warn',
                'prompt.input_demails', 'prompt.demails_subdomains',
                'prompt.demails_guess', 'prompt.demails_verify']
        for k in keys:
            assert k in gt.TRANSLATIONS['en'], f'Missing en: {k}'
            assert k in gt.TRANSLATIONS['zh'], f'Missing zh: {k}'


class TestPhoneI18nKeys:
    """v1.3.2 新 i18n 键完整性。"""

    def test_keys_in_both_langs(self):
        keys = ['phone.mnp_note', 'phone.realtime_hint', 'phone.realtime_failed',
                'field.carrier_realtime']
        for k in keys:
            assert k in gt.TRANSLATIONS['en'], f"Missing en: {k}"
            assert k in gt.TRANSLATIONS['zh'], f"Missing zh: {k}"

    def test_carrier_note_says_it_comes_from_the_number_range(self):
        """运营商是按号段查的,携号转网后会不准 —— 必须告诉用户。"""
        assert 'number range' in gt.TRANSLATIONS['en']['phone.mnp_note']
        assert '号段' in gt.TRANSLATIONS['zh']['phone.mnp_note'] and '携号转网' in gt.TRANSLATIONS['zh']['phone.mnp_note']


class TestUpgradeI18n:
    """v1.8.2 一键升级新增 i18n key 完整性检查。"""

    UPGRADE_KEYS = [
        'upgrade.prompt_menu_start',
        'upgrade.checking',
        'upgrade.already_latest',
        'upgrade.found_new',
        'upgrade.release_notes',
        'upgrade.confirm',
        'upgrade.cancelled',
        'upgrade.source_install_hint',
        'upgrade.running_cmd',
        'upgrade.success',
        'upgrade.failed',
        'upgrade.no_tty',
        'upgrade.network_error',
        'upgrade.pipx_missing',
        'menu.upgrade',
    ]

    def test_all_upgrade_keys_present_in_en(self):
        for key in self.UPGRADE_KEYS:
            assert key in gt.TRANSLATIONS['en'], f"missing en key: {key}"

    def test_all_upgrade_keys_present_in_zh(self):
        for key in self.UPGRADE_KEYS:
            assert key in gt.TRANSLATIONS['zh'], f"missing zh key: {key}"

    def test_en_zh_key_sets_match(self):
        """en 和 zh 的 key 集合必须完全一致 (含我们新加的)。"""
        en_keys = set(gt.TRANSLATIONS['en'].keys())
        zh_keys = set(gt.TRANSLATIONS['zh'].keys())
        assert en_keys == zh_keys, f"diff: en-zh={en_keys-zh_keys}, zh-en={zh_keys-en_keys}"

    def test_english_ui_has_no_chinese_outside_language_picker(self):
        """英文界面不混中文;只有选语言的那几条有意写成双语(看不懂英文的人要能找到它)。"""
        bilingual = {'menu.lang', 'lang.title', 'lang.zh', 'lang.en', 'lang.cancel'}
        mixed = {k for k, v in gt.TRANSLATIONS['en'].items() if re.search(r'[\u4e00-\u9fff]', v)}
        assert mixed == bilingual


class TestDetectInstallMode:
    """v1.8.2: source / packaged-pip / packaged-pipx 三态识别。"""

    def test_source_install_mode(self, monkeypatch):
        """非打包安装 → 'source'。"""
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: False)
        assert gt._detect_install_mode() == 'source'

    def test_packaged_pip_mode(self, monkeypatch):
        """打包安装 + __file__ 不含 pipx → 'packaged-pip'。"""
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: True)
        # 模拟一个普通 site-packages 路径(用 os.sep 让 Windows 也对)
        fake_path = os.path.join('/usr/lib/python3.12/site-packages', 'spyeyes', '__init__.py')
        monkeypatch.setattr(gt, '__file__', fake_path)
        assert gt._detect_install_mode() == 'packaged-pip'

    def test_packaged_pipx_mode_posix(self, monkeypatch):
        """打包安装 + __file__ 含 pipx/venvs (POSIX) → 'packaged-pipx'。"""
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: True)
        fake_path = '/home/user/.local/pipx/venvs/spyeyes/lib/python3.12/site-packages/spyeyes/__init__.py'
        monkeypatch.setattr(gt, '__file__', fake_path)
        assert gt._detect_install_mode() == 'packaged-pipx'

    def test_packaged_pipx_mode_windows(self, monkeypatch):
        """Windows pipx 路径 (反斜杠) → 'packaged-pipx'。"""
        monkeypatch.setattr(gt, '_is_packaged_install', lambda: True)
        fake_path = r'C:\Users\me\pipx\venvs\spyeyes\Lib\site-packages\spyeyes\__init__.py'
        monkeypatch.setattr(gt, '__file__', fake_path)
        assert gt._detect_install_mode() == 'packaged-pipx'


class TestBuildUpgradeCommand:
    """v1.8.2: mode → subprocess 命令列表的映射。"""

    def test_source_returns_none(self):
        """源码模式不自动跑,返回 None。"""
        assert gt._build_upgrade_command('source') is None

    def test_pip_command_uses_sys_executable(self):
        """packaged-pip → [sys.executable, -m, pip, install, --upgrade, git+URL]。"""
        cmd = gt._build_upgrade_command('packaged-pip')
        assert cmd is not None
        assert cmd[0] == sys.executable        # 避 PATH 缺失
        assert cmd[1] == '-m'
        assert cmd[2] == 'pip'
        assert cmd[3] == 'install'
        assert '--upgrade' in cmd
        assert any('git+https://github.com/Akxan/SpyEyes.git' in c for c in cmd)

    def test_pipx_command(self):
        """packaged-pipx → [pipx, upgrade, spyeyes]。"""
        cmd = gt._build_upgrade_command('packaged-pipx')
        assert cmd == ['pipx', 'upgrade', 'spyeyes']


class TestPromptYesNo:
    """v1.8.2: TTY-safe Y/N prompt。"""

    def test_returns_default_when_not_tty(self, monkeypatch):
        """非 TTY 时立即返回 default_yes,不调用 input。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        called = []
        monkeypatch.setattr('builtins.input', lambda _: called.append(1) or 'y')
        assert gt._prompt_yes_no('continue?', default_yes=True) is True
        assert gt._prompt_yes_no('continue?', default_yes=False) is False
        assert called == []  # 绝不调 input

    def test_tty_y_returns_true(self, monkeypatch):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: 'y')
        assert gt._prompt_yes_no('continue?', default_yes=True) is True

    def test_tty_n_returns_false(self, monkeypatch):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: 'n')
        assert gt._prompt_yes_no('continue?', default_yes=True) is False

    def test_tty_empty_uses_default(self, monkeypatch):
        """直接回车 → 用 default_yes。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: '')
        assert gt._prompt_yes_no('q', default_yes=True) is True
        assert gt._prompt_yes_no('q', default_yes=False) is False

    def test_tty_ctrl_c_raises(self, monkeypatch):
        """Ctrl-C 透传 KeyboardInterrupt 让上层处理。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        def raise_kbd(_):
            raise KeyboardInterrupt
        monkeypatch.setattr('builtins.input', raise_kbd)
        with pytest.raises(KeyboardInterrupt):
            gt._prompt_yes_no('q', default_yes=True)


class TestRunUpgrade:
    """v1.8.2: run_upgrade 主流程。"""

    def test_already_latest_returns_0(self, monkeypatch, capsys):
        """已是最新 → 显示 '✓ Already on latest' + return 0。"""
        gt.set_lang('en')
        # mock _get_cached_update_info 返回 None (means: no newer version)
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: None)
        rc = gt.run_upgrade(yes=False, check_only=False)
        assert rc == 0
        assert 'Already on latest' in capsys.readouterr().out

    def test_check_only_does_not_subprocess(self, monkeypatch, capsys):
        """--check → 显示对比 + return 0,不调 subprocess。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1',
                'url': 'https://github.com/Akxan/SpyEyes/releases/tag/v1.8.2'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        subprocess_called = []
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: subprocess_called.append(a) or None)
        rc = gt.run_upgrade(yes=False, check_only=True)
        assert rc == 0
        assert subprocess_called == []
        out = capsys.readouterr().out
        assert 'v1.8.2' in out
        assert '1.8.1' in out

    def test_source_mode_shows_command_only(self, monkeypatch, capsys):
        """源码安装 → 只显示命令,不 subprocess,return 0。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'source')
        subprocess_called = []
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: subprocess_called.append(a) or None)
        rc = gt.run_upgrade(yes=True, check_only=False)
        assert rc == 0
        assert subprocess_called == []
        assert 'git pull' in capsys.readouterr().out

    def test_packaged_yes_calls_subprocess(self, monkeypatch, capsys):
        """打包 + yes=True → subprocess 被调一次,成功 → return 0。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')

        class FakeCompleted:
            returncode = 0
        called = []
        def fake_run(cmd, **kw):
            called.append(cmd)
            return FakeCompleted()
        monkeypatch.setattr('subprocess.run', fake_run)

        # v1.8.2 fix: 升级成功后 run_upgrade 必须 sys.exit(0) (避免菜单跑旧代码)
        with pytest.raises(SystemExit) as exc_info:
            gt.run_upgrade(yes=True, check_only=False)
        assert exc_info.value.code == 0
        assert len(called) == 1
        assert '--upgrade' in called[0]

    def test_packaged_user_declines_returns_0(self, monkeypatch, capsys):
        """打包 + 用户 N → 不调 subprocess,return 0 (用户主动取消)。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)  # 确保进入 prompt 路径
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: False)
        subprocess_called = []
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: subprocess_called.append(a) or None)
        rc = gt.run_upgrade(yes=False, check_only=False)
        assert rc == 0
        assert subprocess_called == []
        assert 'Cancelled' in capsys.readouterr().out

    def test_non_tty_without_yes_returns_2(self, monkeypatch, capsys):
        """非 TTY + 不带 yes → return 2 错误。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        rc = gt.run_upgrade(yes=False, check_only=False)
        assert rc == 2
        captured_out = capsys.readouterr().out
        assert 'TTY' in captured_out or '--yes' in captured_out

    def test_subprocess_failure_propagates_exit_code(self, monkeypatch, capsys):
        """subprocess 非 0 退出 → 透传 exit code + 显示兜底手动命令。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')

        class FakeCompleted:
            returncode = 1
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: FakeCompleted())

        rc = gt.run_upgrade(yes=True, check_only=False)
        assert rc == 1
        out = capsys.readouterr().out
        assert 'failed' in out.lower() or 'Manual' in out

    def test_pipx_missing_falls_back(self, monkeypatch, capsys):
        """pipx mode + which('pipx') 找不到 → 降级显示 pip 命令 + return 1。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pipx')
        monkeypatch.setattr('shutil.which', lambda c: None)  # pipx 找不到
        subprocess_called = []
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: subprocess_called.append(a) or None)
        rc = gt.run_upgrade(yes=True, check_only=False)
        assert rc == 1
        assert subprocess_called == []
        assert 'pipx' in capsys.readouterr().out

    def test_network_error_returns_1(self, monkeypatch, capsys):
        """refresh_update_cache_sync 抛异常 (网络断/GitHub 502) → return 1。"""
        gt.set_lang('en')
        def raise_network(*a, **kw):
            raise OSError("Connection timeout")
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', raise_network)
        rc = gt.run_upgrade(yes=False, check_only=False)
        assert rc == 1
        assert 'GitHub' in capsys.readouterr().out

    def test_ctrl_c_during_prompt_returns_130(self, monkeypatch, capsys):
        """TTY + 用户在 prompt 处 Ctrl-C → return 130 (POSIX 标准 128+SIGINT)。"""
        gt.set_lang('en')
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        def raise_kbd(*a, **kw):
            raise KeyboardInterrupt
        monkeypatch.setattr(gt, '_prompt_yes_no', raise_kbd)
        subprocess_called = []
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: subprocess_called.append(a) or None)
        rc = gt.run_upgrade(yes=False, check_only=False)
        assert rc == 130
        assert subprocess_called == []
        assert 'Cancelled' in capsys.readouterr().out


class TestMenuUpgradeItem:
    """v1.8.2: 菜单 [12] Check & Upgrade 入口。"""

    def test_menu_key_12_in_MENU_KEYS(self):
        """[12] 项必须在 MENU_KEYS 列表里,key='menu.upgrade'。"""
        items = dict(gt.MENU_KEYS)
        assert 12 in items
        assert items[12] == 'menu.upgrade'

    def test_handle_choice_12_calls_run_upgrade(self, monkeypatch):
        """选 12 → 调 run_upgrade(yes=False, check_only=False)。"""
        called = []
        monkeypatch.setattr(gt, 'run_upgrade',
                            lambda yes=False, check_only=False: called.append((yes, check_only)) or 0)
        gt.handle_choice(12)
        assert called == [(False, False)]


class TestMenuStartupPrompt:
    """v1.8.2: 菜单启动自动 prompt (仅 TTY + 有缓存的新版)。"""

    def test_prompt_called_when_cache_has_new_and_tty(self, monkeypatch):
        """缓存有新版 + TTY → _prompt_yes_no 被调一次。"""
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        prompted = []
        monkeypatch.setattr(gt, '_prompt_yes_no',
                            lambda *a, **kw: prompted.append(a) or False)  # 选 N 避免 exit
        # 让菜单循环退出 (用户选 0)
        monkeypatch.setattr('builtins.input', lambda _: '0')
        try:
            gt.menu_loop()
        except SystemExit:
            pass
        assert len(prompted) == 1

    def test_prompt_skipped_when_no_new_cache(self, monkeypatch):
        """缓存无新版 → 不 prompt。"""
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: None)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        prompted = []
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: prompted.append(a) or False)
        monkeypatch.setattr('builtins.input', lambda _: '0')
        try:
            gt.menu_loop()
        except SystemExit:
            pass
        assert prompted == []

    def test_prompt_skipped_when_not_tty(self, monkeypatch):
        """非 TTY → 不 prompt (即使有新版)。"""
        info = {'latest': 'v1.8.2', 'current': '1.8.1', 'url': 'X'}
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        prompted = []
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: prompted.append(a) or False)
        monkeypatch.setattr('builtins.input', lambda _: '0')
        try:
            gt.menu_loop()
        except SystemExit:
            pass
        assert prompted == []


class TestCliUpgradeSubcommand:
    """v1.8.2: CLI `spyeyes upgrade [--yes] [--check]` 子命令。"""

    def test_parser_accepts_upgrade(self):
        """build_parser() 能解析 'upgrade' 子命令。"""
        parser = gt.build_parser()
        args = parser.parse_args(['upgrade'])
        assert args.command == 'upgrade'
        assert args.yes is False
        assert args.check is False

    def test_parser_accepts_yes_flag(self):
        parser = gt.build_parser()
        args = parser.parse_args(['upgrade', '--yes'])
        assert args.yes is True

    def test_parser_accepts_check_flag(self):
        parser = gt.build_parser()
        args = parser.parse_args(['upgrade', '--check'])
        assert args.check is True

    def test_run_cli_dispatches_upgrade(self, monkeypatch):
        """run_cli 收到 upgrade subcommand → 调 run_upgrade。"""
        called = []
        monkeypatch.setattr(gt, 'run_upgrade',
                            lambda yes, check_only, **kw: called.append((yes, check_only)) or 0)
        parser = gt.build_parser()
        args = parser.parse_args(['upgrade', '--yes'])
        rc = gt.run_cli(args)
        assert called == [(True, False)]
        assert rc == 0


class TestUpgradeRobustness:
    """v1.8.2 深度回归测试 — 防御已修的 critical bug + 边界 fuzz。

    覆盖:
    - Bug #1 回归: SPYEYES_NO_UPDATE_CHECK 不应抑制 user-triggered upgrade
    - Bug #2 回归: 网络失败时显示明确错误,不显示误导的"已是最新"
    - Fuzz: Y/N prompt 各种怪输入
    - 缓存损坏 / 缺失 / 半结构化场景
    """

    # ---------- Bug #1 回归: NO_UPDATE_CHECK 不应抑制 explicit user upgrade ----------

    def test_run_upgrade_bypasses_no_update_check_env_var(self, monkeypatch, capsys):
        """SPYEYES_NO_UPDATE_CHECK=1 时 run_upgrade 必须仍能查 GitHub。

        修复前 (v1.8.2 release commit): env var 静默使 spyeyes upgrade --check
        显示"已是最新",即使远程有新版本也看不到。
        修复后: refresh_update_cache_sync(force=True) 绕过 env var。
        """
        gt.set_lang('en')
        monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', '1')
        # mock 真实 fetch 返回一个新版本
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github',
                            lambda: 'v99.0.0')  # 远程有新版
        # 让 _write/_read 走真实 I/O 但用 tmp_path (conftest fixture 已 redirect)
        rc = gt.run_upgrade(check_only=True)
        out = capsys.readouterr().out
        assert rc == 0
        # 关键: 必须看到新版本而非"Already on latest"
        assert 'v99.0.0' in out
        assert 'Already on latest' not in out

    def test_get_cached_update_info_force_bypasses_env_var(self, monkeypatch):
        """get_cached_update_info(force=True) 绕过 NO_UPDATE_CHECK。"""
        monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', '1')
        # 写一个有效 cache (用真实 _write,fixture 已 redirect 到 tmp)
        gt._write_update_cache({
            'checked_at': time.time(),
            'latest': 'v99.0.0',
            'url': 'https://example.com',
        })
        # 默认 force=False → env var 抑制 → None
        assert gt.get_cached_update_info() is None
        # force=True → 绕过 env var → 返回 info
        info = gt.get_cached_update_info(force=True)
        assert info is not None
        assert info['latest'] == 'v99.0.0'

    def test_refresh_update_cache_sync_force_bypasses_env_var(self, monkeypatch):
        """refresh_update_cache_sync(force=True) 绕过 NO_UPDATE_CHECK 强制 fetch。"""
        monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', '1')
        fetched = []
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github',
                            lambda: fetched.append(1) or 'v99.0.0')
        # 默认 force=False → 不查
        ok = gt.refresh_update_cache_sync()
        assert ok is False
        assert fetched == []
        # force=True → 查
        ok = gt.refresh_update_cache_sync(force=True)
        assert ok is True
        assert fetched == [1]

    # ---------- Bug #2 回归: 网络失败显示明确错误 ----------

    def test_run_upgrade_network_failure_shows_clear_error(self, monkeypatch, capsys):
        """_fetch_latest_version_from_github 返回 None (网络断/API 错) → run_upgrade
        显示 'Could not reach GitHub Releases',不是误导的 'Already on latest'。

        修复前: refresh 函数静默写入 latest=None 到 cache → get_cached_update_info
        看到 latest=None 返回 None → run_upgrade 显示"Already on latest"(假信息)。
        修复后: refresh 返回 bool, run_upgrade 检查 fetched_ok → 显式 network_error。
        """
        gt.set_lang('en')
        # mock fetch 返回 None 模拟网络/API 错
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: None)
        rc = gt.run_upgrade(check_only=True)
        out = capsys.readouterr().out
        assert rc == 1
        assert 'Already on latest' not in out  # 不能显示假信息
        # 必须显式说网络问题
        assert 'GitHub' in out or 'Could not' in out or 'reach' in out

    def test_refresh_update_cache_sync_returns_false_on_fetch_failure(self, monkeypatch):
        """refresh 在 _fetch_latest 返回 None 时,refresh 应返回 False。"""
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: None)
        ok = gt.refresh_update_cache_sync(force=True)
        assert ok is False

    def test_refresh_update_cache_sync_returns_true_on_success(self, monkeypatch):
        """refresh 在 _fetch_latest 返回 tag 时,refresh 应返回 True。"""
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: 'v1.9.0')
        ok = gt.refresh_update_cache_sync(force=True)
        assert ok is True

    # ---------- Fuzz: Y/N prompt 各种怪输入 ----------

    def test_prompt_uppercase_Y(self, monkeypatch):
        """大写 Y 也应被识别 (实现用 .lower())。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: 'Y')
        assert gt._prompt_yes_no('?', default_yes=False) is True

    def test_prompt_uppercase_YES(self, monkeypatch):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: 'YES')
        assert gt._prompt_yes_no('?', default_yes=False) is True

    def test_prompt_mixed_case_yEs(self, monkeypatch):
        """yEs 也识别 (.lower() 应该规范化)。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: 'yEs')
        assert gt._prompt_yes_no('?', default_yes=False) is True

    def test_prompt_whitespace_y(self, monkeypatch):
        """输入 '  y  ' 应该被 strip 后识别。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: '  y  ')
        assert gt._prompt_yes_no('?', default_yes=False) is True

    def test_prompt_garbage_uses_default(self, monkeypatch):
        """输入乱七八糟字符 → 用 default_yes (因为代码现在的行为是不重问)。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: 'maybe?!@#')
        assert gt._prompt_yes_no('?', default_yes=True) is True
        # 改用 default_yes=False 验证 default 被遵守
        assert gt._prompt_yes_no('?', default_yes=False) is False

    def test_prompt_unicode_input(self, monkeypatch):
        """Unicode 输入不应崩 (会走 default 分支)。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda _: '是')
        assert gt._prompt_yes_no('?', default_yes=True) is True
        monkeypatch.setattr('builtins.input', lambda _: '否')
        assert gt._prompt_yes_no('?', default_yes=False) is False

    def test_prompt_eof_uses_default(self, monkeypatch):
        """EOFError (stdin 关闭) → default_yes,不抛出。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        def raise_eof(_):
            raise EOFError
        monkeypatch.setattr('builtins.input', raise_eof)
        assert gt._prompt_yes_no('?', default_yes=True) is True
        assert gt._prompt_yes_no('?', default_yes=False) is False

    # ---------- 缓存损坏 / 边界 ----------

    def test_cache_with_null_latest_returns_none(self, monkeypatch):
        """缓存里 latest=None (网络断时旧逻辑写入的状态) → get_cached 返回 None,不崩。"""
        gt._write_update_cache({'checked_at': time.time(), 'latest': None, 'url': None})
        info = gt.get_cached_update_info(force=True)
        assert info is None  # latest is None → 不返回 info

    def test_cache_with_non_string_latest_returns_none(self, monkeypatch):
        """缓存里 latest 是 int 等怪类型 → 不崩,返回 None。"""
        gt._write_update_cache({'checked_at': time.time(), 'latest': 12345, 'url': 'X'})
        info = gt.get_cached_update_info(force=True)
        assert info is None

    def test_cache_with_missing_url_field_uses_template(self, monkeypatch):
        """缓存缺 url 字段 → 用 template URL 兜底,不崩。"""
        gt._write_update_cache({
            'checked_at': time.time(),
            'latest': 'v99.0.0',
            # url field 缺失
        })
        info = gt.get_cached_update_info(force=True)
        assert info is not None
        assert 'v99.0.0' in info['url']  # template 拼出来的 URL 含 tag

    # ---------- 集成: NO_UPDATE_CHECK + 菜单启动 prompt ----------

    def test_menu_startup_prompt_skipped_when_no_update_check_disabled(self, monkeypatch):
        """SPYEYES_NO_UPDATE_CHECK=1 → 菜单启动不 prompt (因为 cache 空)。

        这个行为符合预期: env var 关掉自动 check, daemon 不刷 cache, 启动 prompt
        读 cache 看到空 → return。用户主动跑 spyeyes upgrade 才会被强制查。
        """
        monkeypatch.setenv('SPYEYES_NO_UPDATE_CHECK', '1')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        prompted = []
        monkeypatch.setattr(gt, '_prompt_yes_no',
                            lambda *a, **kw: prompted.append(a) or False)
        monkeypatch.setattr('builtins.input', lambda _: '0')
        try:
            gt.menu_loop()
        except SystemExit:
            pass
        assert prompted == []  # 不打扰

    # ---------- 边界: subprocess 接口 ----------

    def test_subprocess_oserror_caught(self, monkeypatch, capsys):
        """subprocess.run 抛 OSError (e.g. exec format error) → return 1, 不 crash。"""
        gt.set_lang('en')
        info = {'latest': 'v1.9.0', 'current': '1.8.2', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        def raise_oserror(*a, **kw):
            raise OSError("exec format error")
        monkeypatch.setattr('subprocess.run', raise_oserror)
        rc = gt.run_upgrade(yes=True, check_only=False)
        assert rc == 1
        assert 'failed' in capsys.readouterr().out.lower()

    def test_pipx_absolute_path_used_when_available(self, monkeypatch):
        """pipx mode + which 找到 → 用绝对路径调 subprocess (Windows robustness)。"""
        info = {'latest': 'v1.9.0', 'current': '1.8.2', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pipx')
        # 模拟 which 找到 pipx 绝对路径
        abs_pipx = '/usr/local/bin/pipx'
        monkeypatch.setattr('shutil.which', lambda c: abs_pipx if c == 'pipx' else None)
        called = []
        class Done:
            returncode = 0
        monkeypatch.setattr('subprocess.run', lambda cmd, **kw: called.append(cmd) or Done())
        # v1.8.2 fix: 升级成功后 sys.exit(0)
        with pytest.raises(SystemExit) as exc_info:
            gt.run_upgrade(yes=True, check_only=False)
        assert exc_info.value.code == 0
        # 关键: cmd[0] 必须是绝对路径,不是 'pipx' 字面
        assert called[0][0] == abs_pipx
        assert called[0][1:] == ['upgrade', 'spyeyes']


class TestUpgradeExitAfterSubprocess:
    """v1.8.2 fix (post-release deep-test 发现的 Bug #6 + #7):

    Bug #6: 菜单 [12] 升级成功后必须 sys.exit(0),不能继续 menu loop 跑旧代码。
            ('已 import 的旧 spyeyes 模块对象不会因 pip 重装而刷新')
    Bug #7: pip install 必须带 --no-input 防 prompt 卡住父进程。
    """

    def test_handle_choice_12_exits_after_successful_upgrade(self, monkeypatch):
        """菜单 [12] 升级 subprocess 成功 → sys.exit(0) 而非继续菜单。"""
        info = {'latest': 'v1.9.0', 'current': '1.8.2', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: True)  # Y
        class Done:
            returncode = 0  # subprocess 成功
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: Done())

        # 必须 sys.exit(0) — 否则 menu_loop 继续跑旧代码
        with pytest.raises(SystemExit) as exc:
            gt.handle_choice(12)
        assert exc.value.code == 0

    def test_handle_choice_12_does_not_exit_when_user_cancels(self, monkeypatch):
        """菜单 [12] 用户选 N → 不 exit,返回菜单继续。"""
        info = {'latest': 'v1.9.0', 'current': '1.8.2', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: False)  # N
        subprocess_called = []
        monkeypatch.setattr('subprocess.run',
                            lambda *a, **kw: subprocess_called.append(a) or None)

        # 不抛 SystemExit
        gt.handle_choice(12)  # 应该正常 return
        assert subprocess_called == []  # subprocess 没跑

    def test_handle_choice_12_does_not_exit_on_subprocess_failure(self, monkeypatch):
        """菜单 [12] subprocess 失败 → 不 exit (用户环境还是旧版,菜单继续合理)。"""
        info = {'latest': 'v1.9.0', 'current': '1.8.2', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: True)  # Y
        class Done:
            returncode = 1  # subprocess 失败
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: Done())

        # 失败时不 exit (用户环境没变)
        gt.handle_choice(12)  # 正常 return, 不抛 SystemExit

    def test_handle_choice_12_does_not_exit_when_already_latest(self, monkeypatch):
        """菜单 [12] 已是最新 → 不 exit,继续菜单。"""
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: None)  # 无新版

        gt.handle_choice(12)  # 应该正常 return

    def test_pip_command_includes_no_input_flag(self):
        """Bug #7 回归: pip install 必须带 --no-input 防 prompt 卡死。"""
        cmd = gt._build_upgrade_command('packaged-pip')
        assert cmd is not None
        assert '--no-input' in cmd

    def test_cli_dispatch_propagates_upgrade_exit_on_success(self, monkeypatch):
        """CLI `spyeyes upgrade --yes` 升级成功 → 整个 main 进程 exit 0。"""
        info = {'latest': 'v1.9.0', 'current': '1.8.2', 'url': 'X'}
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: info)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        class Done:
            returncode = 0
        monkeypatch.setattr('subprocess.run', lambda *a, **kw: Done())

        parser = gt.build_parser()
        args = parser.parse_args(['upgrade', '--yes'])
        with pytest.raises(SystemExit) as exc:
            gt.run_cli(args)
        assert exc.value.code == 0


class TestRefreshFailureDoesNotClobberCache:
    """v1.8.2 post-release Bug #8 回归: refresh fetch 失败不应覆盖旧 valid cache。

    场景: 用户后台 daemon 已 fetch 过, cache 里有 valid latest='v1.9.0'。
    某次 daemon 跑时网络抖动,_fetch 返回 None。修复前: refresh 写入
    {latest: None} 覆盖旧 cache → 用户失去"有新版"提示。修复后: refresh
    fetch 失败时**不写 cache**,保留旧 valid 数据。
    """

    def test_refresh_preserves_old_cache_on_fetch_failure(self, monkeypatch):
        # 准备: cache 里有 valid latest='v9.9.9'
        gt._write_update_cache({
            'checked_at': time.time(),
            'latest': 'v9.9.9',
            'url': 'https://example.com/9.9.9',
        })
        # 验证旧 cache 可读
        old = gt._read_update_cache()
        assert old is not None
        assert old['latest'] == 'v9.9.9'

        # 现在 fetch 失败 (网络断)
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: None)
        ok = gt.refresh_update_cache_sync(force=True)
        assert ok is False  # fetch 失败 → False

        # 关键: 旧 cache 必须保留,不被 None 覆盖
        preserved = gt._read_update_cache()
        assert preserved is not None
        assert preserved['latest'] == 'v9.9.9'  # 旧 latest 还在
        assert preserved['url'] == 'https://example.com/9.9.9'  # 旧 url 还在

    def test_get_cached_update_info_after_failed_refresh(self, monkeypatch):
        """refresh 失败 → get_cached_update_info 仍然返回旧 valid info。

        组合行为验证: 用户体验 = '看到有新版' 不会因 daemon 一次失败而丢失。
        """
        # 准备 valid cache
        gt._write_update_cache({
            'checked_at': time.time(),
            'latest': 'v9.9.9',
            'url': 'https://example.com',
        })

        # daemon 跑失败
        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: None)
        gt.refresh_update_cache_sync(force=True)  # 失败,但不应清空 cache

        # 用户从 menu_loop / startup notice 角度看的信息
        info = gt.get_cached_update_info(force=True)
        assert info is not None  # 仍能看到有新版
        assert info['latest'] == 'v9.9.9'

    def test_refresh_with_successful_fetch_does_update_cache(self, monkeypatch):
        """对照: fetch 成功时 refresh 必须正常写入新 cache。"""
        gt._write_update_cache({
            'checked_at': 0,
            'latest': 'v1.0.0',  # 旧
            'url': 'X',
        })

        monkeypatch.setattr(gt, '_fetch_latest_version_from_github', lambda: 'v2.0.0')
        ok = gt.refresh_update_cache_sync(force=True)
        assert ok is True

        updated = gt._read_update_cache()
        assert updated['latest'] == 'v2.0.0'  # 已更新


# ====================================================================
# 审计修复回归测试(逻辑错误 / 回退 / i18n 补漏 / 安全加固)
# ====================================================================
class TestCsvBomRegression:
    """v1.6.13 加的 UTF-8 BOM 曾在 v1.8.0 被误回退 → Excel 打开中文 CSV 乱码复发。"""

    def test_saved_csv_starts_with_utf8_bom(self, tmp_path):
        out = tmp_path / 'r.csv'
        gt._maybe_save(str(out), 'ip_8.8.8.8', {'country': '美国'})
        raw = out.read_bytes()
        assert raw.startswith(b'\xef\xbb\xbf'), 'CSV 必须带 UTF-8 BOM'
        assert '美国' in raw.decode('utf-8-sig')


class TestExtractUsernamesNonComDomains:
    """t.me / mastodon.social / threads.net 分支之前被统一追加 `\\.com/` 而永远匹配不到。"""

    @pytest.mark.parametrize('text,expected', [
        ('join https://t.me/durov_channel', 'durov_channel'),
        ('https://mastodon.social/@gargron', 'gargron'),
        ('https://www.threads.net/@zuckerberg', 'zuckerberg'),
        ('follow x.com/elonmusk', 'elonmusk'),
    ])
    def test_non_com_and_short_domains(self, text, expected):
        assert expected in gt._extract_usernames_from_text(text, set())

    def test_substring_domain_not_misread_as_x_com(self):
        """`dropbox.com/foo` 不应被子串误匹配成 `x.com/foo`。"""
        out = gt._extract_usernames_from_text('see https://dropbox.com/sharedfile', set())
        assert 'sharedfile' not in out


class TestRecursiveInvalidInput:
    """递归扫描:初始用户名非法时顶层必须有 _error(之前 exit 0 + 「扫描 0 个平台」)。"""

    def test_invalid_username_propagates_error(self):
        r = gt.recursive_track_username('a/b', max_depth=1, show_progress=False)
        assert '_error' in r
        assert r['_recursive']['levels'][0]['username'] == 'a/b'

    def test_empty_username_propagates_error(self):
        r = gt.recursive_track_username('   ', max_depth=1, show_progress=False)
        assert '_error' in r

    def test_cli_recursive_invalid_returns_1(self, capsys):
        import argparse
        args = argparse.Namespace(command='user', username='a/b', workers=5, timeout=1.0,
                                  recursive=True, depth=1, json=True, save=None,
                                  category_filter=None, quick=False, show_all=False)
        assert gt.run_cli(args) == 1


class TestNumverifyRealResponse:
    def test_http_500_reports_status_code(self):
        """requests.Response 4xx/5xx 是 falsy —— 旧代码 `if resp` 会报 'no response'。"""
        import requests
        resp = requests.Response()
        resp.status_code = 500
        with patch.object(gt, 'safe_get', return_value=resp):
            with pytest.raises(RuntimeError, match='HTTP 500'):
                gt._phone_provider_numverify('+34600320351', 'k')


class TestUsernameMarkupCharsRejected:
    @pytest.mark.parametrize('name', ['a<b', 'a>b', 'a"b'])
    def test_markup_chars_invalid(self, name):
        assert gt._is_invalid_username(name) is True


class TestUnknownCategoryNormalized:
    def test_unknown_category_mapped_to_other(self, tmp_path):
        """不在 CATEGORY_ORDER 里的类别会被计入总数却永远不显示 → 归 'other'。"""
        p = tmp_path / 'platforms.json'
        p.write_text(json.dumps([{'name': 'X', 'url': 'https://x.com/{}', 'category': 'weird'}]),
                     encoding='utf-8')
        assert gt._load_platforms_json(str(p))[0].category == 'other'


class TestUsernameJsonViewConsistency:
    def test_save_keeps_recursive_levels(self, tmp_path):
        """--save x.json 与 --json 一致:保留 _recursive,剥 _statuses。"""
        data = {'GitHub': 'https://github.com/x', '_statuses': {'GitHub': 'found'},
                '_recursive': {'levels': [{'depth': 0, 'username': 'x'}], 'total_found': 1}}
        out = tmp_path / 'r.json'
        gt._maybe_save(str(out), 'username_x', data)
        loaded = json.loads(out.read_text(encoding='utf-8'))
        assert '_recursive' in loaded and '_statuses' not in loaded
        assert loaded == gt._username_json_view(data)


class TestSitemapSsrfGuard:
    """robots.txt / sitemap index 里的地址是目标站可控输入,不能把爬虫引到站外。"""

    def test_off_domain_sitemap_not_fetched(self):
        with patch.object(gt, 'safe_get') as mock_get:
            out = gt._fetch_sitemap_urls('http://169.254.169.254/latest/sitemap.xml', 'example.com')
        assert out == set()
        assert mock_get.call_count == 0

    def test_off_domain_nested_sitemap_not_fetched(self):
        index = MagicMock(status_code=200, text=(
            '<sitemapindex><loc>https://evil.com/s.xml</loc>'
            '<loc>https://example.com/page</loc></sitemapindex>'))
        with patch.object(gt, 'safe_get', return_value=index) as mock_get:
            out = gt._fetch_sitemap_urls('https://example.com/sitemap.xml', 'example.com')
        assert out == {'https://example.com/page'}
        assert mock_get.call_count == 1  # 嵌套的 evil.com/s.xml 没被请求

    @pytest.mark.parametrize('url,ok', [
        ('https://example.com:443/x', True),           # 带端口不再误判为站外
        ('https://a.example.com/x', True),
        ('https://example.com@evil.com/x', False),     # userinfo 绕过
        ('https://notexample.com/x', False),
        ('mailto:a@example.com', False),
    ])
    def test_url_in_domain(self, url, ok):
        assert gt._url_in_domain(url, 'example.com') is ok


class TestCrawlerScope:
    def test_off_domain_links_never_fetched_and_each_url_once(self, monkeypatch):
        fetched: list = []
        body = (b'<a href="/team">t</a><a href="/team">t</a>'
                b'<a href="https://evil.com/x">e</a><a href="mailto:ceo@example.com">m</a>')

        def fake_get(url, **kw):
            fetched.append(url)
            r = MagicMock(status_code=200, headers={'Content-Type': 'text/html'})
            r.raw.read.side_effect = [body, b'']
            return r
        monkeypatch.setattr(gt, '_fetch_robots_txt', lambda scheme, host: (set(), []))
        monkeypatch.setattr(gt, '_fetch_sitemap_urls', lambda *a, **kw: set())
        monkeypatch.setattr(gt.time, 'sleep', lambda s: None)
        monkeypatch.setattr(gt, 'safe_get', fake_get)
        r = gt._crawl_domain_for_emails('example.com', max_pages=50, max_depth=2,
                                        show_progress=False)
        assert 'ceo@example.com' in r['emails']
        assert not any('evil.com' in u for u in fetched)
        assert len(fetched) == len(set(fetched)), '同一 URL 只应抓取一次'


class TestMaxPagesBudget:
    def test_cli_accepts_500_and_rejects_over_limit(self):
        args = gt.build_parser().parse_args(['domain-emails', 'example.com', '--max-pages', '500'])
        assert args.max_pages == 500
        with pytest.raises(SystemExit):
            gt.build_parser().parse_args(['domain-emails', 'example.com', '--max-pages',
                                          str(gt.DOMAIN_EMAIL_MAX_PAGES_LIMIT + 1)])

    def test_single_target_gets_full_budget(self, monkeypatch):
        """之前固定 min(100, …) 上限,单 target 时 200 / 500 全被压成 100 页。"""
        for n in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, n, lambda d: set())
        seen: dict = {}

        def fake_crawl(target, **kw):
            seen[target] = kw['max_pages']
            return {'emails': set(), 'page_map': {}, 'pages_crawled': 0,
                    'sitemap_found': False, 'robots_disallows': 0}
        monkeypatch.setattr(gt, '_crawl_domain_for_emails', fake_crawl)
        gt.enumerate_domain_emails('example.com', include_subdomains=False,
                                   max_pages=500, show_progress=False)
        assert seen == {'example.com': 500}


class TestBatchExitCodes:
    def _batch_args(self, wl, **kw):
        import argparse
        base = dict(command='subdomain', domain=None, batch_file=str(wl), batch_save_dir=None,
                    no_probe=True, workers=30, timeout=4.0, alive_only=False, bruteforce=False,
                    no_js_extract=True, json=False, save=None)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_subdomain_batch_any_failure_returns_1(self, monkeypatch, tmp_path):
        wl = tmp_path / 'd.txt'
        wl.write_text('good.com\nbad..com\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda d, **kw: (
            {'_error': 'invalid'} if d == 'bad..com'
            else {'domain': d, 'subdomains': [], '_stats': {'total': 0, 'alive': 0}}))
        assert gt.run_cli(self._batch_args(wl)) == 1

    def test_batch_save_without_dir_warns(self, monkeypatch, tmp_path, capsys):
        gt.set_lang('en')
        wl = tmp_path / 'd.txt'
        wl.write_text('a.com\n', encoding='utf-8')
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda d, **kw: {
            'domain': d, 'subdomains': [], '_stats': {'total': 0, 'alive': 0}})
        rc = gt.run_cli(self._batch_args(wl, save='r.pdf'))
        assert rc == 0
        assert '--batch-save-dir' in capsys.readouterr().err

    def test_whois_batch_any_failure_returns_1(self, monkeypatch):
        import argparse
        monkeypatch.setattr(gt, '_batch_lookup', lambda fn, items, max_workers=10: {
            'a.com': {'domain': 'a.com'}, 'b.com': {'_error': 'timeout'}})
        args = argparse.Namespace(command='whois', domains=['a.com', 'b.com'], json=True, save=None)
        assert gt.run_cli(args) == 1


class TestUpgradeFlowFixes:
    def test_upgrade_accepts_common_flags(self):
        args = gt.build_parser().parse_args(['upgrade', '--check', '--lang', 'en', '--no-color'])
        assert args.command == 'upgrade' and args.lang == 'en' and args.check is True

    def test_main_upgrade_skips_notice_and_background_refresh(self, monkeypatch):
        called = []
        monkeypatch.setattr(gt, '_maybe_show_update_notice', lambda *a, **kw: called.append(1))
        monkeypatch.setattr(gt, 'run_upgrade', lambda yes, check_only, **kw: 0)
        monkeypatch.setattr(sys, 'argv', ['spyeyes', 'upgrade', '--check'])
        assert gt.main() == 0
        assert called == []

    def test_startup_prompt_yes_without_upgrade_stays_in_menu(self, monkeypatch):
        """选 Y 但没升成(源码安装 / 网络错)→ 不再 sys.exit 踢出菜单,而是暂停后继续。"""
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: {
            'latest': 'v9.0.0', 'current': '1.0.0', 'url': 'X'})
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: True)
        runs = []
        monkeypatch.setattr(gt, 'run_upgrade', lambda yes=False, check_only=False: runs.append(yes) or 0)
        paused = []
        monkeypatch.setattr('builtins.input', lambda prompt='': paused.append(prompt) or '')
        gt._menu_startup_upgrade_prompt()  # 不应抛 SystemExit
        assert runs == [True]
        assert len(paused) == 1

    def test_pip_upgrade_pinned_to_release_tag(self):
        cmd = gt._build_upgrade_command('packaged-pip', 'v1.9.0')
        assert cmd[-1] == 'git+https://github.com/Akxan/SpyEyes.git@v1.9.0'

    @pytest.mark.parametrize('bad', ['main; rm -rf /', '--index-url=evil', '', None])
    def test_invalid_tag_falls_back_to_unpinned(self, bad):
        cmd = gt._build_upgrade_command('packaged-pip', bad)
        assert cmd[-1] == 'git+https://github.com/Akxan/SpyEyes.git'

    def test_update_cache_write_is_atomic(self, tmp_path):
        gt._write_update_cache({'checked_at': 1.0, 'latest': 'v1.0.0'})
        cache_dir = os.path.dirname(gt.UPDATE_CACHE_FILE)
        assert [f for f in os.listdir(cache_dir) if f.endswith('.tmp')] == []
        assert gt._read_update_cache()['latest'] == 'v1.0.0'


class TestNoColorEnv:
    """https://no-color.org/ —— 在"本该有颜色"的 TTY 环境下,NO_COLOR 仍要关掉颜色。"""

    @pytest.fixture
    def fake_tty(self, monkeypatch):
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setenv('TERM', 'xterm-256color')
        monkeypatch.setenv('WT_SESSION', '1')  # Windows 分支需要

    def test_tty_has_color_by_default(self, fake_tty):
        assert gt._supports_color() is True

    def test_no_color_disables(self, fake_tty, monkeypatch):
        monkeypatch.setenv('NO_COLOR', '1')
        assert gt._supports_color() is False


class TestFlattenValue:
    def test_nested_values_not_dropped(self):
        v = {'domain': 'gmail.com',
             'records': [{'preference': 5, 'exchange': 'mx1.gmail.com'}]}
        s = gt._flatten_value(v)
        assert 'mx1.gmail.com' in s and 'preference=5' in s

    def test_batch_mx_markdown_keeps_records(self):
        data = {'a.com': {'domain': 'a.com', 'records': [{'preference': 10, 'exchange': 'mx.a.com'}]},
                'b.com': {'_error': 'no MX'}}
        md = gt._to_markdown('mx_a.com_b.com', data)
        assert 'mx.a.com' in md and 'no MX' in md


class TestReportI18nAndEscaping:
    def test_source_breakdown_error_tag_localized(self):
        data = {'sources': {'crtsh': 3}, '_stats': {'errors': {'otx': True}}}
        gt.set_lang('en')
        en = gt._format_source_breakdown(data)
        gt.set_lang('zh')
        zh = gt._format_source_breakdown(data)
        assert '(error)' in en and '错误' not in en
        assert '(错误)' in zh

    def test_html_title_escaped_once(self):
        html = gt._to_html('investigate_x', {'target': 'a&b', 'tasks': {}, 'pivots': {},
                                             '_stats': {}})
        assert 'a&amp;b' in html and '&amp;amp;' not in html

    def test_xmind_domain_emails_summary_follows_lang(self, tmp_path):
        import zipfile
        gt.set_lang('en')
        out = tmp_path / 'r.xmind'
        data = {'domain': 'example.com', 'emails': [],
                '_stats': {'total': 0, 'pages_crawled': 3, 'sitemap_found': False}}
        assert gt._to_xmind('domain-emails_example.com', data, str(out)) is None
        content = zipfile.ZipFile(str(out)).read('content.xml').decode('utf-8')
        assert '共' not in content and 'emails found' in content

    def test_en_zh_translation_parity(self):
        assert set(gt.TRANSLATIONS['en']) == set(gt.TRANSLATIONS['zh'])


class TestInvestigateGraphReport:
    def test_graph_html_renders_investigate_dag(self):
        data = {
            'target': 'example.com', 'tasks': {},
            'pivots': {'ips': {}, 'users': {'john@example.com': {
                'local_part': 'john', 'result': {'GitHub': 'https://github.com/john'}}}},
            'graph': {
                'nodes': [{'id': 'example.com', 'type': 'domain', 'label': 'example.com'},
                          {'id': 'www.example.com', 'type': 'subdomain', 'label': 'www.example.com'},
                          {'id': 'john@example.com', 'type': 'email', 'label': 'john@example.com'},
                          {'id': 'platform:GitHub:john@example.com', 'type': 'platform',
                           'label': 'GitHub / john'}],
                'edges': [{'src': 'example.com', 'dst': 'www.example.com', 'kind': 'subdomain'},
                          {'src': 'example.com', 'dst': 'john@example.com', 'kind': 'email'},
                          {'src': 'john@example.com', 'dst': 'platform:GitHub:john@example.com',
                           'kind': 'username_hit'},
                          {'src': 'dangling', 'dst': 'example.com', 'kind': 'x'}],
            },
        }
        html = gt._to_graph_html('investigate_example.com', data)
        assert 'mailto:john@example.com' in html
        assert 'https://github.com/john' in html
        assert 'https://www.example.com/' in html
        assert 'dangling' not in html    # 悬空边被过滤


class TestConftestEnvIsolation:
    def test_behavior_env_vars_cleared(self):
        """开发者 ~/.spyeyes/env 里的 SPYEYES_NO_HISTORY 等不应泄漏进测试。"""
        for var in ('SPYEYES_NO_HISTORY', 'SPYEYES_BRUTEFORCE', 'SPYEYES_DNS_WORDLIST'):
            assert var not in os.environ


class TestEmailSourceGroup:
    """模式邮箱一旦被任一被动源佐证,就不应再归进「未验证的猜测」。"""

    @pytest.mark.parametrize('sources,group', [
        (['pattern'], 'pattern'),
        (['pattern', 'bing'], 'passive'),       # 之前误判为 pattern
        (['pattern', 'github'], 'passive'),
        (['pattern', 'crawl'], 'crawl'),
        (['wayback'], 'passive'),
        ([], 'passive'),
    ])
    def test_grouping(self, sources, group):
        assert gt._email_source_group(sources) == group

    def test_graph_marks_guessed_emails_as_guesses(self):
        data = {'domain': 'example.com', 'emails': [
            {'address': 'guess@example.com', 'sources': ['pattern']},
            {'address': 'real@example.com', 'sources': ['pattern', 'bing']}]}
        kinds = {n['name']: n['kind'] for n in gt._graph_data('domain-emails_example.com', data)[0]}
        assert (kinds['guess@example.com'], kinds['real@example.com']) == ('guess', 'email')


class TestUpgradePep668:
    """Homebrew / 系统 Python 是 PEP 668「外部管理环境」:pip 拒绝安装,一键升级必须
    显式带 --break-system-packages(v1.8.2 用户实际踩坑:externally-managed-environment)。"""

    INFO = {'latest': 'v9.0.0', 'current': '1.0.0', 'url': 'X'}

    @pytest.fixture
    def pep668(self, monkeypatch):
        gt.set_lang('en')
        monkeypatch.setattr(gt, 'refresh_update_cache_sync', lambda *a, **kw: True)
        monkeypatch.setattr(gt, '_get_cached_update_info', lambda *a, **kw: self.INFO)
        monkeypatch.setattr(gt, '_detect_install_mode', lambda: 'packaged-pip')
        monkeypatch.setattr(gt, '_is_externally_managed', lambda: True)
        monkeypatch.setattr(gt, '_is_user_site_install', lambda: False)
        calls: list = []

        class Done:
            returncode = 0
        monkeypatch.setattr('subprocess.run', lambda cmd, **kw: calls.append(cmd) or Done())
        return calls

    def test_marker_detection(self, tmp_path):
        assert gt._externally_managed_at(str(tmp_path), in_venv=False) is False
        (tmp_path / 'EXTERNALLY-MANAGED').write_text('[externally-managed]\n')
        assert gt._externally_managed_at(str(tmp_path), in_venv=False) is True
        assert gt._externally_managed_at(str(tmp_path), in_venv=True) is False  # venv 里永远可装
        assert gt._externally_managed_at(None, in_venv=False) is False

    def test_command_flags(self):
        cmd = gt._build_upgrade_command('packaged-pip', 'v9.0.0', break_system=True, user=True)
        assert '--break-system-packages' in cmd and '--user' in cmd
        assert cmd[-1] == 'git+https://github.com/Akxan/SpyEyes.git@v9.0.0'
        plain = gt._build_upgrade_command('packaged-pip', 'v9.0.0')
        assert '--break-system-packages' not in plain and '--user' not in plain

    def test_non_tty_without_flag_refuses_and_suggests_pipx(self, pep668, monkeypatch, capsys):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        assert gt.run_upgrade(yes=True) == 2
        assert pep668 == []
        out = capsys.readouterr().out
        assert 'pipx install' in out and '--break-system-packages' in out

    def test_tty_declined_runs_nothing(self, pep668, monkeypatch):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda *a, **kw: False)
        assert gt.run_upgrade(yes=True) == 0  # 菜单启动路径 yes=True 也必须单独确认
        assert pep668 == []

    def test_tty_accepted_adds_flag_and_asks_only_once(self, pep668, monkeypatch):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        asked: list = []
        monkeypatch.setattr(gt, '_prompt_yes_no', lambda q, **kw: asked.append(q) or True)
        with pytest.raises(SystemExit) as exc:
            gt.run_upgrade(yes=False)
        assert exc.value.code == 0
        assert len(asked) == 1, '同意 PEP 668 后不应再追问通用的 [Y/n]'
        assert '--break-system-packages' in pep668[0]

    def test_cli_flag_allows_non_tty(self, pep668, monkeypatch):
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        args = gt.build_parser().parse_args(['upgrade', '--yes', '--break-system-packages'])
        assert args.break_system_packages is True
        with pytest.raises(SystemExit):
            gt.run_cli(args)
        assert '--break-system-packages' in pep668[0]

    def test_regular_env_has_no_flag(self, pep668, monkeypatch):
        monkeypatch.setattr(gt, '_is_externally_managed', lambda: False)
        with pytest.raises(SystemExit):
            gt.run_upgrade(yes=True)
        assert '--break-system-packages' not in pep668[0]

    def test_user_site_install_detected(self, monkeypatch, tmp_path):
        user_site = tmp_path / 'user-site'
        pkg = user_site / 'spyeyes'
        pkg.mkdir(parents=True)
        monkeypatch.setattr(gt.site, 'getusersitepackages', lambda: str(user_site))
        monkeypatch.setattr(gt, '__file__', str(pkg / '__init__.py'))
        assert gt._is_user_site_install() is True
        monkeypatch.setattr(gt, '__file__', str(tmp_path / 'elsewhere' / '__init__.py'))
        assert gt._is_user_site_install() is False


class TestColorThemes:
    """默认配色不刺眼:正文用终端前景色、点缀色为普通亮度;classic 保留旧版亮绿。"""

    def test_default_palette_is_calm(self):
        pal = gt._THEMES['default']
        assert pal['Gr'] == '\033[0m', '正文应使用终端自己的前景色'
        for attr, code in pal.items():
            assert code.startswith('\033[0'), f'{attr} 必须先复位,防止加粗串色: {code!r}'
            assert not any(f'1;3{n}m' in code for n in range(8)), f'{attr} 不应使用加粗高亮色'
        assert '30m' not in pal['Bl'], '提示文字不能用黑色(深色背景下看不见)'

    def test_classic_keeps_old_green(self):
        assert gt._THEMES['classic']['Gr'] == '\033[1;32m'

    @pytest.mark.parametrize('value,expected', [
        ('', 'default'), ('classic', 'classic'), (' CLASSIC ', 'classic'), ('neon', 'default'),
    ])
    def test_theme_name_from_env(self, monkeypatch, value, expected):
        monkeypatch.setenv('SPYEYES_THEME', value)
        assert gt._theme_name() == expected

    def test_apply_theme(self, monkeypatch):
        monkeypatch.setattr(gt.Color, 'enabled', True)
        gt.Color.apply_theme('classic')
        assert gt.Color.Gr == '\033[1;32m'
        gt.Color.apply_theme('default')
        assert gt.Color.Gr == '\033[0m' and gt.Color.Brand == gt._THEMES['default']['Brand']
        monkeypatch.setattr(gt.Color, 'enabled', False)
        gt.Color.apply_theme('default')
        assert all(getattr(gt.Color, a) == '' for a in gt._COLOR_ATTRS), '不支持颜色时全部为空'

    def test_banner_uses_brand_color(self, monkeypatch, capsys):
        monkeypatch.setattr(gt.Color, 'Brand', '<BRAND>')
        gt.print_banner()
        assert capsys.readouterr().err.lstrip().startswith('<BRAND>')


class TestLazyHeavyImports:
    """重型依赖(phonenumbers 归属地/运营商数据表 ~120 ms、reportlab ~40 ms)推迟到真正用到时才导入,
    `import spyeyes` 不该加载它们 —— 否则 ip / whois / --version 等每条命令都白付启动开销。"""

    def test_import_does_not_load_heavy_modules(self, tmp_path):
        import subprocess
        heavy = ('reportlab', 'phonenumbers.geocoder', 'phonenumbers.carrier', 'phonenumbers.timezone')
        code = f"import sys, spyeyes; print(sorted(m for m in {heavy!r} if m in sys.modules))"
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        # HOME 指向临时目录:导入时 _load_env_file 不去读开发者真实的 ~/.spyeyes/env
        env = {**os.environ, 'HOME': str(tmp_path), 'USERPROFILE': str(tmp_path)}
        proc = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True,
                              timeout=30, cwd=repo_root, env=env)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == '[]'

    def test_broken_reportlab_install_degrades_gracefully(self, tmp_path, monkeypatch):
        """find_spec 找得到、但 reportlab 装坏了(导入失败)→ 返回"需要 reportlab"的友好错误,不生成文件。"""
        import builtins
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name.startswith('reportlab'):
                raise ImportError('broken reportlab')
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(gt, 'HAS_REPORTLAB', True)
        monkeypatch.setattr(gt, '_rl_paragraph', None)  # 视为尚未加载
        monkeypatch.setattr(builtins, '__import__', fake_import)
        out = tmp_path / 'r.pdf'
        assert gt._to_pdf('ip_x', {'a': 1}, str(out)) == gt.t('err.no_pdf', cmd=gt._pdf_install_command())
        assert not out.exists()


# ------------------------------------------------------------------
# 体检发现的 5 个 bug 的回归测试
# ------------------------------------------------------------------
class TestRobotsOnlyObeysWildcardGroup:
    """回归:robots.txt 里针对别家爬虫的 `Disallow: /` 曾被当成对所有人生效,
    结果整站一页都不爬,而且没有任何提示。"""

    def _robots(self, text):
        with patch.object(gt, 'safe_get', return_value=MagicMock(status_code=200, text=text)):
            return gt._fetch_robots_txt('https', 'example.com')[1]

    def test_rule_for_another_bot_is_ignored(self):
        assert self._robots('User-agent: GPTBot\nDisallow: /\n') == []

    def test_only_wildcard_group_rules_are_kept(self):
        text = 'User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nDisallow: /private\nAllow: /\n'
        assert self._robots(text) == ['/private']

    def test_agents_sharing_one_group(self):
        assert self._robots('User-agent: GPTBot\nUser-agent: *\nDisallow: /x\n') == ['/x']

    def test_group_ends_when_next_user_agent_follows_rules(self):
        text = 'User-agent: *\nDisallow: /a\nUser-agent: Bingbot\nDisallow: /b\n'
        assert self._robots(text) == ['/a']

    def test_rules_before_any_user_agent_apply_to_everyone(self):
        assert self._robots('Disallow: /admin\n') == ['/admin']

    def test_inline_comments_are_stripped(self):
        assert self._robots('User-agent: *   # everyone\nDisallow: /a  # note\n') == ['/a']

    def _crawl(self, monkeypatch, robots_text):
        monkeypatch.setattr(gt, 'DOMAIN_EMAIL_RATE_LIMIT_MS', 0)

        def fake_get(url, **kw):
            if url.endswith('/robots.txt'):
                return MagicMock(status_code=200, text=robots_text)
            if 'sitemap' in url:
                return MagicMock(status_code=404)
            return _real_response(200, b'<a href="mailto:bob@example.com">mail</a>',
                                  {'Content-Type': 'text/html'})

        with patch.object(gt, 'safe_get', side_effect=fake_get):
            return gt._crawl_domain_for_emails('example.com', max_pages=3, show_progress=False)

    def test_site_blocking_only_ai_bots_is_still_crawled(self, monkeypatch):
        result = self._crawl(monkeypatch, 'User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n')
        assert result['pages_crawled'] == 3
        assert result['emails'] == {'bob@example.com'}
        assert result['robots_skipped'] == 0

    def test_site_blocking_everyone_is_reported_not_silent(self, monkeypatch, capsys):
        result = self._crawl(monkeypatch, 'User-agent: *\nDisallow: /\n')
        assert result['pages_crawled'] == 0
        assert result['robots_skipped'] > 0
        gt.print_domain_emails({'domain': 'example.com', 'emails': [],
                                '_stats': {'total': 0, 'pages_crawled': 0,
                                           'robots_skipped': result['robots_skipped']}})
        assert 'robots.txt' in capsys.readouterr().out


class TestHackertargetKeepsHostsContainingErrorWords:
    """回归:对整段响应搜 'error' / 'exceeded' 子串 —— 只要有一个主机名带这些字样,
    整个数据源的结果就全被丢弃。"""

    def _src(self, text):
        with patch.object(gt, 'safe_get', return_value=MagicMock(status_code=200, text=text)):
            return gt._src_hackertarget('example.com')

    def test_hostnames_with_error_words_do_not_void_the_source(self):
        text = ('www.example.com,1.1.1.1\nerrors.example.com,1.1.1.2\n'
                'exceeded.example.com,1.1.1.3\nratelimit.example.com,1.1.1.4\n')
        assert self._src(text) == {'www.example.com', 'errors.example.com',
                                   'exceeded.example.com', 'ratelimit.example.com'}

    @pytest.mark.parametrize('text', [
        'API count exceeded - Increase Quota with Membership',
        'error check your search parameter',
        'error, invalid host',
    ])
    def test_error_messages_still_yield_nothing(self, text):
        assert self._src(text) == set()


class TestPermuteScanJsonIsCleanJson:
    """回归:`permute --scan --json` 把说明文字也打到标准输出,`| jq` 直接报错。"""

    def test_stdout_parses_as_json(self, monkeypatch, capsys):
        seen_kwargs = []

        def fake_track(name, **kw):
            seen_kwargs.append(kw)
            return {'GitHub': f'https://github.com/{name}', '_statuses': {'GitHub': 'found'}}

        monkeypatch.setattr(gt, 'track_username', fake_track)
        args = gt.build_parser().parse_args(['permute', 'John Doe', '--scan', '--json'])
        assert gt.run_cli(args) == 0
        data = json.loads(capsys.readouterr().out)
        assert data['johndoe'] == {'GitHub': 'https://github.com/johndoe'}
        assert all(kw['show_progress'] is False for kw in seen_kwargs)

    @pytest.mark.parametrize('options, expected', [([], 10), (['--limit', '3'], 3), (['--limit', '200'], 34)])
    def test_only_the_most_likely_names_are_scanned(self, monkeypatch, capsys, options, expected):
        """回归:三个词的名字有 123 个变形,以前全部扫一遍(8 万多次请求,二十多分钟)。"""
        scanned = []
        monkeypatch.setattr(gt, 'track_username', lambda name, **kw: scanned.append(name) or {'GitHub': None})
        gt.run_cli(gt.build_parser().parse_args(['permute', 'John Doe', '--scan', *options]))
        assert scanned == gt.permute_username('John Doe')[:expected]
        assert (f'先扫描最可能的 {expected} 个' in capsys.readouterr().out) == (expected < 34)

    def test_summary_lists_every_variation(self, monkeypatch, capsys):
        scans = {'johndoe': {'GitHub': 'https://github.com/johndoe'}, 'john.doe': {'GitHub': None},
                 'john_doe': {'_error': '扫描失败'}}
        monkeypatch.setattr(gt, 'permute_username', lambda *a, **kw: list(scans))
        monkeypatch.setattr(gt, 'track_username', lambda name, **kw: scans[name])
        gt.run_cli(gt.build_parser().parse_args(['permute', 'John Doe', '--scan']))
        lines = capsys.readouterr().out.splitlines()
        start = lines.index(' 各个变形的命中数')
        assert lines[start + 1:start + 4] == ['  johndoe      1', '  john.doe     0', '  john_doe     0  扫描失败']

    def test_human_output_still_shows_headings(self, monkeypatch, capsys):
        monkeypatch.setattr(gt, 'track_username',
                            lambda name, **kw: {'GitHub': None, '_statuses': {'GitHub': 'not_found'}})
        args = gt.build_parser().parse_args(['permute', 'John Doe', '--scan'])
        gt.run_cli(args)
        assert '━━━ johndoe ━━━' in capsys.readouterr().out


class TestDomainEmailPageBudget:
    """回归:抓取目标数不设上限,又给每个目标保底 10 页 —— 60 个活跃子域 + --max-pages 200
    实际上限变成 610 页,「总页数预算」形同虚设。"""

    def _run(self, monkeypatch, n_subdomains, max_pages, **kw):
        for name in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, name, lambda d: set())
        monkeypatch.setattr(gt, 'HAS_DNS', True)
        monkeypatch.setattr(gt, 'enumerate_subdomains', lambda d, **kw: {'subdomains': [
            {'host': f's{i:02d}.example.com', 'alive': True, 'http_status': 200}
            for i in range(n_subdomains)]})
        seen: dict = {}

        def fake_crawl(target, *, max_pages, page_limit, **kw):
            used = 0
            while used < min(max_pages, page_limit(used)):      # 与真实爬虫一样,每爬一页问一次预算
                used += 1
            seen[target] = used
            return {'emails': set(), 'page_map': {}, 'pages_crawled': used,
                    'sitemap_found': False, 'robots_disallows': 0}

        monkeypatch.setattr(gt, '_crawl_domain_for_emails', fake_crawl)
        out = gt.enumerate_domain_emails('example.com', max_pages=max_pages, show_progress=False, **kw)
        return seen, out['_stats']

    def test_main_site_gets_half_and_the_total_never_exceeds_the_budget(self, monkeypatch):
        """回归:预算在 20 个目标之间平分,主站只有 10 页 —— 邮箱大多就写在主站上。"""
        seen, stats = self._run(monkeypatch, n_subdomains=60, max_pages=200)
        assert seen == {'example.com': 100, **{f's{i:02d}.example.com': 10 for i in range(10)}}
        assert stats['targets_skipped'] == 50
        assert stats['pages_crawled'] == 200

    def test_few_subdomains_share_the_other_half(self, monkeypatch):
        seen, stats = self._run(monkeypatch, n_subdomains=3, max_pages=200)
        assert seen == {'example.com': 101, 's00.example.com': 33, 's01.example.com': 33, 's02.example.com': 33}
        assert stats['targets_skipped'] == 0

    def test_main_site_gets_everything_when_there_are_no_subdomains(self, monkeypatch):
        assert self._run(monkeypatch, n_subdomains=0, max_pages=200)[0] == {'example.com': 200}
        assert self._run(monkeypatch, n_subdomains=5, max_pages=200, include_subdomains=False)[0] == {'example.com': 200}

    def test_tiny_budget_goes_to_the_main_domain(self, monkeypatch):
        seen, _ = self._run(monkeypatch, n_subdomains=5, max_pages=5)
        assert seen == {'example.com': 5}

    def test_failed_subdomain_search_does_not_stop_the_main_site(self, monkeypatch):
        def boom(d, **kw):
            raise RuntimeError('dns down')
        for name in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, name, lambda d: set())
        monkeypatch.setattr(gt, 'HAS_DNS', True)
        monkeypatch.setattr(gt, 'enumerate_subdomains', boom)
        monkeypatch.setattr(gt, '_crawl_domain_for_emails', lambda target, *, max_pages, page_limit, **kw: {
            'emails': {'a@example.com'}, 'pages_crawled': page_limit(150)})
        out = gt.enumerate_domain_emails('example.com', max_pages=200, show_progress=False)
        assert [e['address'] for e in out['emails']] == ['a@example.com'] and out['_stats']['pages_crawled'] == 200

    def test_which_subdomains_are_worth_crawling(self):
        def sub(host, status=200, **kw):
            return {'host': host, 'alive': True, 'http_status': status, 'a': ['192.0.2.1'], **kw}
        subs = [sub('api.example.com'), sub('blog.example.com'), sub('www.example.com'), sub('example.com'),
                sub('de.blog.example.com'), sub('support.example.com'), sub('secret.example.com', 403),
                sub('mail-only.example.com', None), sub('shop.example.com', title='Hi'), sub('store.example.com', title='Hi'),
                sub('apiary.example.com')]
        assert gt._rank_crawl_targets(subs, 'example.com') == [
            'support.example.com', 'apiary.example.com', 'blog.example.com', 'shop.example.com', 'de.blog.example.com',
            'api.example.com']

    def test_failed_sources_are_reported_in_stats(self, monkeypatch):
        """顺带:记录了出错的数据源,却没写进返回结果(文档字符串里一直写着有)。"""
        def boom(domain):
            raise RuntimeError('source down')

        for name in gt.DOMAIN_EMAIL_SOURCES:
            monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, name, lambda d: set())
        monkeypatch.setitem(gt.DOMAIN_EMAIL_SOURCES, 'crtsh', boom)
        out = gt.enumerate_domain_emails('example.com', crawl=False, show_progress=False)
        assert out['_stats']['errors'] == {'crtsh': 'RuntimeError'}


class TestPdfAngleBracketsInUserText:
    """回归:PDF 模板把内联标签和用户文本拼在一起,用户文本里的 `<b>x` 被当成没闭合的标签,
    reportlab 解析失败,整份 PDF 生成不出来。"""

    def test_user_text_is_escaped_while_template_tags_survive(self):
        html = gt._pdf_inline_html(f"<b>E:</b> {gt._pdf_esc('<b>x & y')}")
        # 模板自己的 <b> 变成粗体字体,用户文本里的 <b> 只是文字
        assert html == ('<font name="Helvetica-Bold">E:</font>'
                        '<font name="Helvetica"> &lt;b&gt;x &amp; y</font>')
        assert gt._PDF_LT not in html and gt._PDF_GT not in html

    @pytest.mark.skipif(not gt.HAS_REPORTLAB, reason="reportlab not installed")
    @pytest.mark.parametrize('prefix, data', [
        ('ip_1.2.3.4', {'_error': 'Invalid IP address: <b>x & y'}),
        ('phone_<font size=99>', {'_error': 'bad'}),
        ('username_alice', {'_error': 'upstream said </para> <unknown tag'}),
    ])
    def test_pdf_is_generated(self, tmp_path, prefix, data):
        out = tmp_path / 'r.pdf'
        assert gt._to_pdf(prefix, data, str(out)) is None
        assert out.read_bytes().startswith(b'%PDF')


class TestShippedPlatformData:
    """发布的 platforms.json 的回归检查(对应构建脚本里修掉的几类问题)。"""

    @pytest.fixture
    def ext(self):
        return gt._load_platforms_json(gt._PLATFORMS_JSON)

    def test_forum_software_fingerprint_is_not_used_as_evidence(self, ext):
        """`XenForo`、`content="Discourse"` 每个页面都有,拿来当「账号存在」的证据就谁都算命中。"""
        fingerprints = {b'xenforo', b'content="discourse"', b'phpbb', b'vbulletin'}
        assert [p.name for p in ext if fingerprints & set(p.must_contain)] == []

    def test_most_entries_were_verified_with_real_accounts(self):
        """没能实测的(被拦截、本机连不上)只能占少数,而且不许用来断言「没有这个用户」。"""
        with open(gt._PLATFORMS_JSON, encoding='utf-8') as f:
            raw = json.load(f)
        unverified = [i['name'] for i in raw if i.get('unverified')]
        assert 0 < len(unverified) < 0.3 * len(raw)
        loaded = {p.name: p for p in gt._load_platforms_json(gt._PLATFORMS_JSON)}
        assert all(loaded[n].hit_only for n in unverified if n in loaded)

    def test_links_open_a_page_not_an_api(self, ext):
        """结果里的链接是给人点开看的。"""
        import re
        api = re.compile(r'//[^/]*\bapi\.|/api/|/graphql|\.json$')
        assert [p.url for p in ext if api.search(p.url)] == []

    def test_bare_co_domains_are_not_spanish(self, ext):
        import urllib.parse
        wrong = [p.name for p in ext if p.category == 'spanish'
                 and (urllib.parse.urlsplit(p.url.replace('{}', 'u')).hostname or '').endswith('.co')]
        assert wrong == []
        assert next(p for p in gt.PLATFORMS if 'huggingface.co' in p.url).category == 'code'

    def test_rutracker_url_has_no_leftover_placeholder(self, ext):
        assert next(p for p in ext if p.name == 'Rutracker').url == \
            'https://rutracker.org/forum/profile.php?mode=viewprofile&u={}'

    @pytest.mark.parametrize('lang', ['zh', 'en'])
    def test_counts_shown_in_menu_match_the_data(self, lang):
        """扫描模式菜单和 --quick 帮助里写着平台数量。数据变了这些数字要跟着变 ——
        分类修正后它们曾经停在旧值。"""
        import re
        from collections import Counter
        gt.set_lang(lang)
        platforms = gt.PLATFORMS
        by_cat = Counter(p.category for p in platforms)

        def shown(key):
            return int(re.search(r'\d{2,5}', gt.t(key)).group())

        assert shown('mode.full') == len(platforms)
        assert shown('mode.quick') == len(gt._popular_platforms()) == gt.QUICK_PLATFORM_COUNT
        assert shown('mode.cn_es') == by_cat['chinese'] + by_cat['spanish']
        assert shown('mode.code') == by_cat['code']
        help_text = gt.build_parser().format_help() + ''.join(
            a.format_help() for a in gt.build_parser()._subparsers._group_actions[0].choices.values())
        assert f'{gt.QUICK_PLATFORM_COUNT} best-known platforms (of {len(platforms)})' in ' '.join(help_text.split())


class TestInteractiveSaveHonoursChosenFormat:
    """回归:交互保存里选好的格式只用来拼默认文件名;自己输入文件名或目录时被忽略,
    选了 Markdown 写出来的却是 JSON。"""

    def _save(self, monkeypatch, tmp_path, typed):
        answers = iter(['1', '2', typed, '2'])       # 保存 → Markdown → 路径 → 不再存别的格式
        monkeypatch.setattr('builtins.input', lambda prompt='': next(answers))
        monkeypatch.setattr(gt, '_default_report_dir', lambda: str(tmp_path / 'default'))
        gt._interactive_save_prompt('ip_8.8.8.8', {'country': 'US'}, None)
        return sorted(p for p in tmp_path.rglob('*') if p.is_file())

    def test_directory_target_gets_a_file_in_the_chosen_format(self, monkeypatch, tmp_path):
        (written,) = self._save(monkeypatch, tmp_path, str(tmp_path / 'out') + '/')
        assert written.parent.name == 'out' and written.suffix == '.md'
        assert written.read_text(encoding='utf-8').startswith('---')      # Markdown 的 frontmatter

    def test_name_without_extension_gets_the_chosen_one(self, monkeypatch, tmp_path):
        (written,) = self._save(monkeypatch, tmp_path, str(tmp_path / 'myreport'))
        assert written.name == 'myreport.md'

    def test_explicit_report_extension_is_respected(self, monkeypatch, tmp_path):
        """用户自己写了别的报告后缀 → 以文件名为准。"""
        (written,) = self._save(monkeypatch, tmp_path, str(tmp_path / 'r.txt'))
        assert written.name == 'r.txt'
        assert written.read_text(encoding='utf-8').splitlines()[1].startswith('===')        # TXT 报告的标题线


class TestPlatformUrlDedup:
    """回归:去重只看名字。上游三个库给同一个网址起了不同的名字(`YouTube` / `YouTube User`、
    `Chess` 与精选的 `Chess.com`),190 个平台是重复收录 —— 同一个账号在结果里出现两次,
    同一个地址被请求两次,平台总数也虚高。"""

    @pytest.mark.parametrize('url', [
        'https://example.com/u/{}',
        'http://example.com/u/{}',
        'https://www.example.com/u/{}',
        'https://example.com/u/{}/',
        'HTTPS://WWW.Example.com/U/{}/',
    ])
    def test_url_key_ignores_scheme_www_trailing_slash_and_case(self, url):
        assert gt._platform_url_key(url) == 'example.com/u/{}'

    def test_url_key_keeps_real_differences(self):
        keys = {gt._platform_url_key(u) for u in (
            'https://example.com/u/{}', 'https://example.com/users/{}',
            'https://api.example.com/u/{}', 'https://{}.example.com', 'https://example.com/u/{}?tab=about')}
        assert len(keys) == 5

    def test_dedup_drops_same_url_under_another_name(self):
        plats = [gt.Platform('YouTube', 'https://www.youtube.test/@{}', 'video'),
                 gt.Platform('YouTube User', 'https://youtube.test/@{}/', 'other'),
                 gt.Platform('Vimeo', 'https://vimeo.test/{}', 'video')]
        assert [p.name for p in gt._dedup_platforms(plats)] == ['YouTube', 'Vimeo']

    def test_merge_prefers_curated_over_extended_with_same_url(self):
        curated = [gt.Platform('Chess.com', 'https://www.chess.test/member/{}', 'gaming')]
        extended = [gt.Platform('Chess', 'http://chess.test/member/{}/', 'other', (b'nope',)),
                    gt.Platform('Lichess', 'https://lichess.test/@/{}', 'gaming')]
        merged = gt._merge_platforms(curated, extended)
        assert [p.name for p in merged] == ['Chess.com', 'Lichess']
        assert merged[0] == curated[0]

    def test_merge_drops_repeats_inside_extended(self):
        extended = [gt.Platform('Linktree', 'https://linktr.test/{}', 'social'),
                    gt.Platform('linktr.ee', 'https://linktr.test/{}', 'other')]
        assert [p.name for p in gt._merge_platforms([], extended)] == ['Linktree']

    def test_shipped_platforms_have_unique_requestable_urls(self):
        import urllib.parse
        from collections import Counter
        platforms = gt.PLATFORMS
        keys = [gt._platform_url_key(p.url) for p in platforms]
        repeated = sorted(k for k, n in Counter(keys).items() if n > 1)
        assert repeated == []
        for p in platforms:
            assert p.url.startswith(('http://', 'https://')), p.name
            host = urllib.parse.urlsplit(p.url.replace('{}', 'u')).hostname or ''
            assert host and not host.endswith(('.onion', '.i2p')), p.name   # 暗网地址普通请求到不了

    def test_shipped_json_has_no_entry_shadowed_by_a_curated_url(self):
        """数据文件里不应留着「和精选平台同一个地址、只是名字不同」的条目(运行时会被丢掉,留着只是误导)。"""
        curated_urls = {gt._platform_url_key(p.url) for p in gt._CURATED_PLATFORMS}
        curated_names = {p.name.lower().strip() for p in gt._CURATED_PLATFORMS}
        shadowed = [p.name for p in gt._load_platforms_json(gt._PLATFORMS_JSON)
                    if gt._platform_url_key(p.url) in curated_urls and p.name.lower().strip() not in curated_names]
        assert shadowed == []
