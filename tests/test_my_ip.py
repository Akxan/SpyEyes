"""本机 IP:开着代理 / VPN 时分清「网站看到的」和「真实的」。

地址一律用文档专用段(RFC 5737 / 3849)。"""
import io
import json
import os
import struct
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spyeyes as gt  # noqa: E402

EXIT, REAL, V6, LAN = '198.51.100.7', '203.0.113.9', '2001:db8::7', '192.168.1.20'
EXIT_INFO = {'country': 'Netherlands', 'country_code': 'NL', 'city': 'Exampledam', 'connection': {'isp': 'Proxy Host BV', 'asn': 64500}}
REAL_INFO = {'ip': REAL, 'country': 'Testland', 'city': 'Exampleville', 'connection': {'isp': 'Home ISP', 'asn': 64501}}


@pytest.fixture
def net(monkeypatch):
    """顶替所有对外查询。net.direct = 绕过代理查到的结果;net.exit / net.v6 = 普通请求看到的地址。"""
    box = SimpleNamespace(exit=EXIT, v6='', direct=REAL_INFO, stun='', via='tun', routes=[gt._Route('en0')], asked=[], infos={
        EXIT: EXIT_INFO, V6: {'country': 'Testland', 'connection': {'isp': 'Home ISP', 'asn': 64501}}})
    monkeypatch.setattr(gt, '_physical_routes', lambda: box.routes)
    monkeypatch.setattr(gt, '_exit_ip', lambda url: box.v6 if 'api6' in url else box.exit)
    monkeypatch.setattr(gt, '_direct_ip_info', lambda route: dict(box.direct))
    monkeypatch.setattr(gt, '_stun_ip', lambda route: box.stun)
    monkeypatch.setattr(gt, '_lan_ip', lambda route: LAN)
    monkeypatch.setattr(gt, '_proxy_hint', lambda routes: box.via)
    monkeypatch.setattr(gt, 'track_ip', lambda ip: box.asked.append(ip) or dict(box.infos.get(ip, {})))
    return box


class TestLookupMyIp:
    def test_behind_a_proxy_both_addresses_are_reported(self, net):
        """回归:开着代理时只显示代理的 IP,而且写成「你的 IP 地址」。"""
        data = gt.lookup_my_ip()
        assert (data['ip'], data['proxied'], data['via']) == (EXIT, True, 'tun')
        assert data['exit'] == {'ip': EXIT, 'country': 'Netherlands', 'country_code': 'NL', 'city': 'Exampledam',
                                'isp': 'Proxy Host BV', 'asn': 64500}
        assert data['real'] == {'ip': REAL, 'country': 'Testland', 'city': 'Exampleville', 'isp': 'Home ISP', 'asn': 64501}
        assert (data['interface'], data['lan_ip']) == ('en0', LAN)
        assert '_error' not in data

    def test_real_ip_is_never_sent_through_the_proxy(self, net):
        """真实 IP 的归属地只能直连去查:经代理去查,等于告诉对方这两个 IP 是同一个人。"""
        gt.lookup_my_ip()
        assert net.asked == [EXIT]

    def test_without_a_proxy(self, net):
        net.exit, net.via = REAL, ''
        data = gt.lookup_my_ip()
        assert (data['ip'], data['proxied']) == (REAL, False)

    def test_stun_answers_when_the_direct_lookup_fails(self, net):
        net.direct, net.stun = {}, REAL
        data = gt.lookup_my_ip()
        assert (data['proxied'], data['real']) == (True, {'ip': REAL})

    def test_unknown_when_the_real_ip_cannot_be_found(self, net):
        net.direct = {}
        data = gt.lookup_my_ip()
        assert (data['ip'], data['proxied'], data['real']) == (EXIT, None, {})

    def test_no_direct_never_touches_the_physical_network(self, net, monkeypatch):
        monkeypatch.setattr(gt, '_physical_routes', lambda: pytest.fail('--no-direct 不该查物理网卡'))
        assert gt.lookup_my_ip(direct=False)['proxied'] is None

    @pytest.mark.parametrize('v6_asn, leak', [(64501, True), (64500, False)])
    def test_ipv6_leak_is_judged_by_network(self, net, v6_asn, leak):
        net.v6 = V6
        net.infos[V6]['connection']['asn'] = v6_asn
        data = gt.lookup_my_ip()
        assert data['ipv6']['ip'] == V6
        assert data['ipv6_leak'] is leak

    def test_no_leak_without_a_proxy(self, net):
        net.exit, net.v6 = REAL, V6
        assert gt.lookup_my_ip()['ipv6_leak'] is False

    def test_offline(self, net):
        net.exit, net.direct = '', {}
        data = gt.lookup_my_ip()
        assert data['ip'] is None and data['_error']


class TestStun:
    TICKET = b'0123456789ab'

    def _reply(self, kind, number, ticket=TICKET, head=b'\x01\x01', extra=b''):
        attr = extra + struct.pack('!HHBBH', kind, 8, 0, 1, 1234) + struct.pack('!I', number)
        return head + struct.pack('!HI', len(attr), 0x2112A442) + ticket + attr

    def test_xor_mapped_address(self):
        number = struct.unpack('!I', bytes([203, 0, 113, 9]))[0] ^ 0x2112A442
        assert gt._parse_stun(self._reply(0x0020, number), self.TICKET) == REAL

    def test_plain_mapped_address_after_a_padded_attribute(self):
        number = struct.unpack('!I', bytes([203, 0, 113, 9]))[0]
        software = struct.pack('!HH', 0x8022, 5) + b'hello\0\0\0'          # 5 字节补齐到 8
        assert gt._parse_stun(self._reply(0x0001, number, extra=software), self.TICKET) == REAL

    @pytest.mark.parametrize('change', [{'ticket': b'x' * 12}, {'head': b'\x01\x11'}], ids=['别人的回包', '错误回包'])
    def test_foreign_or_error_replies_are_ignored(self, change):
        assert gt._parse_stun(self._reply(0x0001, 1, **change), self.TICKET) == ''

    @pytest.mark.parametrize('reply', [b'', b'\x01\x01' + b'\0' * 6 + b'0123456789ab'], ids=['空', '没有地址'])
    def test_truncated_replies(self, reply):
        assert gt._parse_stun(reply, self.TICKET) == ''


class TestPhysicalRoutes:
    NETSTAT = ('Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n'
               'default            link#27            UCSg                utun6\n'
               'default            192.168.1.1        UGScg                 en0\n'
               '127                127.0.0.1          UCS                   lo0\n')

    def test_macos_skips_the_vpn_interface(self, monkeypatch):
        monkeypatch.setattr(gt.sys, 'platform', 'darwin')
        monkeypatch.setattr(gt, '_run_quiet', lambda cmd: self.NETSTAT)
        monkeypatch.setattr(gt.socket, 'if_nametoindex', lambda name: {'en0': 15}[name])
        assert gt._physical_routes() == [gt._Route('en0', ((gt.socket.IPPROTO_IP, 25, struct.pack('I', 15)),))]

    def test_linux_reads_the_kernel_table(self, monkeypatch):
        table = ('Iface\tDestination\tGateway\n' 'wg0\t00000000\t00000000\n' 'eth0\t00000000\t0101A8C0\n' 'eth0\t0001A8C0\t00000000\n')
        monkeypatch.setattr(gt.sys, 'platform', 'linux')
        monkeypatch.setattr('builtins.open', lambda *a, **k: io.StringIO(table))
        assert gt._physical_routes() == [gt._Route('eth0', ((gt.socket.SOL_SOCKET, 25, b'eth0\0'),))]

    def test_windows_uses_the_source_address(self, monkeypatch):
        """虚拟网卡的网关一栏是 On-link;代理的假地址段也要排除。"""
        table = ('          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25\n'
                 '          0.0.0.0          0.0.0.0         On-link        198.18.0.1      5\n'
                 '          0.0.0.0          0.0.0.0       198.18.0.2        198.18.0.1      5\n'
                 '        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n')
        monkeypatch.setattr(gt.sys, 'platform', 'win32')
        monkeypatch.setattr(gt, '_run_quiet', lambda cmd: table)
        assert gt._physical_routes() == [gt._Route(LAN, source=LAN)]

    def test_nothing_usable(self, monkeypatch):
        monkeypatch.setattr(gt.sys, 'platform', 'darwin')
        monkeypatch.setattr(gt, '_run_quiet', lambda cmd: '')
        assert gt._physical_routes() == []


class TestMyIpOutput:
    def _data(self, **over):
        return {'ip': EXIT, 'proxied': True, 'via': 'tun', 'exit': {'ip': EXIT, 'country': 'Netherlands', 'country_code': 'NL', 'isp': 'Proxy Host BV'},
                'real': {'ip': REAL, 'city': 'Exampleville', 'isp': 'Home ISP', 'asn': 64501}, 'ipv6': {}, 'ipv6_leak': False,
                'interface': 'en0', 'lan_ip': LAN, **over}

    def test_terminal_separates_the_two_addresses(self, capsys):
        gt.Color.disable()
        gt.print_my_ip(self._data())
        out = capsys.readouterr().out
        assert '网站看到的是代理的 IP,不是你的真实 IP' in out
        exit_part, real_part = out.split('你的真实 IP\n', 1)
        assert EXIT in exit_part and REAL not in exit_part
        assert REAL in real_part and EXIT not in real_part
        assert 'Home ISP (AS64501)' in real_part and 'VPN / TUN(虚拟网卡)' in real_part

    @pytest.mark.parametrize('over, words', [
        ({'ipv6_leak': True, 'ipv6': {'ip': V6}}, 'IPv6 没有走代理'),
        ({'proxied': False, 'via': ''}, '没有使用代理或 VPN'),
        ({'proxied': False}, '这次查询没有走代理'),
        ({'proxied': None, 'via': '', 'real': {}}, '没能查出它是不是你的真实 IP'),
        ({'proxied': None, 'real': {}}, '真实 IP 没有查询或没查到'),
    ])
    def test_verdict(self, over, words):
        assert words in gt._myip_verdict(self._data(**over))[1]

    @pytest.mark.parametrize('suffix', ['json', 'md', 'html', 'txt', 'csv'])
    def test_every_report_format_carries_both_addresses(self, tmp_path, suffix):
        path = tmp_path / f'r.{suffix}'
        gt._maybe_save(str(path), 'myip', self._data())
        text = path.read_text(encoding='utf-8-sig')
        assert EXIT in text and REAL in text
        if suffix == 'json':
            assert json.loads(text)['real']['ip'] == REAL
