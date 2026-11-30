import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, IP, TCP, Raw
from arp_tool.core import Interface, ToolError
from arp_tool.packets import arp_frames, parse_mappings, dns_response, inspect_plaintext
from arp_tool.session import ActiveSession, DNSProxy, validate_peers
from arp_tool.system import NetworkChanges

IFACE = Interface('eth0', '192.168.1.146/24', '08:00:27:9a:f7:21', ('192.168.1.1',))
TARGET, GATEWAY = '192.168.1.143', '192.168.1.1'
TMAC, GMAC = '08:00:27:f8:c8:4c', '64:cc:22:f5:ef:07'


class PacketTests(unittest.TestCase):
    def test_poison_and_restore_both_directions(self):
        frames = arp_frames(IFACE, TARGET, TMAC, GATEWAY, GMAC)
        self.assertEqual(frames[0][ARP].psrc, GATEWAY)
        self.assertEqual(frames[0][ARP].hwsrc, IFACE.mac)
        self.assertEqual(frames[0][Ether].dst, TMAC)
        self.assertEqual(frames[1][ARP].psrc, TARGET)
        restored = arp_frames(IFACE, TARGET, TMAC, GATEWAY, GMAC, restore=True)
        self.assertEqual(restored[0][ARP].hwsrc, GMAC)
        self.assertEqual(restored[1][ARP].hwsrc, TMAC)
        self.assertEqual(restored[0][Ether].src, GMAC)
        # Round-trip real serialization, not just Python field assignment.
        self.assertEqual(Ether(bytes(restored[0]))[ARP].pdst, TARGET)

    def test_dns_mapping_case_and_idna(self):
        self.assertEqual(parse_mappings(['LAB.TEST.=192.168.1.146']), {'lab.test': IFACE.ip})
        self.assertIn('xn--espaa-rta.test', parse_mappings(['españa.test=192.168.1.146']))
        for invalid in ['https://x.test=1.1.1.1', '*.test=1.1.1.1', 'x.test=bad', 'x.test=224.0.0.1']:
            with self.subTest(invalid=invalid), self.assertRaises(ToolError):
                parse_mappings([invalid])

    def test_dns_a_response_preserves_transaction_and_question(self):
        query = DNS(id=1234, rd=1, qd=DNSQR(qname='LAB.test.', qtype='A'))
        raw, event = dns_response(bytes(query), {'lab.test': IFACE.ip})
        reply = DNS(raw)
        self.assertEqual(reply.id, 1234)
        self.assertEqual(reply.qd.qname, b'LAB.test.')
        self.assertEqual(reply.an.rdata, IFACE.ip)
        self.assertEqual(reply.an.ttl, 0)
        self.assertEqual(event['answer'], IFACE.ip)

    def test_dns_aaaa_returns_nodata_and_unmapped_is_forwarded(self):
        query = DNS(qd=DNSQR(qname='lab.test', qtype='AAAA'))
        raw, event = dns_response(bytes(query), {'lab.test': IFACE.ip})
        self.assertEqual(DNS(raw).ancount, 0)
        self.assertEqual(DNS(raw).rcode, 0)
        self.assertEqual(event['answer'], 'NODATA')
        self.assertEqual(dns_response(bytes(query), {}), (None, None))
        self.assertEqual(dns_response(b'bad', {}), (None, None))

    def test_plaintext_redacts_and_explicit_reveal(self):
        request = (b'POST /login?token=abc HTTP/1.1\r\nHost: lab.test\r\n'
                   b'Authorization: Basic dXNlcjpwYXNz\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n'
                   b'user=alice&password=secret')
        hidden = inspect_plaintext(request, 80)[0]
        self.assertEqual(hidden['path'], '/login')
        self.assertNotIn('secret', json.dumps(hidden))
        self.assertNotIn('dXNlcj', json.dumps(hidden))
        revealed = inspect_plaintext(request, 80, True)[0]
        self.assertEqual(revealed['fields']['password'], 'secret')
        self.assertEqual(revealed['basic_decoded'], 'user:pass')
        self.assertEqual(inspect_plaintext(b'PASS secret\r\n', 21)[0]['value'], '[oculto]')

    def test_invalid_peers(self):
        for target in [IFACE.ip, GATEWAY, '192.168.2.4', '192.168.1.255', '192.168.1.0']:
            with self.subTest(target=target), self.assertRaises(ToolError):
                validate_peers(IFACE, target, GATEWAY)

    def test_observe_only_target_inbound_and_selected_mode(self):
        session = ActiveSession(IFACE, TARGET, GATEWAY, mode='inspect')
        packet = Ether(src=TMAC, dst=IFACE.mac)/IP(src=TARGET, dst='192.0.2.1')/TCP(dport=80)/Raw(b'GET / HTTP/1.1\r\nHost: lab.test\r\n\r\n')
        session.observe(packet)
        self.assertEqual(session.snapshot()['stats']['plaintext_events'], 1)
        packet[Ether].dst = GMAC
        session.observe(packet)
        self.assertEqual(session.snapshot()['stats']['packets_observed'], 1)


class LifecycleTests(unittest.TestCase):
    def make_ready(self, session):
        session.changes = Mock()
        session.changes.data = {'peers': {'exists': True}}
        session.changes.rollback.return_value = []
        session.acquired = True
        session.target_mac, session.gateway_mac = TMAC, GMAC
        session.sender = Mock()

    def test_cancel_restores_before_local_rollback(self):
        session = ActiveSession(IFACE, TARGET, GATEWAY)
        def setup():
            self.make_ready(session)
            session.stop_event.set()
        with patch.object(session, 'setup', side_effect=setup), patch('arp_tool.session.time.sleep'):
            session.run()
        self.assertEqual(session.state, 'stopped')
        self.assertEqual(session.sender.send.call_count, 10)
        first = session.sender.send.call_args_list[0].args[0]
        self.assertEqual(first[ARP].hwsrc, GMAC)
        self.assertIsNone(session.changes.data['peers'])
        session.changes.rollback.assert_called_once()
        session.changes.release.assert_called()

    def test_send_failure_still_rolls_back_and_preserves_peers(self):
        session = ActiveSession(IFACE, TARGET, GATEWAY)
        def setup():
            self.make_ready(session)
            session.sender.send.side_effect = OSError('link down')
        with patch.object(session, 'setup', side_effect=setup):
            session.run()
        self.assertEqual(session.state, 'cleanup_failed')
        self.assertIsNotNone(session.changes.data['peers'])
        session.changes.rollback.assert_called_once()
        session.sender.close.assert_called_once()

    def test_partial_setup_failure_still_rolls_back(self):
        session = ActiveSession(IFACE, TARGET, GATEWAY)
        def setup():
            self.make_ready(session)
            session.changes.data['peers'] = None
            raise ToolError('iptables failed halfway')
        with patch.object(session, 'setup', side_effect=setup):
            session.run()
        self.assertEqual(session.state, 'failed')
        session.changes.rollback.assert_called_once()
        self.assertEqual(session.sender.send.call_count, 0)

    def test_capture_close_failure_does_not_skip_network_cleanup(self):
        session = ActiveSession(IFACE, TARGET, GATEWAY)
        def setup():
            self.make_ready(session)
            session.stop_event.set()
            session.listener = Mock()
            session.listener.close.side_effect = OSError('close error')
        with patch.object(session, 'setup', side_effect=setup), patch('arp_tool.session.time.sleep'):
            session.run()
        session.changes.rollback.assert_called_once()
        self.assertEqual(session.state, 'cleanup_failed')

    def test_complete_setup_send_and_cleanup_with_fake_network(self):
        session = ActiveSession(IFACE, TARGET, GATEWAY)
        changes = Mock()
        changes.data = {'peers': None}
        changes.rollback.return_value = []
        session.changes = changes
        sender, listener = Mock(), Mock()
        sender.send.side_effect = lambda frame: session.stop_event.set()
        class FakeSniffer:
            def __init__(self, **kwargs):
                self.kwargs, self.running, self.exception = kwargs, False, None
            def start(self):
                self.running = True
                self.kwargs['started_callback']()
            def stop(self):
                self.running = False
        from arp_tool.packets import scapy_api
        api = scapy_api()
        api['conf'] = SimpleNamespace(L2socket=lambda **_: sender, L2listen=lambda **_: listener)
        api['AsyncSniffer'] = FakeSniffer
        with patch('arp_tool.session.check_raw_socket'), patch('arp_tool.session.scapy_api', return_value=api), \
             patch('arp_tool.session.resolve_mac', side_effect=[TMAC, GMAC]), patch('arp_tool.session.time.sleep'):
            session.run()
        self.assertEqual(session.state, 'stopped')
        self.assertEqual(session.snapshot()['stats']['arp_pairs_sent'], 1)
        self.assertEqual(sender.send.call_count, 12)
        self.assertFalse(session.sniffer.running)
        changes.configure.assert_called_once_with('eth0', TARGET, 'mitm', None)
        changes.rollback.assert_called_once()
        listener.close.assert_called_once()

    def test_log_existing_file_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'events.jsonl'
            path.write_text('keep')
            session = ActiveSession(IFACE, TARGET, GATEWAY, log_path=path)
            with patch.object(session, 'setup') as setup:
                session.run()
            setup.assert_not_called()
            self.assertEqual(path.read_text(), 'keep')
            self.assertEqual(session.state, 'failed')


class TransactionTests(unittest.TestCase):
    def test_only_own_rules_deleted_and_no_global_flush(self):
        with tempfile.TemporaryDirectory() as directory:
            changes = NetworkChanges(directory)
            with patch('arp_tool.system.command', return_value=SimpleNamespace(returncode=0, stderr='', stdout='')) as call:
                changes.rule('filter', 'FORWARD', ['-s', TARGET, '-i', 'eth0', '-o', 'eth0'], ['DROP'])
                self.assertEqual(changes.rollback(), [])
                calls = [c.args[0] for c in call.call_args_list]
                self.assertTrue(any('-D' in c for c in calls))
                for cmd in calls:
                    self.assertNotIn('-F', cmd)
                    self.assertIn(changes.data['tag'], cmd)

    def test_sysctls_restore_exact_previous_values(self):
        with tempfile.TemporaryDirectory() as directory:
            changes = NetworkChanges(directory)
            values = {
                '/proc/sys/net/ipv4/conf/eth0/forwarding': '0',
                '/proc/sys/net/ipv4/conf/all/send_redirects': '1',
                '/proc/sys/net/ipv4/conf/eth0/send_redirects': '1',
            }
            initial = dict(values)
            def read(path, *args, **kwargs):
                return values[str(path)]
            def write(path, text, *args, **kwargs):
                values[str(path)] = text
            with patch.object(Path, 'read_text', read), patch.object(Path, 'write_text', write):
                changes.set_value('eth0', 'forwarding', 1)
                changes.set_value('all', 'send_redirects', 0)
                changes.set_value('eth0', 'send_redirects', 0)
                self.assertEqual(values['/proc/sys/net/ipv4/conf/eth0/forwarding'], '1')
                self.assertEqual(changes.rollback(), [])
            self.assertEqual(values, initial)
            self.assertEqual(changes.data['sysctls'], [])

    def test_block_does_not_change_forwarding_and_scopes_both_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            changes = NetworkChanges(directory)
            with patch.object(changes, 'set_value') as value, patch('arp_tool.system.command',
                    return_value=SimpleNamespace(returncode=0, stderr='', stdout='')):
                changes.configure('eth0', TARGET, 'block')
            value.assert_not_called()
            self.assertEqual(len(changes.data['rules']), 2)
            for rule in changes.data['rules']:
                self.assertIn(TARGET, rule['spec'])
                self.assertEqual(rule['spec'][-1], 'DROP')
                self.assertEqual(rule['spec'].count('eth0'), 2)

    def test_rule_intent_saved_before_apply_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            changes = NetworkChanges(directory)
            with patch('arp_tool.system.command', return_value=SimpleNamespace(returncode=2, stderr='failure')):
                with self.assertRaises(ToolError):
                    changes.rule('filter', 'FORWARD', ['-s', TARGET], ['DROP'])
            self.assertEqual(len(json.loads(changes.path.read_text())['rules']), 1)

    def test_failed_rule_cleanup_retains_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            changes = NetworkChanges(directory)
            with patch('arp_tool.system.command', return_value=SimpleNamespace(returncode=0, stderr='', stdout='')):
                changes.rule('filter', 'FORWARD', ['-s', TARGET], ['DROP'])
            with patch('arp_tool.system.command', return_value=SimpleNamespace(returncode=2, stderr='denied')):
                errors = changes.rollback()
            changes.finish()
            self.assertTrue(errors)
            self.assertTrue(changes.path.exists())
            self.assertEqual(len(changes.data['rules']), 1)

    def test_conntrack_cleanup_scoped_to_proxy_and_target(self):
        with tempfile.TemporaryDirectory() as directory:
            changes = NetworkChanges(directory)
            changes.data['dns_redirect'] = {'address': IFACE.ip, 'target': TARGET, 'port': 45000}
            with patch('arp_tool.system.command', return_value=SimpleNamespace(returncode=0, stderr='', stdout='one entry')) as call:
                changes.clear_dns_tracking()
            commands = [c.args[0] for c in call.call_args_list]
            self.assertEqual(len(commands), 2)
            self.assertIn('-D', commands[1])
            for cmd in commands:
                self.assertIn(TARGET, cmd)
                self.assertIn(IFACE.ip, cmd)
                self.assertIn('45000', cmd)
                self.assertNotIn('-F', cmd)
            self.assertIsNone(changes.data['dns_redirect'])


class ProxyTests(unittest.TestCase):
    def test_real_loopback_udp_mapped_answer_and_shutdown(self):
        events = []
        try:
            proxy = DNSProxy('127.0.0.1', '127.0.0.1', '127.0.0.2', {'lab.test': IFACE.ip},
                             lambda kind, **kwargs: events.append((kind, kwargs)))
        except PermissionError:
            self.skipTest('Loopback sockets unavailable in runtime')
        proxy.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(bytes(DNS(id=777, qd=DNSQR(qname='lab.test'))), ('127.0.0.1', proxy.port))
                raw = client.recv(4096)
            self.assertEqual(DNS(raw).id, 777)
            self.assertEqual(DNS(raw).an.rdata, IFACE.ip)
        finally:
            proxy.close()
        self.assertFalse(proxy.thread.is_alive())
        self.assertEqual(events[0][0], 'dns_answer_sent')

if __name__ == '__main__':
    unittest.main()
