import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from arp_tool.core import Interface, ScanSession, ToolError, parse_interfaces, scan_network, check_raw_socket, discover_interfaces
from arp_tool.cli import export_report


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.interface = Interface('eth0', '192.168.56.10/24', '02:00:00:00:00:10', ('192.168.56.1',))

    def test_discovery_requests_link_metadata_and_filters_ipv4(self):
        # ip -j -4 address show omits link_type and address (MAC).
        ipv4 = {'ifindex': 2, 'ifname': 'eth0', 'flags': ['BROADCAST', 'UP'],
                'addr_info': [{'family': 'inet', 'scope': 'global',
                               'local': '192.168.56.10', 'prefixlen': 24}]}
        complete = dict(ipv4, link_type='ether', address='02:00:00:00:00:10')
        complete['addr_info'] = ipv4['addr_info'] + [
            {'family': 'inet6', 'scope': 'global', 'local': '2001:db8::10', 'prefixlen': 64}]
        def reply(*args):
            if args == ('-4', 'address', 'show'):
                return [ipv4]
            if args == ('address', 'show'):
                return [complete]
            if args == ('-4', 'route', 'show', 'default'):
                return [{'dev': 'eth0', 'gateway': '192.168.56.1'}]
            raise AssertionError(args)
        with patch('arp_tool.core.ip_json', side_effect=reply):
            self.assertEqual(discover_interfaces(), [self.interface])

    def test_actual_prefix_and_gateway_device(self):
        records = [{'ifname': 'eth0', 'link_type': 'ether', 'flags': ['UP'],
                    'address': '02:00:00:00:00:10', 'addr_info': [
                        {'family': 'inet', 'scope': 'global', 'local': '10.2.3.8', 'prefixlen': 23}]}]
        interfaces = parse_interfaces(records, [{'dev': 'eth1', 'gateway': '10.2.2.1'}])
        self.assertEqual(str(interfaces[0].network), '10.2.2.0/23')
        self.assertEqual(interfaces[0].gateways, ())

    def test_rejects_outside_network_and_host_bits(self):
        for value in ['192.168.57.0/24', '192.168.56.2/24', '::/0', 'bad']:
            with self.subTest(value=value), self.assertRaises(ToolError):
                scan_network(self.interface, value)

    def test_large_network_requires_subset(self):
        iface = Interface('eth0', '10.1.2.3/8', self.interface.mac)
        with self.assertRaises(ToolError):
            scan_network(iface)
        self.assertEqual(str(scan_network(iface, '10.1.2.0/24')), '10.1.2.0/24')

    def test_deduplicates_but_preserves_conflicting_macs(self):
        def exchange(targets):
            return [('192.168.56.1', '02:00:00:00:00:01'),
                    ('192.168.56.1', '02:00:00:00:00:01'),
                    ('192.168.56.1', '02:00:00:00:00:02'),
                    ('192.168.57.1', '02:00:00:00:00:03'),
                    ('192.168.56.2', '\x1b[31m')]
        session = ScanSession(self.interface, scan_network(self.interface, '192.168.56.0/30'), exchange)
        session.start()
        session.thread.join(2)
        report = session.snapshot()
        self.assertEqual(report['state'], 'completed')
        self.assertEqual(len(report['hosts']), 2)
        self.assertEqual(report['hosts'][0]['role'], 'gateway')
        with self.assertRaises(ToolError):
            session.start()

    def test_cancel_waits_for_worker_and_keeps_partial_results(self):
        entered, release = threading.Event(), threading.Event()
        calls = []
        def exchange(targets):
            calls.append(targets)
            entered.set()
            release.wait(2)
            return [(targets[0], '02:00:00:00:00:01')]
        session = ScanSession(self.interface, scan_network(self.interface), exchange)
        session.start()
        self.assertTrue(entered.wait(1))
        session.cancel.set()
        release.set()
        session.stop()
        self.assertFalse(session.thread.is_alive())
        self.assertEqual(session.state, 'cancelled')
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(session.snapshot()['hosts']), 1)

    def test_worker_failure_reported(self):
        def exchange(_):
            raise PermissionError('Operation not permitted')
        session = ScanSession(self.interface, scan_network(self.interface), exchange)
        session.start()
        session.thread.join(2)
        self.assertEqual(session.state, 'failed')
        self.assertIn('not permitted', session.error)
        self.assertIsNotNone(session.finished_at)

    def test_rootless_socket_error_is_actionable(self):
        with patch('arp_tool.core.socket.socket', side_effect=PermissionError()):
            with self.assertRaisesRegex(ToolError, 'Termux'):
                check_raw_socket(self.interface)

    def test_export_never_overwrites(self):
        session = ScanSession(self.interface, scan_network(self.interface), lambda _: [])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'result.json'
            export_report(session.snapshot(), path)
            self.assertEqual(json.loads(path.read_text())['state'], 'ready')
            with self.assertRaises(FileExistsError):
                export_report(session.snapshot(), path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_local_ip_excluded_and_31_supported(self):
        session = ScanSession(self.interface, scan_network(self.interface))
        self.assertNotIn(self.interface.ip, session.targets)
        self.assertEqual(len(session.targets), 253)
        iface = Interface('eth0', '192.168.56.0/31', self.interface.mac)
        session = ScanSession(iface, scan_network(iface))
        self.assertEqual(session.targets, ['192.168.56.1'])

if __name__ == '__main__':
    unittest.main()
