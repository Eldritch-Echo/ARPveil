import contextlib
import io
import unittest
from unittest.mock import patch, Mock
from arp_tool import cli
from arp_tool.ui import set_language, help_text, tr, format_error, event_text
from arp_tool.core import Interface
from arp_tool.session import ActiveSession, recover

class UITests(unittest.TestCase):
    def tearDown(self):
        set_language('spa')

    def test_help_both_languages_and_sizes(self):
        for lang in ('spa', 'eng'):
            set_language(lang)
            self.assertIn('by EldritchEcho', help_text())
            self.assertGreater(len(help_text(True)), len(help_text()) * 2)
            for flag in ('--map', '--resolver', '--show-secrets', '--duration'):
                self.assertIn(flag, help_text(True))

    def test_help_needs_no_network(self):
        for args in (['-h'], ['-hh'], ['--lang', 'eng', '-h'], ['session', '--lang', 'eng', '-hh']):
            with patch('arp_tool.cli.discover_interfaces') as network, contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(cli.main(args), 0)
                network.assert_not_called()
                self.assertIn('by EldritchEcho', output.getvalue())

    def test_command_help_translated_before_wrapping(self):
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as error:
            cli.main(['session', '--lang', 'eng', '-h'])
        self.assertEqual(error.exception.code, 0)
        self.assertIn('DNS for unmapped', output.getvalue())
        self.assertNotIn('consultas', output.getvalue())
        self.assertIn('by EldritchEcho', output.getvalue())

    def test_menu_switch_preserves_interface(self):
        iface = Interface('eth0', '192.168.1.146/24', '08:00:27:9a:f7:21', ('192.168.1.1',))
        with patch('builtins.input', side_effect=['1', '1', 'eng', 'spa', '0']), \
             patch('arp_tool.cli.discover_interfaces', return_value=[iface]), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main([]), 0)
        self.assertIn('Interface: eth0', output.getvalue())
        self.assertIn('Interfaz: eth0', output.getvalue())
        self.assertIn('Select target and gateway', output.getvalue())

    def test_recovery_messages_distinguish_outcomes(self):
        for lang in ('spa', 'eng'):
            set_language(lang)
            outputs = []
            for found in (True, False):
                with patch('arp_tool.cli.recover', return_value={'found': found, 'errors': []}), contextlib.redirect_stdout(io.StringIO()) as output:
                    cli.do_recover()
                outputs.append(output.getvalue())
            self.assertNotEqual(*outputs)

    def test_recover_details_empty_journal(self):
        changes = Mock()
        changes.path.exists.return_value = False
        with patch('arp_tool.session.NetworkChanges', return_value=changes):
            self.assertEqual(recover(details=True), {'found': False, 'errors': []})
        changes.release.assert_called_once()

    def test_recover_details_completed(self):
        changes = Mock()
        changes.path.exists.return_value = True
        changes.data = {'peers': None}
        changes.rollback.return_value = []
        with patch('arp_tool.session.NetworkChanges', return_value=changes):
            self.assertEqual(recover(details=True), {'found': True, 'errors': []})
        changes.finish.assert_called_once()

    def test_dns_forwarded_counted_without_flooding_display(self):
        iface = Interface('eth0', '192.168.1.146/24', '08:00:27:9a:f7:21')
        session = ActiveSession(iface, '192.168.1.143', '192.168.1.1')
        session.log = io.StringIO()
        for _ in range(20):
            session.emit('dns_forwarded', resolver='192.168.1.1')
        self.assertEqual(session.snapshot()['stats']['dns_forwarded'], 20)
        self.assertTrue(session.events.empty())
        self.assertEqual(len(session.log.getvalue().splitlines()), 20)

    def test_friendly_errors_and_events(self):
        error = FileExistsError(17, 'File exists', 'result.json')
        for lang, expected in [('spa', 'El archivo ya existe'), ('eng', 'File already exists')]:
            set_language(lang)
            self.assertIn(expected, format_error(error))
            self.assertNotIn('Errno', format_error(error))
        event = {'event': 'plaintext', 'protocol': 'FTP', 'command': 'PASS', 'value': '[oculto]',
                 'source': '192.168.1.143', 'destination': '192.168.1.146'}
        self.assertIn('[hidden]', event_text(event))
        self.assertIsNone(event_text({'event': 'dns_forwarded'}))

    def test_bad_language_is_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['--lang=wrong', '-h']), 2)
            self.assertEqual(cli.main(['--lang']), 2)

if __name__ == '__main__':
    unittest.main()
