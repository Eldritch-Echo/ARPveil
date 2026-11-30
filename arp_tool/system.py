"""Scoped firewall/sysctl transaction, exclusive session lock and crash journal."""
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid
from .core import ToolError

RUNTIME = Path('/run/arp-project')


def command(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolError(f'No se pudo ejecutar {args[0]}: {exc}') from exc


class NetworkChanges:
    def __init__(self, directory=RUNTIME):
        self.directory = Path(directory)
        self.path = self.directory / 'session.json'
        self.lock = None
        self.data = {'schema': 1, 'tag': 'arp-project-' + uuid.uuid4().hex,
                     'sysctls': [], 'rules': [], 'peers': None, 'dns_redirect': None}

    def acquire(self, recovery=False):
        if os.geteuid() != 0:
            raise ToolError('Las sesiones de red requieren sudo/root real.')
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ToolError(f'{self.directory} debe ser un directorio de root con permisos 0700.')
        fd = os.open(self.directory / 'session.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        self.lock = os.fdopen(fd, 'w')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self.release()
            raise ToolError('Ya hay una sesión activa de ARPveil.') from exc
        if self.path.exists() and not recovery:
            self.release()
            raise ToolError('Hay una sesión pendiente de restaurar. Ejecuta: sudo python3 arpveil.py recover')
        if not recovery:
            self.save()

    def release(self):
        if self.lock:
            self.lock.close()
            self.lock = None

    def save(self):
        temporary = self.directory / 'session.tmp'
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as file:
            json.dump(self.data, file)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, self.path)

    def load(self):
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ToolError('El registro de recuperación debe pertenecer a root y tener permisos 0600.')
        self.data = json.loads(self.path.read_text())
        if self.data.get('schema') != 1 or not re.fullmatch(r'arp-project-[0-9a-f]{32}', self.data.get('tag', '')):
            raise ToolError('Registro de recuperación inválido.')

    def set_value(self, interface, key, value):
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', interface) or key not in ('forwarding', 'send_redirects'):
            raise ToolError('Interfaz/sysctl no compatible.')
        path = Path('/proc/sys/net/ipv4/conf') / interface / key
        old = path.read_text().strip()
        if old == str(value):
            return
        self.data['sysctls'].append({'interface': interface, 'key': key, 'old': old, 'new': str(value)})
        self.save()  # Record intent before mutation, even if a process dies here.
        path.write_text(str(value))

    def rule(self, table, chain, match, verdict):
        spec = [*match, '-m', 'comment', '--comment', self.data['tag'], '-j', *verdict]
        record = {'table': table, 'chain': chain, 'spec': spec}
        self.data['rules'].append(record)
        self.save()
        result = command(['iptables', '-w', '3', '-t', table, '-I', chain, '1', *spec])
        if result.returncode:
            raise ToolError('iptables: ' + result.stderr.strip())

    def configure(self, interface, target, mode, dns_port=None):
        check = command(['iptables', '-w', '3', '-t', 'filter', '-S', 'FORWARD'])
        if check.returncode:
            raise ToolError('No se puede gestionar iptables: ' + check.stderr.strip())
        # Per-interface forwarding avoids global ip_forward's reset of other IPv4 settings.
        if mode != 'block':
            self.set_value(interface, 'forwarding', 1)
            self.set_value('all', 'send_redirects', 0)
            self.set_value(interface, 'send_redirects', 0)
        action = 'DROP' if mode == 'block' else 'ACCEPT'
        self.rule('filter', 'FORWARD', ['-i', interface, '-o', interface, '-s', target], [action])
        self.rule('filter', 'FORWARD', ['-i', interface, '-o', interface, '-d', target], [action])
        if dns_port is not None:
            self.rule('filter', 'INPUT', ['-i', interface, '-s', target, '-p', 'udp', '--dport', str(dns_port)], ['ACCEPT'])
            self.rule('filter', 'OUTPUT', ['-o', interface, '-d', target, '-p', 'udp', '--sport', str(dns_port)], ['ACCEPT'])
            self.rule('nat', 'PREROUTING', ['-i', interface, '-s', target, '-p', 'udp', '--dport', '53'],
                      ['REDIRECT', '--to-ports', str(dns_port)])

    def prepare_dns_tracking(self, address, target, port):
        result = command(['conntrack', '-V'])
        if result.returncode:
            raise ToolError('DNS requiere conntrack: sudo apt install conntrack')
        self.data['dns_redirect'] = {'address': address, 'target': target, 'port': port}
        self.save()

    def clear_dns_tracking(self):
        entry = self.data.get('dns_redirect')
        if not entry:
            return
        from ipaddress import IPv4Address
        address, target = str(IPv4Address(entry['address'])), str(IPv4Address(entry['target']))
        port = int(entry['port'])
        if not 1 <= port <= 65535:
            raise ToolError('Puerto de recuperación inválido.')
        match = ['-p', 'udp', '--orig-src', target, '--orig-port-dst', '53',
                 '--reply-src', address, '--reply-port-src', str(port)]
        listed = command(['conntrack', '-L', *match])
        if listed.returncode:
            raise ToolError('No se pudo comprobar conntrack: ' + listed.stderr.strip())
        if listed.stdout.strip():
            deleted = command(['conntrack', '-D', *match])
            if deleted.returncode:
                remaining = command(['conntrack', '-L', *match])
                if remaining.returncode or remaining.stdout.strip():
                    raise ToolError('No se pudo limpiar conntrack: ' + deleted.stderr.strip())
        self.data['dns_redirect'] = None
        self.save()

    def rollback(self):
        errors = []
        remaining = []
        for rule in reversed(self.data['rules']):
            try:
                if rule['table'] not in ('filter', 'nat') or rule['chain'] not in ('FORWARD', 'INPUT', 'OUTPUT', 'PREROUTING'):
                    raise ToolError('Regla de recuperación inválida.')
                if self.data['tag'] not in rule['spec']:
                    raise ToolError('La regla no tiene la etiqueta de esta sesión.')
                prefix = ['iptables', '-w', '3', '-t', rule['table']]
                check = command([*prefix, '-C', rule['chain'], *rule['spec']])
                if check.returncode == 0:
                    result = command([*prefix, '-D', rule['chain'], *rule['spec']])
                    if result.returncode:
                        raise ToolError(result.stderr.strip())
                elif check.returncode != 1:
                    raise ToolError(check.stderr.strip())
            except Exception as exc:
                errors.append(str(exc))
                remaining.insert(0, rule)
        self.data['rules'] = remaining
        if not remaining:
            try:
                self.clear_dns_tracking()
            except Exception as exc:
                errors.append(str(exc))
        pending = []
        for entry in reversed(self.data['sysctls']):
            try:
                if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', entry['interface']) or entry['key'] not in ('forwarding', 'send_redirects'):
                    raise ToolError('sysctl de recuperación inválido.')
                if entry['old'] not in ('0', '1'):
                    raise ToolError('Valor sysctl inválido.')
                path = Path('/proc/sys/net/ipv4/conf') / entry['interface'] / entry['key']
                current = path.read_text().strip()
                if current == entry['new']:
                    path.write_text(entry['old'])
                elif current != entry['old']:
                    raise ToolError(f'{path} cambió externamente; no se sobrescribe.')
            except Exception as exc:
                errors.append(str(exc))
                pending.insert(0, entry)
        self.data['sysctls'] = pending
        self.save()
        return errors

    def finish(self):
        if not self.data['rules'] and not self.data['sysctls'] and self.data['peers'] is None and not self.data.get('dns_redirect'):
            self.path.unlink(missing_ok=True)
