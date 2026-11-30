"""Discovery engine. No GUI, shell commands or global session state."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from ipaddress import IPv4Interface, IPv4Network, IPv4Address
import json
import re
import socket
import subprocess
import threading


class ToolError(Exception):
    pass


@dataclass(frozen=True)
class Interface:
    name: str
    address: str
    mac: str
    gateways: tuple = ()

    @property
    def network(self):
        return IPv4Interface(self.address).network

    @property
    def ip(self):
        return str(IPv4Interface(self.address).ip)


def ip_json(*args):
    try:
        result = subprocess.run(['ip', '-j', *args], capture_output=True,
                                text=True, check=True, timeout=5)
        return json.loads(result.stdout)
    except FileNotFoundError as exc:
        raise ToolError('Falta iproute2: sudo apt install iproute2') from exc
    except (subprocess.SubprocessError, json.JSONDecodeError) as exc:
        raise ToolError('No se pudo consultar la red con ip. Comprueba los permisos de Linux/Android.') from exc


def parse_interfaces(addresses, routes):
    interfaces = []
    for item in addresses:
        if item.get('link_type') != 'ether' or 'UP' not in item.get('flags', []):
            continue
        gateways = tuple(sorted({r['gateway'] for r in routes
                                 if r.get('dev') == item['ifname'] and r.get('gateway')}))
        for addr in item.get('addr_info', []):
            if addr.get('family') == 'inet' and addr.get('scope') == 'global':
                interfaces.append(Interface(item['ifname'],
                    f"{addr['local']}/{addr['prefixlen']}", item.get('address', ''), gateways))
    return interfaces


def discover_interfaces():
    # Keep link-layer metadata: -4 suppresses link_type and the MAC in iproute2.
    # parse_interfaces selects only IPv4 addresses from this complete response.
    return parse_interfaces(ip_json('address', 'show'),
                            ip_json('-4', 'route', 'show', 'default'))


def scan_network(interface, cidr=None):
    try:
        network = IPv4Network(cidr, strict=True) if cidr else interface.network
    except ValueError as exc:
        raise ToolError('CIDR IPv4 inválido: indica la dirección de red, por ejemplo 192.168.56.0/24.') from exc
    if not network.subnet_of(interface.network):
        raise ToolError('El rango debe estar dentro de la red de la interfaz seleccionada.')
    if network.num_addresses > 4096:
        raise ToolError('Máximo 4096 direcciones por escaneo. Elige una subred más pequeña con --cidr.')
    return network


def check_raw_socket(interface):
    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sock:
            sock.bind((interface.name, 0))
    except (OSError, AttributeError) as exc:
        raise ToolError('Sin acceso a paquetes Ethernet en esta interfaz. En Kali prueba con sudo; '
                        'Kali en Termux sin root puede no disponer de esta capacidad.') from exc


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class ScanSession:
    """One worker, cooperative cancellation, packet sockets owned by srp."""
    def __init__(self, interface, network, exchange=None):
        self.interface = interface
        self.network = network
        self._exchange = exchange
        self.cancel = threading.Event()
        self.lock = threading.Lock()
        self.thread = None
        self.state = 'ready'
        self.error = None
        self.processed = 0
        self.hosts = {}
        self.started_at = None
        self.finished_at = None
        self.targets = [str(ip) for ip in network.hosts() if str(ip) != interface.ip]

    def start(self):
        if self.thread is not None:
            raise ToolError('Esta sesión ya se ha iniciado.')
        self.started_at = utc_now()
        self.state = 'running'
        self.thread = threading.Thread(target=self._run, name='arp-discovery', daemon=False)
        self.thread.start()

    def stop(self):
        self.cancel.set()
        if self.thread is not None:
            self.thread.join()

    def _run(self):
        try:
            exchange = self._exchange
            if exchange is None:
                check_raw_socket(self.interface)
                try:
                    from scapy.all import ARP, Ether, srp
                except ImportError as exc:
                    raise ToolError('Falta Scapy: sudo apt install python3-scapy') from exc

                def exchange(targets):
                    frame = Ether(src=self.interface.mac, dst='ff:ff:ff:ff:ff:ff') / ARP(
                        op=1, hwsrc=self.interface.mac, psrc=self.interface.ip, pdst=targets)
                    answers, _ = srp(frame, iface=self.interface.name, timeout=1,
                                     inter=0.02, retry=0, verbose=False)
                    return [(str(reply[ARP].psrc), str(reply[ARP].hwsrc))
                            for _, reply in answers if reply.haslayer(ARP) and reply[ARP].op == 2]

            for offset in range(0, len(self.targets), 32):
                if self.cancel.is_set():
                    break
                batch = self.targets[offset:offset + 32]
                replies = exchange(batch)
                with self.lock:
                    for ip, mac in replies:
                        # Retain multiple MACs per IP instead of silently hiding a conflict.
                        if ip not in batch or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', mac):
                            continue
                        self.hosts[(ip, mac.lower())] = {'ip': ip, 'mac': mac.lower(),
                            'role': 'gateway' if ip in self.interface.gateways else 'host',
                            'last_seen': utc_now()}
                    self.processed += len(batch)
            self.state = 'cancelled' if self.cancel.is_set() else 'completed'
        except Exception as exc:
            self.error = str(exc)
            self.state = 'failed'
        finally:
            self.finished_at = utc_now()

    def snapshot(self):
        with self.lock:
            return {'version': '0.3.0', 'interface': asdict(self.interface),
                'network': str(self.network), 'state': self.state, 'error': self.error,
                'started_at': self.started_at, 'finished_at': self.finished_at,
                'processed': self.processed, 'total': len(self.targets),
                'hosts': sorted((dict(h) for h in self.hosts.values()),
                                key=lambda h: (IPv4Address(h['ip']), h['mac']))}
