"""Interactive terminal and command-line entry points."""
import argparse
import csv
import io
import json
import os
from pathlib import Path
import queue
import signal
import sys
import threading
import time
from .core import ToolError, ScanSession, discover_interfaces, scan_network
from .packets import parse_mappings
from .session import ActiveSession, recover
from .ui import out, ask, tr, set_language, get_language, state_label, format_error, event_text, help_text, status_line, LocalParser

VERSION = '0.3.0'


def clean(value):
    return ''.join(c if c.isprintable() else '?' for c in str(value))


def heading():
    out(f'\nARPveil  /  {VERSION}\nSesiones IPv4 · Kali Linux\nby EldritchEcho\n')


def show_interfaces(interfaces):
    for n, item in enumerate(interfaces, 1):
        out(f'[{n}] {clean(item.name)}  {item.address}')
        out(f'    MAC {item.mac}  |  Gateway {", ".join(item.gateways) or "no detectado"}')


def show_report(report):
    if 'mode' in report:
        out(f'\nSesión {report["mode"]}: {state_label(report['state'])}')
        out(f'Objetivo {report["target"]} · Gateway {report["gateway"]}')
        out(status_line(report))
        if report['error']:
            out('Error: ' + clean(report['error']))
        for error in report['cleanup_errors']:
            out('Restauración pendiente: ' + clean(error))
        if report['cleanup_errors']:
            out('Ejecuta: sudo python3 arpveil.py recover')
        return
    out(f'\nEstado: {state_label(report['state'])} · {report["processed"]}/{report["total"]} direcciones')
    out(f'Interfaz: {clean(report["interface"]["name"])} · Red: {report["network"]}')
    out(f'{"IP":<16} {"MAC":<18} ROL')
    for host in report['hosts']:
        out(f'{host["ip"]:<16} {host["mac"]:<18} {host["role"]}')
    if not report['hosts']:
        out('Sin respuestas ARP registradas; no demuestra que la red esté vacía.')
    ips = [h['ip'] for h in report['hosts']]
    if len(ips) != len(set(ips)):
        out('Aviso: una IP respondió con varias MAC. Revisa las asociaciones.')
    if report['error']:
        out(f'Error: {clean(report["error"])}')


def export_report(report, destination):
    path = Path(destination).expanduser()
    if path.suffix.lower() == '.json':
        text = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    elif path.suffix.lower() == '.csv' and 'hosts' in report:
        buffer = io.StringIO(newline='')
        writer = csv.writer(buffer)
        writer.writerow(['ip', 'mac', 'role', 'last_seen', 'scan_state', 'network'])
        for host in report['hosts']:
            writer.writerow([host['ip'], host['mac'], host['role'], host['last_seen'], report['state'], report['network']])
        text = buffer.getvalue()
    else:
        raise ToolError('Usa .json para sesiones; .json o .csv para descubrimiento.')
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8', newline='') as file:
        file.write(text)
    out(f'Guardado: {clean(path)}')


def execute_scan(interface, cidr=None):
    session = ScanSession(interface, scan_network(interface, cidr))
    out(f'\nConsultando {session.network} por {clean(interface.name)}. Ctrl+C para cancelar.')
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, lambda *_: session.cancel.set())
    try:
        session.start()
        while session.thread.is_alive():
            if sys.stdout.isatty():
                snap = session.snapshot()
                out(f'\r  {snap["processed"]}/{snap["total"]} consultadas · '
                      f'{len(snap["hosts"])} asociaciones  ', end='', flush=True)
            session.thread.join(0.15)
    finally:
        session.stop()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if sys.stdout.isatty():
            snap = session.snapshot()
            out(f'\r  {snap["processed"]}/{snap["total"]} consultadas · '
                  f'{len(snap["hosts"])} asociaciones  ')
    report = session.snapshot()
    show_report(report)
    return report


def execute_session(interface, target, gateway, **options):
    session = ActiveSession(interface, target, gateway, **options)
    out(f'\n{session.mode.upper()} · {target} ↔ {gateway} · {clean(interface.name)}')
    out('Ctrl+C detiene y restaura. El tráfico observado no confirma por sí solo la conectividad.')
    if session.mode == 'block':
        out('Bloqueo de IPv4 que atraviesa Kali. IPv6 y tráfico local directo quedan fuera.')
    if session.mode == 'dns':
        out('DNS UDP/53. No modifica DNS cifrado, cachés ni certificados HTTPS.')
    if session.mode == 'inspect':
        out('HTTP/FTP en claro, por segmento TCP. Secretos ' + ('VISIBLES.' if session.show_secrets else 'ocultos.'))
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, lambda *_: session.stop_event.set())
    worker = threading.Thread(target=session.run, name='active-session', daemon=False)
    last_status = 0
    try:
        worker.start()
        while worker.is_alive() or not session.events.empty():
            try:
                event = session.events.get(timeout=0.2)
                text = event_text(event)
                if text:
                    out(text, flush=True)
            except queue.Empty:
                pass
            if sys.stdout.isatty() and time.monotonic() - last_status >= 5:
                out(status_line(session.snapshot()), flush=True)
                last_status = time.monotonic()
    finally:
        session.stop_event.set()
        if worker.ident:
            worker.join()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    report = session.snapshot()
    show_report(report)
    return report


def do_recover():
    result = recover(details=True)
    if result['errors']:
        raise ToolError('Restauración incompleta: ' + '; '.join(result['errors']))
    if result['found']:
        out('Sesión recuperada correctamente. Cambios locales restaurados; verifica ARP en los equipos.')
    else:
        out('No había ninguna sesión pendiente de recuperar.')


def fresh(interface):
    if interface is None:
        raise ToolError('Selecciona primero una interfaz.')
    if interface not in discover_interfaces():
        raise ToolError('La configuración ha cambiado. Selecciona de nuevo la interfaz.')
    return interface


def menu():
    selected = report = scan_report = None
    target = gateway = None
    while True:
        heading()
        if selected:
            out(f'Interfaz: {clean(selected.name)} · {selected.address}')
        if target:
            out(f'Objetivo: {target} · Gateway: {gateway}')
        out('\n1  Seleccionar interfaz\n2  Escanear red\n3  Ver último resultado\n4  Exportar resultado'
              '\n5  Elegir objetivo y gateway\n6  Sesión ARP / MITM\n7  DNS + ARP'
              '\n8  Bloquear IPv4 del objetivo\n9  Inspeccionar HTTP / FTP + ARP'
              '\n10 Recuperar sesión interrumpida\n0  Salir\n\neng  English  |  spa  Castellano  |  -h  Ayuda  |  -hh  Ayuda completa')
        try:
            choice = ask('\n> ').strip()
            if choice.lower() in ('eng', 'spa'):
                set_language(choice.lower())
                continue
            if choice in ('-h', '-hh'):
                out(help_text(choice == '-hh'))
                continue
            if choice == '0':
                return 0
            if choice == '1':
                interfaces = discover_interfaces()
                if not interfaces:
                    raise ToolError('No hay interfaces Ethernet/Wi-Fi activas con IPv4 accesibles.')
                show_interfaces(interfaces)
                number = ask('Número (Enter para volver): ').strip()
                if not number:
                    continue
                if not number.isdigit() or not 1 <= int(number) <= len(interfaces):
                    raise ToolError('Selecciona un número de la lista.')
                selected = interfaces[int(number) - 1]
                target = gateway = scan_report = None
            elif choice == '2':
                fresh(selected)
                cidr = ask(f'Red [{selected.network}]: ').strip() or None
                report = scan_report = execute_scan(selected, cidr)
            elif choice == '3':
                if report is None:
                    raise ToolError('Todavía no hay resultados.')
                show_report(report)
            elif choice == '4':
                if report is None:
                    raise ToolError('Todavía no hay resultados.')
                destination = ask('Ruta nueva .json (o .csv para escaneo): ').strip()
                if destination:
                    export_report(report, destination)
            elif choice == '5':
                fresh(selected)
                if scan_report:
                    show_report(scan_report)
                new_target = ask('IPv4 del objetivo: ').strip()
                default_gateway = selected.gateways[0] if len(selected.gateways) == 1 else ''
                new_gateway = ask(f'Gateway [{default_gateway}]: ').strip() or default_gateway
                from .session import validate_peers
                target, gateway = validate_peers(selected, new_target, new_gateway)
            elif choice in ('6', '7', '8', '9'):
                fresh(selected)
                if not target:
                    raise ToolError('Selecciona objetivo y gateway con la opción 5.')
                mode = {'6': 'mitm', '7': 'dns', '8': 'block', '9': 'inspect'}[choice]
                options = {'mode': mode}
                if mode == 'dns':
                    raw = ask('Dominio=IPv4 (varios separados por coma): ').strip()
                    options['mappings'] = parse_mappings(raw.split(','))
                    options['resolver'] = ask(f'DNS para las demás consultas [{gateway}]: ').strip() or gateway
                if mode == 'inspect':
                    options['show_secrets'] = ask('Mostrar valores de credenciales en terminal/log [s/N]: ').strip().lower() in ('s', 'y', 'yes', 'si', 'sí')
                duration = ask('Duración en segundos [0 = hasta Ctrl+C]: ').strip() or '0'
                if not duration.isdigit():
                    raise ToolError('Introduce segundos como entero positivo, o 0.')
                options['duration'] = int(duration)
                options['log_path'] = ask('Registro nuevo .jsonl [Enter = sin fichero]: ').strip() or None
                report = execute_session(selected, target, gateway, **options)
            elif choice == '10':
                do_recover()
            else:
                raise ToolError('Opción no válida.')
        except KeyboardInterrupt:
            out('\nOperación cancelada.')
        except EOFError:
            return 0
        except (ToolError, OSError, ValueError) as exc:
            out(f'\nError: {clean(format_error(exc))}')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    set_language('spa')
    for value in list(argv):
        if value.startswith('--lang='):
            if value.split('=', 1)[1] not in ('spa', 'eng'):
                out('--lang: spa | eng', file=sys.stderr)
                return 2
            set_language(value.split('=', 1)[1])
            argv.remove(value)
    while '--lang' in argv:
        index = argv.index('--lang')
        if index + 1 >= len(argv) or argv[index + 1] not in ('eng', 'spa'):
            out('--lang: spa | eng', file=sys.stderr)
            return 2
        set_language(argv[index + 1])
        del argv[index:index + 2]
    if '-hh' in argv or '--help-full' in argv:
        out(help_text(True))
        return 0
    if argv in (['-h'], ['--help']):
        out(help_text(False))
        return 0

    parser = LocalParser(description='ARPveil: sesiones IPv4 de red local.')
    parser.add_argument('-hh', '--help-full', action='store_true', help=tr('Ayuda completa con ejemplos'))
    parser.add_argument('--lang', choices=['spa', 'eng'], help=tr('Idioma de la interfaz'))
    parser.add_argument('--version', action='version', version=f'ARPveil {VERSION} · by EldritchEcho')
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('interfaces', help='Listar interfaces sin enviar paquetes')
    sub.add_parser('recover', help='Restaurar cambios de una sesión interrumpida')
    scan = sub.add_parser('scan', help='Descubrir equipos mediante consultas ARP')
    active = sub.add_parser('session', help='Sesión ARP, DNS, bloqueo o inspección')
    for command in (scan, active):
        command.add_argument('-i', '--interface', required=True)
        command.add_argument('--address', help='IPv4/CIDR local si hay varias en la interfaz')
        command.add_argument('-o', '--output', help='Fichero de resultado nuevo .json')
    scan.add_argument('--cidr', help='Subred conectada; máximo 4096 direcciones')
    active.add_argument('-t', '--target', required=True)
    active.add_argument('-g', '--gateway', help='Gateway local; detectado si hay uno único')
    active.add_argument('--mode', choices=['mitm', 'dns', 'block', 'inspect'], default='mitm')
    active.add_argument('--map', action='append', default=[], dest='mappings', help='dominio=IPv4, repetible')
    active.add_argument('--resolver', help='DNS para las consultas no mapeadas; por defecto gateway')
    active.add_argument('--duration', type=int, default=0, help='Segundos; 0 = hasta Ctrl+C')
    active.add_argument('--show-secrets', action='store_true', help='Mostrar valores HTTP/FTP también en el log')
    active.add_argument('--log', help='Fichero nuevo de eventos JSONL')
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            return menu()
        if args.command == 'recover':
            do_recover()
            return 0
        interfaces = discover_interfaces()
        if args.command == 'interfaces':
            show_interfaces(interfaces)
            if not interfaces:
                out('No hay interfaces compatibles accesibles.')
            return 0
        candidates = [i for i in interfaces if i.name == args.interface and
                      (args.address is None or i.address == args.address)]
        if len(candidates) != 1:
            raise ToolError('Interfaz no disponible o ambigua. Usa interfaces y, si hace falta, --address.')
        interface = candidates[0]
        if args.command == 'scan':
            report = execute_scan(interface, args.cidr)
        else:
            gateway = args.gateway or (interface.gateways[0] if len(interface.gateways) == 1 else None)
            if not gateway:
                raise ToolError('Indica --gateway: no hay un gateway único detectado.')
            report = execute_session(interface, args.target, gateway, mode=args.mode,
                                     mappings=parse_mappings(args.mappings), resolver=args.resolver,
                                     duration=args.duration, show_secrets=args.show_secrets, log_path=args.log)
        if args.output:
            export_report(report, args.output)
        return {'completed': 0, 'cancelled': 130, 'failed': 1, 'stopped': 0, 'cleanup_failed': 1}[report['state']]
    except (ToolError, OSError, ValueError) as exc:
        out(f'Error: {clean(format_error(exc))}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
