"""Bilingual terminal presentation; machine-readable schema keys stay stable."""
import argparse
import os
import sys
from datetime import datetime

LANGUAGE = 'spa'

# Full phrases precede shorter labels so the same vocabulary is used in prompts,
# errors and argparse's command-specific help. Network data is never modified.
PAIRS = [
('Sesiones IPv4 · Kali Linux', 'IPv4 sessions · Kali Linux'),
('Seleccionar interfaz', 'Select interface'), ('Escanear red', 'Scan network'),
('Ver último resultado', 'Show last result'), ('Exportar resultado', 'Export result'),
('Elegir objetivo y gateway', 'Select target and gateway'), ('Sesión ARP / MITM', 'ARP / MITM session'),
('Bloquear IPv4 del objetivo', 'Block target IPv4'), ('Inspeccionar HTTP / FTP + ARP', 'Inspect HTTP / FTP + ARP'),
('Recuperar sesión interrumpida', 'Recover interrupted session'), ('Salir', 'Exit'),
('Ayuda completa con ejemplos', 'Full help with examples'), ('Ayuda completa', 'Full help'), ('Ayuda', 'Help'),
('Idioma de la interfaz', 'Interface language'),
('Ctrl+C detiene y restaura. El tráfico observado no confirma por sí solo la conectividad.',
 'Ctrl+C stops and restores. Observed traffic alone does not confirm connectivity.'),
('Sin respuestas ARP registradas; no demuestra que la red esté vacía.', 'No ARP replies recorded; this does not prove the network is empty.'),
('Aviso: una IP respondió con varias MAC. Revisa las asociaciones.', 'Warning: one IP replied with multiple MACs. Check the mappings.'),
('Bloqueo de IPv4 que atraviesa Kali. IPv6 y tráfico local directo quedan fuera.', 'Blocks IPv4 passing through Kali. IPv6 and direct LAN traffic are outside its scope.'),
('DNS UDP/53. No modifica DNS cifrado, cachés ni certificados HTTPS.', 'DNS UDP/53. Does not change encrypted DNS, caches or HTTPS certificates.'),
('HTTP/FTP en claro, por segmento TCP. Secretos ', 'Plaintext HTTP/FTP, per TCP segment. Secrets '),
('VISIBLES.', 'VISIBLE.'), ('ocultos.', 'hidden.'),
('Sesión recuperada correctamente. Cambios locales restaurados; verifica ARP en los equipos.', 'Session recovered successfully. Local changes restored; verify ARP on the endpoints.'),
('No había ninguna sesión pendiente de recuperar.', 'There was no session pending recovery.'),
('Selecciona primero una interfaz.', 'Select an interface first.'),
('La configuración ha cambiado. Selecciona de nuevo la interfaz.', 'Network configuration changed. Select the interface again.'),
('No hay interfaces Ethernet/Wi-Fi activas con IPv4 accesibles.', 'No accessible active Ethernet/Wi-Fi interfaces with IPv4.'),
('Número (Enter para volver): ', 'Number (Enter to go back): '),
('Selecciona un número de la lista.', 'Select a number from the list.'),
('Todavía no hay resultados.', 'No results yet.'),
('Ruta nueva .json (o .csv para escaneo): ', 'New .json path (or .csv for scans): '),
('IPv4 del objetivo: ', 'Target IPv4: '),
('Selecciona objetivo y gateway con la opción 5.', 'Select target and gateway with option 5.'),
('Dominio=IPv4 (varios separados por coma): ', 'Domain=IPv4 (comma-separated for multiple entries): '),
('DNS para las demás consultas [', 'DNS for other queries ['),
('Mostrar valores de credenciales en terminal/log [s/N]: ', 'Show credential values in terminal/log [y/N]: '),
('Duración en segundos [0 = hasta Ctrl+C]: ', 'Duration in seconds [0 = until Ctrl+C]: '),
('Introduce segundos como entero positivo, o 0.', 'Enter seconds as a positive integer, or 0.'),
('Registro nuevo .jsonl [Enter = sin fichero]: ', 'New .jsonl log [Enter = no file]: '),
('Opción no válida.', 'Invalid option.'), ('Operación cancelada.', 'Operation cancelled.'),
('No hay interfaces compatibles accesibles.', 'No compatible interfaces are accessible.'),
('Indica --gateway: no hay un gateway único detectado.', 'Specify --gateway: no unique gateway was detected.'),
('Interfaz no disponible o ambigua. Usa interfaces y, si hace falta, --address.', 'Unavailable or ambiguous interface. Use interfaces and, if needed, --address.'),
('Usa .json para sesiones; .json o .csv para descubrimiento.', 'Use .json for sessions; .json or .csv for discovery.'),
('ARPveil: sesiones IPv4 de red local.', 'ARPveil: local network IPv4 sessions.'),
('Listar interfaces sin enviar paquetes', 'List interfaces without sending packets'),
('Restaurar cambios de una sesión interrumpida', 'Restore changes from an interrupted session'),
('Descubrir equipos mediante consultas ARP', 'Discover hosts using ARP queries'),
('Sesión ARP, DNS, bloqueo o inspección', 'ARP, DNS, blocking or inspection session'),
('Subred conectada; máximo 4096 direcciones', 'Connected subnet; at most 4096 addresses'),
('Gateway local; detectado si hay uno único', 'Local gateway; detected when unique'),
('dominio=IPv4, repetible', 'domain=IPv4, repeatable'),
('DNS para las consultas no mapeadas; por defecto gateway', 'DNS for unmapped queries; defaults to gateway'),
('Segundos; 0 = hasta Ctrl+C', 'Seconds; 0 = until Ctrl+C'),
('Mostrar valores HTTP/FTP también en el log', 'Show HTTP/FTP values in the log too'),
('Fichero nuevo de eventos JSONL', 'New JSONL event file'),
('IPv4/CIDR local si hay varias en la interfaz', 'Local IPv4/CIDR when an interface has multiple addresses'),
('Fichero de resultado nuevo .json', 'New .json result file'),
('El rango debe estar dentro de la red de la interfaz seleccionada.', 'The range must be inside the selected interface network.'),
('Máximo 4096 direcciones por escaneo. Elige una subred más pequeña con --cidr.', 'At most 4096 addresses per scan. Choose a smaller subnet with --cidr.'),
('Falta iproute2: sudo apt install iproute2', 'Missing iproute2: sudo apt install iproute2'),
('No se pudo consultar la red con ip. Comprueba los permisos de Linux/Android.', 'Unable to query the network with ip. Check Linux/Android permissions.'),
('CIDR IPv4 inválido: indica la dirección de red, por ejemplo 192.168.56.0/24.', 'Invalid IPv4 CIDR: use the network address, for example 192.168.56.0/24.'),
('Sin acceso a paquetes Ethernet en esta interfaz. En Kali prueba con sudo; Kali en Termux sin root puede no disponer de esta capacidad.', 'No Ethernet packet access on this interface. On Kali try sudo; rootless Kali in Termux may lack this capability.'),
('Esta sesión ya se ha iniciado.', 'This session has already started.'),
('Falta Scapy: sudo apt install python3-scapy', 'Missing Scapy: sudo apt install python3-scapy'),
('Dominio inválido; usa nombres exactos, sin URL ni comodines.', 'Invalid domain; use exact names, without URLs or wildcards.'),
('Formato DNS: dominio.test=192.168.1.146', 'DNS format: domain.test=192.168.1.146'),
('Kali, objetivo y gateway deben ser equipos distintos.', 'Kali, target and gateway must be different hosts.'),
('Respuesta ARP con MAC no unicast.', 'ARP response has a non-unicast MAC.'),
('Objetivo y gateway deben ser direcciones IPv4.', 'Target and gateway must be IPv4 addresses.'),
('Objetivo y gateway deben ser hosts de la red seleccionada.', 'Target and gateway must be hosts on the selected network.'),
('Se requiere una dirección unicast del segmento local.', 'A unicast address on the local segment is required.'),
(': se esperaba una MAC única; se recibieron ', ': expected one unique MAC; received '),
('Modo de sesión no válido.', 'Invalid session mode.'),
('El resolver debe ser otro equipo, normalmente el router.', 'The resolver must be another host, usually the router.'),
('Configura al menos un dominio=IPv4 para DNS.', 'Configure at least one domain=IPv4 for DNS.'),
('La duración no puede ser negativa.', 'Duration cannot be negative.'),
('Kali, objetivo y gateway deben tener MAC diferentes; revisa proxy ARP o la red virtual.', 'Kali, target and gateway must have different MACs; check proxy ARP or the virtual network.'),
('No arrancó la captura. Comprueba libpcap y los permisos de red.', 'Capture did not start. Check libpcap and network permissions.'),
('La sesión no puede reiniciarse.', 'The session cannot be restarted.'),
('Límite de 10000 eventos de registro alcanzado.', 'Log limit of 10000 events reached.'),
('La captura terminó de forma inesperada.', 'Capture ended unexpectedly.'),
('Paquetes correctivos enviados; verificar tablas ARP en ambos equipos.', 'Corrective packets sent; verify ARP tables on both endpoints.'),
('Respuesta DNS inválida del resolver', 'Invalid DNS response from resolver'),
('No se puede escribir el registro: ', 'Unable to write the log: '),
('Las sesiones de red requieren sudo/root real.', 'Network sessions require sudo/real root.'),
('Hay una sesión pendiente de restaurar. Ejecuta: sudo python3 arpveil.py recover', 'A session is pending restoration. Run: sudo python3 arpveil.py recover'),
('El registro de recuperación debe pertenecer a root y tener permisos 0600.', 'Recovery journal must belong to root and have permissions 0600.'),
('Registro de recuperación inválido.', 'Invalid recovery journal.'),
('Interfaz/sysctl no compatible.', 'Unsupported interface/sysctl.'),
('DNS requiere conntrack: sudo apt install conntrack', 'DNS requires conntrack: sudo apt install conntrack'),
('Puerto de recuperación inválido.', 'Invalid recovery port.'),
('No se pudo ejecutar ', 'Unable to execute '),
(' debe ser un directorio de root con permisos 0700.', ' must be a root-owned directory with permissions 0700.'),
('Ya hay una sesión activa de ARPveil.', 'An ARPveil session is already active.'),
('No se puede gestionar iptables: ', 'Unable to manage iptables: '),
('No se pudo comprobar conntrack: ', 'Unable to check conntrack: '),
('Regla de recuperación inválida.', 'Invalid recovery rule.'),
('La regla no tiene la etiqueta de esta sesión.', 'The rule does not carry this session tag.'),
('sysctl de recuperación inválido.', 'Invalid recovery sysctl.'),
('Valor sysctl inválido.', 'Invalid sysctl value.'),
('No se pudo limpiar conntrack: ', 'Unable to clean conntrack: '),
(' cambió externamente; no se sobrescribe.', ' changed externally; will not overwrite.'),
('Restauración incompleta: ', 'Incomplete recovery: '), ('Restauración pendiente: ', 'Pending recovery: '),
('Restauración local: ', 'Local recovery: '), ('Socket de captura: ', 'Capture socket: '),
('Socket de envío: ', 'Send socket: '), ('Proxy DNS: ', 'DNS proxy: '), ('Limpieza: ', 'Cleanup: '),
('Captura: ', 'Capture: '), ('Ejecuta: ', 'Run: '), ('No detectado', 'Not detected'), ('no detectado', 'not detected'),
('Guardado: ', 'Saved: '), ('Consultando ', 'Scanning '), (' por ', ' on '),
('. Ctrl+C para cancelar.', '. Ctrl+C to cancel.'), (' consultadas · ', ' queried · '),
(' asociaciones  ', ' mappings  '), ('Interfaz: ', 'Interface: '), ('Objetivo: ', 'Target: '),
('Objetivo ', 'Target '), ('Sesión ', 'Session '), ('Estado: ', 'State: '), ('Red: ', 'Network: '),
('Red [', 'Network ['), (' direcciones', ' addresses'), (' ROL', ' ROLE'),
('[presente, oculto]', '[present, hidden]'), ('[oculto]', '[hidden]'),
('usage: ', 'usage: '),
]


def set_language(value):
    global LANGUAGE
    if value not in ('spa', 'eng'):
        raise ValueError('--lang: spa | eng')
    LANGUAGE = value


def get_language():
    return LANGUAGE


def tr(text):
    if LANGUAGE != 'eng':
        return text
    # One-pass replacement prevents translated output being translated again.
    import re
    mapping = dict(PAIRS)
    pattern = '|'.join(re.escape(key) for key in sorted(mapping, key=len, reverse=True))
    return re.sub(pattern, lambda match: mapping[match.group()], str(text))


def out(*values, **kwargs):
    file = kwargs.get('file', sys.stdout)
    text = kwargs.get('sep', ' ').join(tr(str(v)) for v in values)
    if getattr(file, 'isatty', lambda: False)() and not os.environ.get('NO_COLOR') and os.environ.get('TERM') != 'dumb':
        color = '31' if text.lstrip().startswith(('Error:', '[!]')) else '36' if 'ARPveil' in text else None
        if color:
            text = f'\033[{color}m{text}\033[0m'
    print(text, **kwargs)


def ask(prompt):
    return input(tr(prompt))


def state_label(state):
    names = {'ready': ('Preparada', 'Ready'), 'starting': ('Preparando', 'Preparing'),
             'running': ('Activa', 'Running'), 'stopping': ('Restaurando', 'Restoring'),
             'stopped': ('Finalizada', 'Stopped'), 'completed': ('Completado', 'Completed'),
             'cancelled': ('Cancelado', 'Cancelled'), 'failed': ('Error', 'Failed'),
             'cleanup_failed': ('Restauración incompleta', 'Incomplete cleanup')}
    return names.get(state, (state, state))[LANGUAGE == 'eng']


def format_error(exc):
    if isinstance(exc, FileExistsError):
        return (f'File already exists: {exc.filename}. Choose another name.' if LANGUAGE == 'eng'
                else f'El archivo ya existe: {exc.filename}. Elige otro nombre.')
    if isinstance(exc, PermissionError):
        return (f'Permission denied: {exc.filename or str(exc)}' if LANGUAGE == 'eng'
                else f'Permiso denegado: {exc.filename or str(exc)}')
    return tr(str(exc))


def status_line(report):
    stats = report['stats']
    if LANGUAGE == 'eng':
        return (f"[{state_label(report['state'])}] ARP pairs: {stats['arp_pairs_sent']} | Packets: {stats['packets_observed']}\n"
                f"  DNS changed: {stats['dns_answers_sent']} | Forwarded: {stats.get('dns_forwarded', 0)} | "
                f"HTTP/FTP: {stats['plaintext_events']} | Display dropped: {stats['events_dropped']}")
    return (f"[{state_label(report['state'])}] Pares ARP: {stats['arp_pairs_sent']} | Paquetes: {stats['packets_observed']}\n"
            f"  DNS modificadas: {stats['dns_answers_sent']} | Reenviadas: {stats.get('dns_forwarded', 0)} | "
            f"HTTP/FTP: {stats['plaintext_events']} | Omitidos en pantalla: {stats['events_dropped']}")


def event_text(event):
    kind = event['event']
    eng = LANGUAGE == 'eng'
    if kind == 'dns_forwarded':
        return None
    try:
        timestamp = datetime.fromisoformat(event['time']).astimezone().strftime('%H:%M:%S')
    except (KeyError, ValueError):
        timestamp = '--:--:--'
    prefix = f'[{timestamp}] '
    if kind == 'prepared':
        text = (f"Ready: {event['target']} ↔ {event['gateway']} ({event['mode']})." if eng else
                f"Preparada: {event['target']} ↔ {event['gateway']} ({event['mode']}).")
    elif kind == 'dns_answer_sent':
        text = f"DNS {event['type']} | {event['domain']} → {event['answer']}"
    elif kind == 'arp_restoration_sent':
        text = ('ARP corrective packets sent. Verify endpoint tables.' if eng else
                'Paquetes correctivos ARP enviados. Comprueba las tablas de los equipos.')
    elif kind == 'finished':
        text = ('Session ended: ' if eng else 'Sesión terminada: ') + state_label(event['state'])
    elif kind == 'plaintext':
        endpoint = f"{event['source']} → {event['destination']}"
        if event['protocol'] == 'FTP':
            text = f"FTP | {endpoint} | {event['command']} {tr(event['value'])}"
        else:
            text = f"HTTP | {endpoint}\n  {event['method']} {event['path']} | Host: {event['host']}"
            if event.get('authorization'):
                text += '\n  Authorization: ' + tr(event['authorization'])
            if event.get('basic_decoded'):
                text += '\n  Basic: ' + event['basic_decoded']
            for key, value in event.get('fields', {}).items():
                text += '\n  ' + key + ': ' + tr(value)
    else:
        text = '[!] ' + kind + ': ' + tr(event.get('message', ''))
    # Captured strings cannot inject escape sequences or arbitrary terminal controls.
    return prefix + ''.join(c if c.isprintable() or c == '\n' else '?' for c in text)


class LocalParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault('epilog', 'by EldritchEcho')
        if 'description' in kwargs:
            kwargs['description'] = tr(kwargs['description'])
        super().__init__(*args, **kwargs)

    def add_argument(self, *args, **kwargs):
        if isinstance(kwargs.get('help'), str):
            kwargs['help'] = tr(kwargs['help'])
        return super().add_argument(*args, **kwargs)

    def _print_message(self, message, file=None):
        if message:
            if LANGUAGE == 'spa':
                message = message.replace('usage: ', 'uso: ').replace('options:', 'opciones:').replace('positional arguments:', 'argumentos:')
                message = message.replace('show this help message and exit', 'mostrar esta ayuda y salir').replace("show program's version number and exit", 'mostrar versión y salir')
            out(message.rstrip('\n'), file=file or sys.stdout)

    def error(self, message):
        self.print_usage(sys.stderr)
        if LANGUAGE == 'spa':
            message = message.replace('the following arguments are required:', 'faltan estos argumentos:').replace('unrecognized arguments:', 'argumentos desconocidos:').replace('invalid choice:', 'opción inválida:').replace('choose from', 'elige entre')
        self.exit(2, 'Error: ' + message + '\n')


def help_text(full=False):
    if LANGUAGE == 'eng':
        brief = '''ARPveil 0.3.0 — IPv4 network sessions for Kali Linux
by EldritchEcho

Usage: python3 arpveil.py [--lang spa|eng] [command] [options]
No command: interactive menu. Type eng or spa at the main menu.

  interfaces     List interfaces
  scan           Discover hosts with ARP
  session        Start mitm, dns, block or inspect
  recover        Restore an interrupted session
  -h, --help     Brief help (command -h: command options)
  -hh            Full help with examples
  --version      Version and author

Examples:
  python3 arpveil.py --lang eng
  sudo python3 arpveil.py scan -i eth0
  sudo python3 arpveil.py session -i eth0 -t 192.168.1.143 --mode mitm
  sudo python3 arpveil.py recover

Active sessions require root. Ctrl+C stops and restores.'''
        extra = '''

MENU
1 Interface · 2 Scan · 3 Result · 4 Export · 5 Target/gateway
6 ARP MITM · 7 DNS · 8 IPv4 block · 9 HTTP/FTP · 10 Recovery · 0 Exit
eng/spa switches language at the main menu without losing the selection.
Language lasts for this process; default is Spanish. Logs keep stable schema keys.

SCAN
-i/--interface NAME (required); --address LOCAL_IP/PREFIX for multiple addresses.
--cidr NETWORK/PREFIX: connected subset, at most 4096 addresses.
-o/--output NEW.json or NEW.csv. Existing files are never overwritten.

SESSION
-i/--interface NAME and -t/--target IPv4 are required.
-g/--gateway IPv4: optional if one gateway is detected.
--address LOCAL_IP/PREFIX: choose local address when ambiguous.
--mode mitm|dns|block|inspect (default: mitm).
--duration SECONDS: 0 until Ctrl+C; positive values stop automatically.
--log NEW.jsonl: event log; --output NEW.json: final summary.
--show-secrets: reveal HTTP/FTP credentials in terminal AND event log.
--map DOMAIN=IPv4: DNS mapping; repeat for more domains.
--resolver IPv4: upstream DNS for other queries (default: gateway).

DNS EXAMPLE
sudo python3 arpveil.py --lang eng session -i eth0 -t 192.168.1.143 \\
  --mode dns --map demo.test=192.168.1.146 --resolver 192.168.1.1 --duration 120

INSPECTION EXAMPLE
sudo python3 arpveil.py --lang eng session -i eth0 -t 192.168.1.143 \\
  --mode inspect --duration 60 --log inspection.jsonl -o result.json

SCOPE
ARP: target and gateway on the same Ethernet/Wi-Fi IPv4 segment.
DNS: UDP/53, exact A mappings and AAAA NODATA; no encrypted DNS or TLS bypass.
Block: forwarded IPv4 only; IPv6 and direct LAN traffic are outside its scope.
Inspection: plaintext HTTP/80 and FTP/21, up to 4 KiB per TCP segment.
No TCP stream reassembly: fragmented requests may be missed.
Forwarded DNS queries are aggregated on screen; JSONL keeps individual events.

RECOVERY
Ctrl+C/SIGTERM performs cleanup. After kill -9, run sudo python3 arpveil.py recover.
Do not remove /run/arp-project/session.json before recovery.
Corrective ARP transmission does not guarantee endpoint acceptance.
Rootless Termux may lack required kernel capabilities.

DEPENDENCIES
sudo apt install python3 python3-scapy iproute2 iptables conntrack tcpdump

EXIT CODES
0 completed/stopped · 1 error · 2 invalid arguments · 130 cancelled scan.
NO_COLOR=1 disables terminal colors. See README.md and PRUEBAS.md.'''
    else:
        brief = '''ARPveil 0.3.0 — Sesiones de red IPv4 para Kali Linux
by EldritchEcho

Uso: python3 arpveil.py [--lang spa|eng] [comando] [opciones]
Sin comando: menú interactivo. Escribe eng o spa en el menú principal.

  interfaces     Listar interfaces
  scan           Descubrir equipos mediante ARP
  session        Iniciar mitm, dns, block o inspect
  recover        Restaurar una sesión interrumpida
  -h, --help     Ayuda breve (comando -h: opciones del comando)
  -hh            Ayuda completa con ejemplos
  --version      Versión y autor

Ejemplos:
  python3 arpveil.py --lang eng
  sudo python3 arpveil.py scan -i eth0
  sudo python3 arpveil.py session -i eth0 -t 192.168.1.143 --mode mitm
  sudo python3 arpveil.py recover

Las sesiones activas requieren root. Ctrl+C detiene y restaura.'''
        extra = '''

MENÚ
1 Interfaz · 2 Escaneo · 3 Resultado · 4 Exportar · 5 Objetivo/gateway
6 ARP MITM · 7 DNS · 8 Bloqueo IPv4 · 9 HTTP/FTP · 10 Recuperar · 0 Salir
eng/spa cambia el idioma en el menú principal conservando la selección.
El idioma dura durante este proceso; por defecto castellano.
Los registros mantienen claves estables para poder procesarlos.

ESCANEO
-i/--interface NOMBRE (obligatorio); --address IP_LOCAL/PREFIJO si hay varias IP.
--cidr RED/PREFIJO: subred conectada, máximo 4096 direcciones.
-o/--output NUEVO.json o NUEVO.csv. No sobrescribe ficheros existentes.

SESIÓN
-i/--interface NOMBRE y -t/--target IPv4 son obligatorios.
-g/--gateway IPv4: opcional si se detecta un único gateway.
--address IP_LOCAL/PREFIJO: elegir dirección local si hay varias.
--mode mitm|dns|block|inspect (por defecto mitm).
--duration SEGUNDOS: 0 hasta Ctrl+C; un valor positivo detiene automáticamente.
--log NUEVO.jsonl: eventos; --output NUEVO.json: resumen final.
--show-secrets: muestra credenciales HTTP/FTP en pantalla Y en el registro.
--map DOMINIO=IPv4: asociación DNS; repetible para varios dominios.
--resolver IPv4: DNS para las demás consultas (por defecto el gateway).

EJEMPLO DNS
sudo python3 arpveil.py session -i eth0 -t 192.168.1.143 \\
  --mode dns --map demo.test=192.168.1.146 --resolver 192.168.1.1 --duration 120

EJEMPLO INSPECCIÓN
sudo python3 arpveil.py session -i eth0 -t 192.168.1.143 \\
  --mode inspect --duration 60 --log inspeccion.jsonl -o resultado.json

ALCANCE
ARP: objetivo y gateway en el mismo segmento Ethernet/Wi-Fi IPv4.
DNS: UDP/53, dominios exactos A y AAAA NODATA; no intercepta DNS cifrado ni TLS.
Bloqueo: IPv4 reenviado; no IPv6 ni tráfico directo de la LAN.
Inspector: HTTP/80 y FTP/21 en claro, hasta 4 KiB por segmento TCP.
No reconstruye flujos TCP: puede no detectar solicitudes fragmentadas.
Las consultas DNS reenviadas se agrupan en pantalla; el JSONL conserva eventos.

RECUPERACIÓN
Ctrl+C/SIGTERM ejecuta la limpieza. Tras kill -9: sudo python3 arpveil.py recover.
No borres /run/arp-project/session.json antes de recuperar.
Enviar correcciones ARP no garantiza que los equipos las acepten.
Termux sin root puede carecer de las capacidades de kernel necesarias.

DEPENDENCIAS
sudo apt install python3 python3-scapy iproute2 iptables conntrack tcpdump

CÓDIGOS DE SALIDA
0 completado/finalizado · 1 error · 2 argumentos inválidos · 130 escaneo cancelado.
NO_COLOR=1 desactiva los colores. Más detalles en README.md y PRUEBAS.md.'''
    return brief + (extra if full else '')
