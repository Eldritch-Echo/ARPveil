# ARPveil

[Castellano — ir directamente](#castellano)
<a id="english"></a>

**ARP discovery, MITM sessions and traffic inspection from your terminal.**  
**by EldritchEcho** · Version 0.3.0 · Kali Linux · Python 3

ARPveil is a terminal tool for exploring IPv4 local networks and demonstrating how ARP-based interception works. It combines host discovery, controlled MITM sessions, DNS overrides, targeted IPv4 blocking and basic plaintext HTTP/FTP inspection in an interactive menu or command-line workflow.

Designed for security labs, authorized assessments and practical demonstrations. Use it only on networks and devices you own or have explicit permission to test.

### Features

- Discover IPv4 hosts and their MAC addresses on a connected subnet.
- Select a network interface, target and gateway explicitly.
- Run bidirectional ARP spoofing sessions with IPv4 forwarding.
- Override DNS answers for exact domain names and forward other queries to a resolver.
- Temporarily block the target's forwarded IPv4 traffic.
- Inspect supported plaintext HTTP requests and FTP authentication commands, with sensitive values hidden by default.
- Stop sessions after a chosen duration or with `Ctrl+C`.
- Restore session changes and attempt ARP correction on exit; recover pending changes after a forced termination.
- Export scan results as JSON/CSV, session summaries as JSON and events as JSONL.
- Switch between English and Spanish without losing the current menu selections.

### Requirements and installation

The intended platform is **Kali Linux**, with an active Ethernet or Wi-Fi interface, an IPv4 address and access to raw packet sockets. The target, gateway and Kali interface must be on the same local network segment.

Download this repository using **Code → Download ZIP**, extract it and open a terminal in the directory containing `arpveil.py`. Keep the `arp_tool` directory alongside the launcher.

Install the dependencies:

```bash
sudo apt update
sudo apt install -y python3 python3-scapy iproute2 iptables conntrack tcpdump
```

`tcpdump` supplies the libpcap dependency used for capture filters; ARPveil does not launch tcpdump itself. Active network operations and recovery require root privileges. Help and version commands do not.

Start the interactive menu in English:

```bash
sudo python3 arpveil.py --lang eng
```

For a virtual lab, configure the VMs so they share a layer-2 network with the gateway. Do not assume separate NAT adapters provide that connectivity.

Kali under Termux/PRoot or NetHunter Rootless is **not supported**: simulated root does not provide the required kernel capabilities. A rooted mobile setup also depends on its kernel and interface access and is not a validated platform.

### Interactive workflow

1. Select the interface with option **1**.
2. Discover hosts with option **2**.
3. Select the target and gateway with option **5**.
4. Choose a session mode, its duration and an optional event log.
5. Stop with `Ctrl+C` or let the duration expire, then export results with option **4**.

| Option | Action |
| --- | --- |
| 1 | Select interface |
| 2 | Scan network |
| 3 | Show the latest result |
| 4 | Export the latest result |
| 5 | Select target and gateway |
| 6 | ARP / MITM session |
| 7 | DNS + ARP |
| 8 | Block the target's forwarded IPv4 traffic |
| 9 | Inspect plaintext HTTP / FTP + ARP |
| 10 | Recover an interrupted session |
| 0 | Exit |

Enter `eng` or `spa` at the main menu to change language. Spanish is the default; the selected language lasts for the current process. `-h` and `-hh` also work at the main menu.

A duration of `0` means “until stopped with Ctrl+C”. The menu is occupied while a session runs.

### Help and command-line options

```bash
python3 arpveil.py --version
python3 arpveil.py --lang eng -h
python3 arpveil.py --lang eng -hh
python3 arpveil.py --lang eng session -h
python3 arpveil.py --lang eng scan -h
```

`-h` shows brief help; `-hh` or `--help-full` shows the full guide. Subcommand `-h` lists that command's arguments.

| Argument | Purpose |
| --- | --- |
| `--lang spa\|eng` | Interface language |
| `-i`, `--interface` | Interface name; required for `scan` and `session` |
| `--address IP/prefix` | Select a specific local IPv4 address if the interface has several |
| `--cidr NETWORK/prefix` | Connected subnet to scan; maximum 4096 addresses |
| `-t`, `--target` | Target IPv4; required for `session` |
| `-g`, `--gateway` | Gateway IPv4; auto-detected only when there is one unambiguous gateway |
| `--mode mitm\|dns\|block\|inspect` | Session mode; default: `mitm` |
| `--map DOMAIN=IPv4` | Exact DNS mapping; repeat for multiple domains |
| `--resolver IPv4` | Resolver for unmapped DNS queries; default: gateway |
| `--duration SECONDS` | Session duration; default: `0` |
| `--log FILE.jsonl` | New event log file |
| `--show-secrets` | Show detected credential values in the terminal and event log |
| `-o`, `--output` | New result file: JSON, or CSV for scans |

Arguments apply to their respective subcommands; consult `scan -h` or `session -h` for the accepted combinations.

### Examples

These examples use a sample lab. Replace the interface and addresses with your own:

| Role | Address |
| --- | --- |
| Kali interface | `eth0` — `192.168.1.146/24` |
| Target | `192.168.1.143` |
| Gateway / DNS resolver | `192.168.1.1` |

**List interfaces and discover hosts:**

```bash
python3 arpveil.py interfaces
sudo python3 arpveil.py scan -i eth0 --cidr 192.168.1.0/24 -o hosts.csv
```

**Run a 60-second MITM session with an event log and a summary:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode mitm --duration 60 --log mitm.jsonl -o mitm.json
```

**Resolve a lab domain to Kali and forward other queries:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode dns --map demo.test=192.168.1.146 \
  --resolver 192.168.1.1 --duration 120
```

From the Windows target, test it with:

```powershell
nslookup -type=A demo.test 192.168.1.1
```

Mappings accept domain names, not URLs or wildcards. DNS redirection does not start a web server: to serve a demonstration page, run a separate HTTP server at the mapped address. It does not bypass HTTPS certificates.

**Inspect supported plaintext traffic, with secrets hidden:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode inspect --duration 120 --log inspection.jsonl
```

Add `--show-secrets` to reveal supported credential values, including in the JSONL file. Use dummy credentials for demonstrations.

**Temporarily block forwarded IPv4 traffic:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode block --duration 20
```

### Reading the counters

- **Packets:** observed IPv4 traffic involving the target; this alone does not prove connectivity or successful forwarding.
- **ARP pairs:** pairs of ARP announcements sent to the target and gateway.
- **DNS modified / forwarded:** queries handled by the DNS module in `dns` mode. “Forwarded” does not count general network traffic.
- **HTTP/FTP:** supported plaintext events detected in `inspect` mode.
- **Omitted on screen:** events dropped from the bounded display queue when it cannot keep up.

In `mitm` mode, DNS and HTTP/FTP counters can remain at zero while thousands of packets pass through. It does not display browsing history or decrypt searches. Use a separate packet analyzer such as Wireshark for packet-level inspection.

### Exports and logs

| Format | Contents |
| --- | --- |
| Scan JSON / CSV | Discovered hosts, IP/MAC associations and scan metadata |
| Session JSON | Mode, peers, state, counters and cleanup errors |
| JSONL | Individual session events, including supported HTTP/FTP events in inspection mode |

Output files must be new: existing files are never overwritten. Files are created with private permissions (`0600`); when run with `sudo`, they normally belong to root. Event logs are limited to 10,000 events; reaching the limit stops the session.

Sensitive values are hidden by default, but this is not full anonymization: hostnames, paths, usernames and field names may still identify data. Session summaries do not include the captured HTTP/FTP event contents. ARPveil does not export PCAP files.

Screen timestamps use local time; event logs use UTC. JSON/CSV field names remain stable across interface languages. Set `NO_COLOR=1` to disable terminal colors.

### Cleanup and recovery

`Ctrl+C`, `SIGTERM` and normal expiry request cleanup: stop capture, send corrective ARP packets and restore the session's firewall rules and network settings. Preparation may take a few seconds before cancellation completes.

After a forced process termination, run:

```bash
sudo python3 arpveil.py recover
```

Only one active session is allowed per machine. Recovery state is kept in `/run/arp-project/session.json`; **the legacy internal path is intentional** and preserves compatibility with earlier versions. Do not delete it before recovery. Failed cleanup retains pending state for another recovery attempt.

`SIGKILL`, power loss or VM shutdown cannot perform immediate cleanup. The `/run` journal does not survive reboot. Verify the target's gateway MAC after recovery, for example with `arp -a` on Windows: sending corrective packets does not guarantee remote hosts accepted them.

### Scope and limitations

- IPv4 on a local Ethernet/Wi-Fi segment only; no IPv6 or layer-3 tunnel support.
- DNS handling supports UDP/53, not TCP DNS, DoH or DoT. Client caches can affect tests. Mapped A queries return the configured IPv4; mapped AAAA queries receive NODATA.
- HTTP inspection covers HTTP/1.x requests on port 80, Basic authorization and URL-encoded forms. FTP inspection covers USER/PASS on port 21.
- Inspection examines up to 4 KiB per TCP segment without stream reassembly. Fragmented messages can be missed; retransmissions can produce duplicate events.
- HTTPS, FTPS, SSH and other encrypted protocols are not decrypted.
- Blocking applies to forwarded IPv4 traffic through Kali, not every possible path: IPv6, direct LAN traffic and services on Kali may remain reachable.
- ARP protection, independent firewall rules, VPNs and unusual routing can prevent interception or forwarding. The tool manages its own tagged iptables rules; it does not flush the firewall.
- The DNS proxy is sequential and intended for modest lab workloads, not production DNS service.
- For DNS mode on an interface with multiple IPv4 addresses, use its primary IPv4 address.

### Troubleshooting

| Symptom | Check |
| --- | --- |
| No compatible interface | Interface is up, has IPv4 and is Ethernet/Wi-Fi; check `ip -br address` |
| No hosts or target resolution fails | Correct subnet, VM network mode and local layer-2 reachability |
| Permission or capture error | Use `sudo`; verify Scapy/libpcap dependencies and real raw-socket access |
| DNS mapping seems ignored | Query the exact domain explicitly with `nslookup`; check cache and encrypted DNS use |
| HTTPS page does not show the replacement site | Expected: DNS mapping does not replace a valid TLS certificate |
| Output file already exists | Choose a new filename |
| Pending session prevents startup | Run `sudo python3 arpveil.py recover` and inspect any reported errors |

### Development and acknowledgments

Run the automated tests from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

Tests cover parsing, packet construction, DNS behavior, inspection, UI and simulated network rollback. They do not replace validation in a real lab. Practical checks have been performed with Kali Linux and a Windows 11 VirtualBox target.

The source is organized under `arp_tool`: `core.py` (discovery), `packets.py` (packets and parsing), `system.py` (network changes and recovery), `session.py` (session lifecycle), `cli.py` (commands/menu) and `ui.py` (languages/help).


**by EldritchEcho**

---

<a id="castellano"></a>

[Back to English](#english)

**Descubrimiento ARP, sesiones MITM e inspección de tráfico desde la terminal.**

ARPveil es una herramienta de terminal para explorar redes locales IPv4 y demostrar cómo funciona la interceptación mediante ARP. Reúne descubrimiento de equipos, sesiones MITM controladas, modificación de respuestas DNS, bloqueo IPv4 de un objetivo e inspección básica de HTTP/FTP en claro, mediante un menú interactivo o comandos directos.

Pensada para laboratorios de ciberseguridad, evaluaciones autorizadas y demostraciones prácticas. Utilízala únicamente en redes y equipos propios o con permiso explícito para realizar las pruebas.

### Funciones

- Descubrir equipos IPv4 y sus direcciones MAC en una subred conectada.
- Seleccionar expresamente interfaz, objetivo y gateway.
- Ejecutar sesiones de suplantación ARP bidireccional con reenvío IPv4.
- Modificar respuestas DNS para dominios exactos y reenviar las demás consultas a un resolver.
- Bloquear temporalmente el tráfico IPv4 reenviado del objetivo.
- Inspeccionar solicitudes HTTP y comandos de autenticación FTP compatibles en claro, con valores sensibles ocultos por defecto.
- Detener sesiones tras una duración elegida o mediante `Ctrl+C`.
- Restaurar cambios y enviar correcciones ARP al terminar; recuperar cambios pendientes tras un cierre forzado.
- Exportar escaneos en JSON/CSV, resúmenes de sesión en JSON y eventos en JSONL.
- Cambiar entre castellano e inglés conservando las selecciones del menú.

### Requisitos e instalación

La plataforma prevista es **Kali Linux**, con una interfaz Ethernet o Wi-Fi activa, una dirección IPv4 y acceso real a sockets de paquetes. El objetivo, el gateway y la interfaz de Kali deben compartir el mismo segmento de red local.

Descarga este repositorio mediante **Code → Download ZIP**, descomprímelo y abre una terminal en la carpeta que contiene `arpveil.py`. Mantén el directorio `arp_tool` junto al lanzador.

Instala las dependencias:

```bash
sudo apt update
sudo apt install -y python3 python3-scapy iproute2 iptables conntrack tcpdump
```

`tcpdump` aporta la dependencia libpcap utilizada para los filtros de captura; ARPveil no ejecuta tcpdump. Las operaciones activas de red y la recuperación requieren privilegios de root. Las ayudas y la consulta de versión no los necesitan.

Inicia el menú interactivo:

```bash
sudo python3 arpveil.py
```

En un laboratorio virtual, configura las máquinas para que compartan una red de capa 2 con el gateway. No des por hecho que adaptadores NAT separados proporcionan esa conectividad.

Kali bajo Termux/PRoot o NetHunter Rootless **no está soportado**: el root simulado no proporciona las capacidades necesarias del kernel. Un móvil rooteado también depende de su kernel y del acceso a sus interfaces; no es una plataforma validada.

### Flujo de uso interactivo

1. Selecciona la interfaz con la opción **1**.
2. Descubre equipos con la opción **2**.
3. Selecciona objetivo y gateway con la opción **5**.
4. Elige un modo de sesión, su duración y un registro de eventos opcional.
5. Detén la sesión con `Ctrl+C` o espera a que finalice; después exporta con la opción **4**.

| Opción | Acción |
| --- | --- |
| 1 | Seleccionar interfaz |
| 2 | Escanear red |
| 3 | Ver último resultado |
| 4 | Exportar último resultado |
| 5 | Elegir objetivo y gateway |
| 6 | Sesión ARP / MITM |
| 7 | DNS + ARP |
| 8 | Bloquear el tráfico IPv4 reenviado del objetivo |
| 9 | Inspeccionar HTTP / FTP en claro + ARP |
| 10 | Recuperar una sesión interrumpida |
| 0 | Salir |

Escribe `eng` o `spa` en el menú principal para cambiar el idioma. El castellano es el predeterminado; la selección dura durante la ejecución actual. También puedes escribir `-h` y `-hh` en el menú principal.

Una duración de `0` significa «hasta detener con Ctrl+C». El menú permanece ocupado mientras se ejecuta una sesión.

### Ayudas y opciones por terminal

```bash
python3 arpveil.py --version
python3 arpveil.py -h
python3 arpveil.py -hh
python3 arpveil.py session -h
python3 arpveil.py scan -h
sudo python3 arpveil.py --lang eng
```

`-h` muestra una ayuda breve; `-hh` o `--help-full`, la guía completa. La ayuda `-h` de cada subcomando enumera sus argumentos.

| Argumento | Función |
| --- | --- |
| `--lang spa\|eng` | Idioma de la interfaz |
| `-i`, `--interface` | Interfaz; obligatoria en `scan` y `session` |
| `--address IP/prefijo` | Seleccionar una IPv4 local concreta si la interfaz tiene varias |
| `--cidr RED/prefijo` | Subred conectada que se escaneará; máximo 4096 direcciones |
| `-t`, `--target` | IPv4 objetivo; obligatoria en `session` |
| `-g`, `--gateway` | IPv4 del gateway; se detecta automáticamente solo si hay uno inequívoco |
| `--mode mitm\|dns\|block\|inspect` | Modo de sesión; predeterminado: `mitm` |
| `--map DOMINIO=IPv4` | Asociación DNS exacta; repetible para varios dominios |
| `--resolver IPv4` | DNS para consultas no mapeadas; predeterminado: gateway |
| `--duration SEGUNDOS` | Duración; predeterminada: `0` |
| `--log FICHERO.jsonl` | Nuevo registro de eventos |
| `--show-secrets` | Mostrar los valores de credenciales detectados en terminal y registro |
| `-o`, `--output` | Nuevo fichero de resultados: JSON, o CSV para escaneos |

Los argumentos corresponden a sus respectivos subcomandos; consulta `scan -h` o `session -h` para ver las combinaciones admitidas.

### Ejemplos

Los siguientes comandos utilizan un laboratorio de ejemplo. Sustituye la interfaz y las direcciones por las de tu entorno:

| Función | Dirección |
| --- | --- |
| Interfaz de Kali | `eth0` — `192.168.1.146/24` |
| Objetivo | `192.168.1.143` |
| Gateway / resolver DNS | `192.168.1.1` |

**Listar interfaces y descubrir equipos:**

```bash
python3 arpveil.py interfaces
sudo python3 arpveil.py scan -i eth0 --cidr 192.168.1.0/24 -o equipos.csv
```

**Sesión MITM de 60 segundos con registro y resumen:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode mitm --duration 60 --log mitm.jsonl -o mitm.json
```

**Resolver un dominio de laboratorio hacia Kali y reenviar las demás consultas:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode dns --map demo.test=192.168.1.146 \
  --resolver 192.168.1.1 --duration 120
```

Desde el Windows objetivo, comprueba la resolución:

```powershell
nslookup -type=A demo.test 192.168.1.1
```

Las asociaciones admiten dominios, no URLs ni comodines. La redirección DNS no inicia un servidor web: para servir una página de demostración, ejecuta un servidor HTTP aparte en la dirección indicada. Tampoco evita la validación de certificados HTTPS.

**Inspeccionar tráfico compatible en claro, ocultando los secretos:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode inspect --duration 120 --log inspeccion.jsonl
```

Añade `--show-secrets` para mostrar los valores de credenciales compatibles, también en el JSONL. Utiliza credenciales ficticias en las demostraciones.

**Bloquear temporalmente el tráfico IPv4 reenviado:**

```bash
sudo python3 arpveil.py session -i eth0 \
  -t 192.168.1.143 -g 192.168.1.1 \
  --mode block --duration 20
```

### Interpretación de los contadores

- **Paquetes:** tráfico IPv4 observado relacionado con el objetivo; por sí solo no demuestra conectividad ni reenvío correcto.
- **Pares ARP:** parejas de anuncios ARP enviados al objetivo y al gateway.
- **DNS modificadas / reenviadas:** consultas gestionadas por el módulo DNS en modo `dns`. «Reenviadas» no contabiliza el tráfico general de red.
- **HTTP/FTP:** eventos compatibles en claro detectados en modo `inspect`.
- **Omitidos en pantalla:** eventos descartados de la cola visual acotada cuando no puede seguir el ritmo.

En modo `mitm`, los contadores DNS y HTTP/FTP pueden seguir a cero aunque pasen miles de paquetes. Este modo no muestra un historial de navegación ni descifra búsquedas. Para inspeccionar paquetes individualmente, utiliza un analizador aparte, como Wireshark.

### Exportación y registros

| Formato | Contenido |
| --- | --- |
| JSON / CSV de escaneo | Equipos descubiertos, asociaciones IP/MAC y metadatos del escaneo |
| JSON de sesión | Modo, extremos, estado, contadores y errores de limpieza |
| JSONL | Eventos individuales, incluidos los HTTP/FTP compatibles en modo de inspección |

Los ficheros de salida deben ser nuevos: no se sobrescriben archivos existentes. Se crean con permisos privados (`0600`); al ejecutar con `sudo`, normalmente pertenecen a root. Los registros tienen un límite de 10 000 eventos; alcanzarlo detiene la sesión.

Los valores sensibles se ocultan por defecto, pero no es una anonimización completa: dominios, rutas, usuarios y nombres de campos pueden contener información identificable. Los resúmenes de sesión no incluyen el contenido de los eventos HTTP/FTP capturados. ARPveil no exporta ficheros PCAP.

Las horas en pantalla utilizan la zona horaria local; los registros, UTC. Los nombres de campos JSON/CSV permanecen estables al cambiar de idioma. Usa `NO_COLOR=1` para desactivar los colores.

### Limpieza y recuperación

`Ctrl+C`, `SIGTERM` y el fin de la duración solicitan la limpieza: detener captura, enviar correcciones ARP y restaurar las reglas y ajustes de red de la sesión. Durante la preparación, la cancelación puede tardar unos segundos en completarse.

Después de una terminación forzada del proceso, ejecuta:

```bash
sudo python3 arpveil.py recover
```

Solo se permite una sesión activa por equipo. El estado de recuperación se guarda en `/run/arp-project/session.json`; **la ruta interna antigua se conserva intencionadamente** para mantener la compatibilidad. No la borres antes de recuperar la sesión. Si la limpieza falla, el estado pendiente se mantiene para poder reintentarla.

`SIGKILL`, una pérdida de alimentación o el apagado de la VM impiden la limpieza inmediata. El registro de `/run` no sobrevive al reinicio. Verifica la MAC del gateway en el objetivo tras recuperar, por ejemplo con `arp -a` en Windows: enviar correcciones no garantiza que los equipos remotos las acepten.

### Alcance y limitaciones

- Solo IPv4 en un segmento local Ethernet/Wi-Fi; sin soporte IPv6 ni túneles de capa 3.
- El módulo DNS trabaja con UDP/53, no con DNS TCP, DoH ni DoT. Las cachés del cliente pueden afectar a las pruebas. Las consultas A mapeadas reciben la IPv4 configurada; las AAAA mapeadas reciben NODATA.
- La inspección HTTP reconoce solicitudes HTTP/1.x en el puerto 80, autorización Basic y formularios URL-encoded. La inspección FTP reconoce USER/PASS en el puerto 21.
- Se examinan hasta 4 KiB por segmento TCP, sin reconstrucción de flujos. Los mensajes fragmentados pueden pasar inadvertidos y las retransmisiones pueden duplicar eventos.
- No se descifran HTTPS, FTPS, SSH ni otros protocolos cifrados.
- El bloqueo afecta al IPv4 reenviado a través de Kali, no a todas las rutas posibles: IPv6, tráfico directo de la LAN y servicios del propio Kali pueden seguir accesibles.
- Las protecciones ARP, reglas de firewall independientes, VPN y rutas especiales pueden impedir la interceptación o el reenvío. La herramienta gestiona sus propias reglas iptables etiquetadas; no vacía el firewall.
- El proxy DNS es secuencial y está pensado para cargas modestas de laboratorio, no como servicio DNS de producción.
- En modo DNS, utiliza la IPv4 primaria si la interfaz tiene varias direcciones.

### Resolución de problemas

| Síntoma | Qué comprobar |
| --- | --- |
| No aparecen interfaces compatibles | Interfaz activa, con IPv4 y Ethernet/Wi-Fi; consulta `ip -br address` |
| No aparecen equipos o falla la resolución del objetivo | Subred correcta, configuración de las VM y conectividad local de capa 2 |
| Error de permisos o captura | Ejecuta con `sudo`; comprueba Scapy/libpcap y acceso real a sockets de paquetes |
| La asociación DNS parece ignorarse | Consulta el dominio exacto con `nslookup`; revisa caché y DNS cifrado |
| HTTPS no muestra la página de sustitución | Es lo esperado: cambiar DNS no sustituye un certificado TLS válido |
| El fichero de salida ya existe | Elige otro nombre |
| Una sesión pendiente impide iniciar | Ejecuta `sudo python3 arpveil.py recover` y revisa los errores indicados |

### Desarrollo y agradecimientos

Ejecuta las pruebas automatizadas desde la raíz del repositorio:

```bash
python3 -m unittest discover -s tests -v
```

Las pruebas cubren análisis de datos, construcción de paquetes, DNS, inspección, interfaz y restauración de red simulada. No sustituyen las pruebas en un laboratorio real. Se han realizado comprobaciones prácticas con Kali Linux y un objetivo Windows 11 en VirtualBox.

El código se organiza en `arp_tool`: `core.py` (descubrimiento), `packets.py` (paquetes y análisis), `system.py` (cambios de red y recuperación), `session.py` (ciclo de sesión), `cli.py` (comandos y menú) y `ui.py` (idiomas y ayudas).


**by EldritchEcho**
