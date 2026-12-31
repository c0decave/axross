# MCP-Server — ausführlich

Axross kann als [Model Context Protocol](https://modelcontextprotocol.io)
(MCP) Server laufen, sodass ein LLM-Client (Claude Desktop, Cline,
ein eigener Agent) über eine JSON-RPC-Tool-Fläche auf einem lokalen
Verzeichnisbaum arbeitet. Der CLI-Server (`axross --mcp-server`, stdio
oder HTTP) bedient das lokale Dateisystem (`LocalFS`), begrenzt auf die
MCP-Root. Optionale **Capability-Gruppen** (`--mcp-tools`, §9) fügen
Metadaten, den Duplicate Finder, Archive (packen, auflisten, entpacken), Verschlüsselung,
den Search-Index, Dateityp-Erkennung, Transfers zwischen Backends,
gespeicherte Connection-Profile als weitere Backends und die
Extension-Liste hinzu. Ein maschinenlesbares Manifest aller Tools
liefert `axross --mcp-list-tools` bzw. [`mcp-tools.json`](mcp-tools.json)
(§9.7).

Der Server spricht die MCP-Revisionen **2025-11-25**, **2025-06-18** und
**2024-11-05**: `initialize` antwortet mit der Revision des Clients, wenn
sie eine davon ist, sonst mit der neuesten. Ab 2025-06-18 bekommt eine
Session Titel und Annotationen der Tools (`readOnlyHint`,
`destructiveHint`, `idempotentHint`, `openWorldHint`), `outputSchema` und
`structuredContent` und auf HTTP den Header `MCP-Protocol-Version`; ab
2025-11-25 kommen abgelehnte Argumente als Tool-Fehler (`isError`) statt
als -32602 zurück. Einzelheiten: [MCP.md §1.4](MCP.md#14-protocol-revisions).

Ohne GUI: das Paket **axross-headless-mcp** (`pip install axross-headless-mcp`, ohne PyQt6)
ist dieser Server mit denselben Flags, stdio als Vorgabe; das Image
`ghcr.io/c0decave/axross-headless-mcp` ist er im Container
([MCP.md §1.3](MCP.md#13-without-the-gui-axross-headless-mcp-and-the-docker-image)).
Beide erscheinen mit jedem Release, und der Server steht in der offiziellen
MCP-Registry als `io.github.c0decave/axross-headless-mcp`.
Die Meldungen folgen der Sprache der Locale (de, en, es, pl), sonst Deutsch (etwa
unter cron ohne `LANG`); Englisch bekommst du mit `--lang en` oder `AXROSS_LANG=en`.

Sprachen: [English](MCP.md) · **Deutsch** · [Español](MCP_es.md)

---

## 1. Transporte

### 1.1 Stdio

```bash
# Read-only; LocalFS, MCP-Root per Default $HOME (änderbar mit --mcp-root):
axross --mcp-server

# Per Env-Var (gleiches Verhalten):
AXROSS_MCP=1 axross

# Die neun Schreib-Tools (write_file, restore_file_version, create_directory,
# delete_path, move_path, copy_file, copy_tree, create_link,
# set_permissions). Path-Traversal gekappt an einer
# gewählten Wurzel. AXROSS_MCP_WRITE=1 ist das Env-Var-Gegenstück:
axross --mcp-server --mcp-write --mcp-root ~/data

# Script-Tools (list_scripts, get_script_api, read_script, write_script,
# delete_script, run_script) – nur stdio:
axross --mcp-server --mcp-allow-scripts

# Capability-Gruppen (§9); AXROSS_MCP_TOOLS=metadata,archive ist das
# Env-Var-Gegenstück, 'all' schaltet jede Gruppe außer adb ein ('all,adb': jede):
axross --mcp-server --mcp-tools metadata,filetype
axross --mcp-server --mcp-write --mcp-root ~/data --mcp-tools all

# Befehle und Scripts auf entfernten Hosts (§9.8): ein eigenes Opt-in,
# das 'all' nicht einschließt; keine Env-Variable dafür:
axross --mcp-server --mcp-tools remote,exec --mcp-allow-exec

# Das Tool-Manifest (JSON) zu einem Satz Flags ausgeben, nichts starten:
axross --mcp-list-tools --mcp-tools all,adb --mcp-write
```

`--mcp-write` ohne `--mcp-root` wird verweigert (Exit 2): die
Default-Root ist das Home-Verzeichnis, und das ist zu weit, um
beschreibbar zu sein. Ein `--mcp-root`, den es nicht gibt, wird
verweigert (Exit 2). Eine unbekannte `--mcp-tools`-Gruppe wird
verweigert (Exit 2), mit einer stderr-Zeile, die die gültigen Gruppen
nennt.

`AXROSS_MCP=1` startet den Server nur ohne `--script`: ein
ausdrückliches `axross --script DATEI` führt das Skript aus (die
Variable erbt alles, was die Umgebung des Clients startet), und
`--script` zusammen mit `--mcp-server`, `--mcp-http` oder
`--mcp-list-tools` wird verweigert (Exit 2). Ein Skriptlauf
(`run_script`, das Kind `axross --script -` eines Frozen-Builds)
bekommt keine `AXROSS_MCP*`-Variable.

Der Security-Mode `paranoid` unten ist der beim Start gültige:
`AXROSS_SECURITY_MODE`, wenn gesetzt, sonst der in *Edit > Settings >
Security* gewählte Modus.

`--mcp-allow-scripts` wird im Security-Mode `paranoid` verweigert
(Exit 2) und zusammen mit `--mcp-http` ebenfalls (Exit 2): Script-
Ausführung über einen Netzwerk-Transport wird nicht angeboten. Was die
Script-Tools erreichen können, steht in §2.

`--mcp-allow-exec` wird im Security-Mode `paranoid` verweigert
(Exit 2), ebenso ohne die Gruppe exec (`--mcp-tools exec`, `all` oder
`AXROSS_MCP_TOOLS=exec`): das Flag allein stellt nichts bereit. Anders
als die Script-Tools führt es nichts auf dem Host des Servers selbst
aus und wird deshalb auf beiden Transporten angeboten; siehe §9.8.

Geheime Dateien werden nicht gelesen, egal welcher Root (§7.12):
axross' eigene Tokens und Schlüssel und die privaten Schlüssel in
`~/.ssh` und `~/.gnupg`. `--mcp-allow-secret-reads` erlaubt es den
Tools; nur über stdio (zusammen mit `--mcp-http` verweigert, Exit 2).

Requests über stdin (zeilen-delimitiertes JSON), Responses über
stdout. Logs nur nach stderr. Wenn der MCP-Pfad aktiv ist, wird
PyQt nicht importiert — der Server läuft sauber auf Headless-Hosts.

### 1.2 HTTP (+ optional mTLS)

`--mcp-http HOST:PORT` schließt `--mcp-server` ein (`axross --mcp-http
127.0.0.1:7331` allein startet den HTTP-Server; vorher öffnete es das
Fenster).

```bash
# Loopback-HTTP (ohne TLS auf Nicht-Loopback verweigert), Bearer-Token Pflicht:
axross --mcp-server --mcp-http 127.0.0.1:7331
# [::1]:7331 für IPv6-Loopback

# mTLS — alle drei Dateien nötig; nur damit darf er über Loopback hinaus
# lauschen (0.0.0.0 ohne sie wird verweigert):
axross --mcp-server --mcp-http 0.0.0.0:7331 \
    --mcp-cert server.pem --mcp-key server.key --mcp-ca trusted-ca.pem
```

Plain HTTP läuft nur auf Loopback; in einem Container erreicht der Host es
über `-p` also nicht: dort mTLS, oder `--network host` mit
`--mcp-http 127.0.0.1:7331`. Request-Bodies mit `Transfer-Encoding:
chunked` werden abgelehnt (400): ein POST braucht `Content-Length`.

Endpoints:

| Methode + Pfad                        | Zweck                                                            |
|--------------------------------------|------------------------------------------------------------------|
| `POST /messages`                     | Einen JSON-RPC-Request senden, eine Response empfangen.          |
| `GET /messages` (SSE)                | Event-Stream für Notifications, session-gebunden.                |
| `DELETE /messages`                   | Session explizit beenden.                                        |
| `GET /health`                        | Unauthentifiziert; liefert `{server, version}`.                  |

**Bearer-Token auf reinem HTTP.** Loopback ist kein Credential: jeder
lokale Benutzer und Prozess erreicht `127.0.0.1`. Ein Server ohne mTLS
beantwortet deshalb jeden Request außer `GET /health` mit `401`, wenn er
nicht `Authorization: Bearer <token>` mitbringt. Beim Start wird der
Token einmal auf stderr gezeigt und nach
`$XDG_RUNTIME_DIR/axross/mcp-http-HOST-PORT.token` geschrieben (sonst
`~/.config/axross/`; Datei Mode 0600, Ordner 0700). Er ist bei jedem
Start neu; `AXROSS_MCP_HTTP_TOKEN` hält ihn für eine
Client-Konfiguration fest. Der eigene MCP-Client von axross (die
externen MCP-Server des Agenten, docs/USAGE.md) schickt den im Keyring
gespeicherten Token. Mit mTLS authentifiziert das Client-Zertifikat; der
Token wird dort nur verlangt, wenn `AXROSS_MCP_HTTP_TOKEN` gesetzt ist.
Frühere Versionen nahmen bei einem Loopback-Server ohne TLS jeden
lokalen Prozess ohne Credential an - mit `--mcp-tools remote,exec
--mcp-allow-exec` konnte ein anderer Benutzer der Maschine die
gespeicherten Profile öffnen und Befehle ausführen.

Sessions sind auf HTTP Pflicht. Der erste `POST /messages` mit
`initialize` bekommt eine frische Session-ID im Response-Header
`Mcp-Session-Id`; jeder weitere Request stempelt diese ID mit.
Unbekannte / abgelaufene IDs antworten 404.

mTLS läuft mit `CERT_REQUIRED` + TLS 1.2 Minimum: ein Client, der
kein CA-signiertes Zertifikat vorzeigen kann, wird während des
Handshakes abgewiesen — noch bevor HTTP überhaupt parst.

Der HTTP-Transport bedient die Read-only-Tools, (mit `--mcp-write`)
die Schreib-Tools und die `--mcp-tools`-Gruppen; die Script-Tools
bedient er nie.

---

## 2. Tool-Oberfläche

Die Datei-Tools unten sind immer die Basis. Alles andere (Metadaten,
Duplikate, Archive, Verschlüsselung, Index-Aufbau, Dateitypen,
Transfers, Remote-Profile, Extensions) ist eine Capability-Gruppe,
siehe §9.

### Read-only-Tools (immer aktiv)

| Name                 | Beschreibung                                                          |
|----------------------|-----------------------------------------------------------------------|
| `list_directory(path)`     | Verzeichniseinträge.                                                  |
| `get_path_info(path)`         | Name, Typ, Größe, mtime.                                              |
| `read_file(path, max_bytes=, encoding=, offset=)` | Base64-kodierter Inhalt; standardmäßig auf 4 MiB gekappt. `encoding="text"` liefert `text` (UTF-8, `replaced=true`, wenn nicht dekodierbare Bytes ersetzt wurden) — für Modelle, die kein Base64 dekodieren können. `offset` beginnt bei diesem Byte; folgt noch mehr (`truncated=true`), sagt `next_offset`, wo es weitergeht (eine Textseite endet nie mitten in einem Zeichen). Das Agent-Dock bemisst jeden Lesevorgang nach seinem Limit für Tool-Ergebnisse. |
| `compute_file_checksum(path, algorithm=)`  | `sha256` (Default), `sha1`, `md5` oder `sha512`. Nutzt den nativen Hash des Backends nur, wenn er vom angefragten Algorithmus ist, sonst Streaming durch hashlib (sendet Progress). |
| `search_index(pattern, ext, min_size, max_size, max_results)` | Offline-Metadaten-Index, auf die aktive Backend-ID und die MCP-Root beschränkt; höchstens `max_results` Treffer (Standard 1000, höchstens 10 000), ein Abbruch beendet die Suche. |
| `walk_tree(path, max_depth, max_entries, offset)`      | Begrenzte rekursive Listung, die Einträge jedes Ordners nach Namen; sendet `notifications/progress`. Über `max_entries` hinaus trägt das Ergebnis `next_offset`: als `offset` übergeben ergibt es die nächste Seite (jede Seite läuft wieder ab `path`). Ordner, die sich nicht listen ließen, stehen in `unreadable`; `complete` ist dann false. |
| `compute_tree_checksums(path, algorithm, max_files, max_depth, max_file_bytes)` | Hasht jede Datei unter einem Pfad (Dateien über 1 GiB per Default übersprungen); ein Progress-Frame pro gehashter Datei. Ein nicht listbarer Ordner ist ein `error`-Eintrag mit `folder: true`; `complete` sagt, ob jede Datei gehasht wurde. |
| `search_content(pattern, path, max_depth, max_matches, offset)` | Regex-Suche in Datei-Inhalten. Dateien >4 MiB übersprungen, max. 500 Treffer je Call – `next_offset` blättert weiter; sendet Progress. Nicht lesbare Ordner und Dateien stehen in `unreadable`; kein Treffer bei `complete: false` ist keine Antwort. |
| `list_file_versions(path)` | Metadaten pro Version — wo das Backend es unterstützt.              |
| `read_file_version(path, version_id, max_bytes=)` | Base64-Inhalt einer bestimmten Version.         |
| `render_preview(path, edge=256)` | Thumbnail eines Bildes — als MCP **image content** mit korrektem mimeType. |

### Schreib-Tools (nur bei `--mcp-write`)

| Name                              | Beschreibung                                                               |
|-----------------------------------|----------------------------------------------------------------------------|
| `write_file(path, content \| content_b64, write_mode=, offset=)` | Upload: `content` als UTF-8-Text oder `content_b64` als Base64-Bytes, genau eins davon. `write_mode`: `replace` (Default, die ganze Datei), `create` (nur eine neue Datei; ein vergebener Name scheitert mit `File exists`), `append` (ans Ende einer vorhandenen Datei), `at_offset` (ab `offset` überschreiben, höchstens bis zur Dateigröße). `append` und `at_offset` schreiben die Datei über eine Temp-Datei neu, also auch atomar; die vorhandene Datei darf höchstens 64 MiB groß sein. |
| `restore_file_version(path, version_id)` | Eine ältere Version (`list_file_versions`) wieder zum aktuellen Inhalt machen: über eine Temp-Datei gestreamt, wo das Backend umbenennt. Auf einem versionierenden Backend ist die Wiederherstellung selbst eine neue Version. Die lokale Platte hält keine Versionen: dort scheitert es. |
| `create_directory(path)`                     | Verzeichnis anlegen.                                                       |
| `delete_path(path, recursive=False)`   | Löschen.                                                                   |
| `move_path(src, dst)`                | Umbenennen / Verschieben.                                                  |
| `copy_file(src, dst)`                  | Server-seitige Kopie wo unterstützt; Stream-Fallback sonst.                |
| `copy_tree(src, dst, max_files, max_depth, max_file_bytes, overwrite)` | Baum-Kopie (Dateien über 10 GiB per Default übersprungen); ein Progress-Frame pro kopierter Datei. |
| `create_link(target, link_path, kind=)` | `kind: "symbolic"` (Default): `link_path` muss unter der Root liegen und lokal auch das, wohin `target` führt (es darf ins Leere zeigen); SFTP und NFS speichern `target` wie angegeben. `kind: "hard"`: beide Enden unter der Root, eine geheime Datei abgelehnt. Ein Backend ohne solche Links lässt den Call mit einer klaren Meldung scheitern. Die früheren `create_symlink` und `create_hardlink` rufen es mit ihrem `kind` auf. |
| `set_permissions(path, mode)`               | POSIX-Mode-Bits. Akzeptiert int oder Oktal-String.                         |

Jeder Schreib-Tool-Aufruf läuft zuerst durch `_enforce_root` — eine
Payload wie `/etc/passwd` wird abgewiesen, bevor irgendein IO das
Backend erreicht (das `target` eines symbolischen Links wird dort geprüft, wohin es führt, siehe oben).
Jeder Call schreibt Audit-Einträge auf den Logger
`core.mcp_server.audit`, mit Tool, Ergebnis, Pfad und Größe —
niemals mit den Payload-Bytes.

### Script-Tools (nur bei `--mcp-allow-scripts`, nur stdio)

| Name                          | Beschreibung                                                      |
|-------------------------------|-------------------------------------------------------------------|
| `list_scripts()`               | Namen der gespeicherten Skripte in `~/.config/axross/scripts/`.   |
| `get_script_api(names?)`   | Die `axross.*`-API als JSON (wie `axross.api_schema(names)` und [`scripting-api.json`](scripting-api.json)): Regeln und Exceptions für Skripte; je Funktion Signatur, typisierte Parameter, Rückgabetyp, ganzer Docstring, Beispiele, `raises`, `mutates`, `prompts`; die öffentlichen Klassen, die Typen, die die API zurückgibt, und die Methoden jeder Backend-Session. `names: []` liefert nur den Index, eine Liste von Namen nur diese. Read-only. |
| `read_script(name)`           | Quelltext eines gespeicherten Skripts.                            |
| `write_script(name, source)`  | `<name>.py` speichern (Mode 0600); überschreibt.                  |
| `delete_script(name)`         | Gespeichertes Skript entfernen; idempotent.                       |
| `run_script(name, args?, timeout?)` | Gespeichertes Skript in einem eigenen Python-Prozess ausführen, mit `axross.*` im Scope; `args` werden zu `sys.argv[1:]`. Liefert eine strukturierte Antwort (unten). |

`run_script` im Detail — worauf sich ein Client verlassen kann:

* **Ein Kindprozess, nie der Server.** stdin ist leer: `input()` bekommt
  `EOFError` und kann nie den JSON-RPC-Stream lesen. Das Kind läuft in
  einer eigenen Prozessgruppe; endet der Lauf, enden alle Prozesse, die
  er gestartet hat (einer, der `setsid` aufruft, entkommt).
* **Wall-Clock.** `timeout` (Default 60, höchstens 600) beendet den
  Lauf: SIGTERM an die Gruppe, 3 s später SIGKILL. `axross/tasks/start` +
  `axross/tasks/cancel` starten und stoppen ein Skript im Hintergrund.
* **Antwort.** `{name, exit, timed_out, duration_ms, stdout, stderr,
  namespace_keys}`; nach einer nicht gefangenen Exception zusätzlich
  `error_type`, `error` und ein begrenzter `traceback` (nur die Frames
  des Skripts). `exit` folgt `SystemExit` exakt (`None` ist 0, ein int
  ist er selbst, auch über 255, alles andere geht nach stderr und gibt
  1); ein gestoppter Lauf hat die negative Signalnummer.
  `namespace_keys` sind die Top-Level-Namen, die das Skript hinterlässt
  (höchstens 500).
* **Ausgabe.** stdout und stderr fassen je bis zu 1 MiB Zeichen; mehr
  stoppt den Lauf, und der Aufruf scheitert (`script output exceeded …`).
* **Kein Mensch.** Das Kind läuft mit `AXROSS_NONINTERACTIVE=1`:
  `axross.confirm()` wirft `NonInteractiveError`, außer das Skript
  übergibt `assume_yes=True`, und ein Schreibzugriff auf ein als
  *production* markiertes Profil wird verweigert, außer der Server
  wurde mit `AXROSS_TARPIT_DISABLE=1` gestartet. `get_script_api`
  markiert jede Funktion, die einen Menschen brauchen kann (`prompts`)
  oder Zustand ändert (`mutates`).
* **Argumente.** `args`: höchstens 64 Strings mit je höchstens 4096
  Zeichen, ohne NUL; ein falsches `args` oder `timeout` wird
  verweigert, bevor etwas läuft (`-32602`).

**Security-Hinweis:** die Script-Tools sind **überhaupt nicht** auf
die MCP-Root begrenzt. Namen sind auf `[A-Za-z0-9_-]+` im
Script-Verzeichnis beschränkt, aber `run_script` führt beliebigen
Python-Code mit den Rechten des Server-Users aus — es kann alles
lesen und schreiben, was dieser User darf, Netzwerkverbindungen
öffnen und jedes `axross.*`-Backend nutzen. `--mcp-allow-scripts` ist
wie das Aushändigen einer Shell zu behandeln. Im Security-Mode
`paranoid` und mit `--mcp-http` wird es verweigert. `write_script`,
`delete_script` und `run_script` hinterlassen attempt / ok / refused
auf `core.mcp_server.audit` (Name, Größe, Exit-Code, `timed_out`, den
Exception-Typ — nie den Quelltext, die Argumente oder die Ausgabe des
Skripts).

### Capability: Resources

Wenn der Server mit Ressourcen-Katalog gebaut wird, kommen drei
Endpoints dazu:

| Methode                        | Zweck                                                      |
|--------------------------------|------------------------------------------------------------|
| `resources/list`               | Bis zu 100 Einträge direkt unter der konfigurierten Wurzel. |
| `resources/templates/list`     | Ein URI-Template für beliebige absolute Pfade.             |
| `resources/read`               | Ein einzelnes `axross://<pfad>` holen.                    |

Text-ähnliche mimes liefern `{uri, mimeType, text}`; alles andere
(oder eine `.txt`, deren Bytes kein gültiges UTF-8 sind) fällt
zurück auf `{uri, mimeType: octet-stream, blob: b64(bytes)}`.

### Capability: Logging

Beide Transporte verdrahten genau einen `_LogForwarder` pro Server
(stdio schreibt nach stdout; HTTP routet jeden Record in den SSE-Stream
der Session, in der er entstand). Ausgewählte Log-Records werden als
`notifications/message`-Frames an den Client weitergeleitet. Nur die
Logger `core.mcp_server` und `core.mcp_server.audit` werden
weitergeleitet — fremdes Backend-Chatter leckt nicht raus. Der
Default-Schwellenwert ist `warning`; Audit-Zeilen sind `info` und
erreichen den Client erst, wenn er das Level senkt.

Client kann den Schwellenwert live regeln:

```json
{"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
 "params": {"level": "debug"}}
```

Akzeptiert: `debug`, `info`, `notice`, `warning`, `error`,
`critical`, `alert`, `emergency`.

**Auf HTTP gilt das Level serverweit, nicht pro Session:** es gibt
einen gemeinsamen Forwarder, also ändert ein `logging/setLevel` aus
irgendeiner Session den Schwellenwert für alle Sessions dieses
Servers. Das Routing bleibt pro Session — eine Session bekommt nur
ihre eigenen Records —, aber ein Client kann die Streams aller
Clients gesprächiger oder stiller machen.

### Weitere Methoden

| Methode         | Zweck                                                                   |
|-----------------|-------------------------------------------------------------------------|
| `initialize`    | Handshake; liefert Protokoll-Version, Server-Info und Capabilities.    |
| `ping`          | MCP-Liveness-Check; leeres Result.                                      |
| `tools/list`    | Der Tool-Katalog mit Input-Schemas.                                     |
| `tools/call`    | Ein Tool synchron ausführen.                                            |
| `axross/tasks/start`   | **Axross-Erweiterung, nicht Teil von MCP.** Startet ein Tool im Hintergrund; liefert `task_id`. Gleicher Schema-Check, gleiches Rate-Limit und gleicher Tool-Timeout wie `tools/call`; höchstens 8 laufende Tasks pro Scope (`MAX_RUNNING_TASKS_PER_SCOPE`). |
| `axross/tasks/status`  | Status, letzter Progress und — nach Ende — Result oder Fehler.          |
| `axross/tasks/cancel`  | Laufenden Task abbrechen.                                               |
| `axross/tasks/list`    | Kurze Übersicht der Tasks des Scopes.                                   |

Tasks sind auf HTTP pro Session gescoped, auf stdio serverweit.
Beendete Tasks bleiben eine Stunde erhalten (`TASK_RETENTION_SECONDS`);
hält ein Scope mehr als 100 Tasks (`MAX_TASKS_PER_SCOPE`), werden die
ältesten beendeten früher entfernt. Results über 16 MiB werden zum
Fehler.

---

## 3. Progress, Cancel, Timeouts

### 3.1 Progress

Wenn `_meta.progressToken` auf einem `tools/call` mitgegeben wird,
sendet der Server `notifications/progress`-Frames aus den Handlern,
die das unterstützen: `walk_tree` (besuchte Einträge), `search_content` (gescannte
Dateien), `compute_file_checksum` (gehashte Bytes, nur im Streaming-Fallback),
`compute_tree_checksums` (gehashte Dateien) und `copy_tree` (kopierte
Dateien) sowie die langen Gruppen-Tools aus §9 (`read_metadata` /
`export_metadata` auf Ordnern, `strip_metadata`, `scan_file_types`,
`scan_duplicates`, `trash_duplicates`, `build_index`, `create_archive`,
`extract_archive`, `copy_path_to_backend`). `total` steht nur dabei, wenn es
bekannt ist (die Bytes einer Datei, die Dateien einer Liste); ein Walk
kennt seine Anzahl nicht, und seine Grenze (`max_entries`, `max_files`)
ist kein Total, diese Frames haben also keins. In einem `axross/tasks/start`-Task melden dieselben Tools Progress
mit der `task_id` als Token. Auf stdio gehen die Frames durch denselben
Lock wie jede Response nach stdout, Frames aus verschiedenen Threads
verschachteln sich also nie innerhalb einer Zeile; auf HTTP landen sie
pro Session in einer Queue und werden über den SSE-Stream
(`GET /messages`) ausgeliefert.

### 3.2 Cancellation

Clients senden `notifications/cancelled` mit `requestId`. Ein
Cancel-Register (auf HTTP pro Session, auf stdio pro Server) setzt
ein `threading.Event`, das jeder länger laufende Handler per
`ctx.check_cancel()` pollt. Der Handler raised `CancelledError`, der
Dispatcher antwortet -32603 mit `data.type = "CancelledError"`, der
Client verwirft die Response.

**Bekannte Einschränkung — stdio:** die stdio-Loop ist
single-threaded. Solange ein synchroner `tools/call` läuft, wartet die
Loop auf ihn und liest keinen weiteren Input; ein
`notifications/cancelled` für diesen Call wird also erst gelesen, wenn
er fertig ist. Auf stdio stoppt einen synchronen `tools/call` daher
nur sein Timeout (§3.3). Was auf stdio abbrechbar sein muss, läuft
über `axross/tasks/start` + `axross/tasks/cancel` — das funktioniert auf beiden
Transporten. Auf HTTP läuft jeder Request in einem eigenen Thread,
dort erreicht `notifications/cancelled` auch einen laufenden Call.

### 3.3 Timeouts

Jedes Tool hat einen Wall-Clock-Deckel:

| Klasse (`timeout_class`) | Timeout | Tools                                                                      |
|-------------|---------|----------------------------------------------------------------------------|
| `quick`     | 15 s    | `get_path_info`, `read_file`, `list_directory`, `search_index`, `list_file_versions`, `read_file_version` und jedes Tool ohne eigenen Eintrag — auch die Script-Tools außer `run_script` |
| `walk_tree`      | 60 s    | `walk_tree`, `search_content`                                                             |
| `render_preview`   | 30 s    | `render_preview`                                                                  |
| `write`     | 30 s    | `write_file`, `create_directory`, `delete_path`, `move_path`, `copy_file`, `create_link`, `set_permissions`, `restore_from_trash` |
| `stream`    | 300 s   | `compute_file_checksum`, `compute_tree_checksums`, `copy_tree`, `restore_file_version`      |
| `long`      | 1800 s  | Ganzbaum-Jobs der Gruppen (§9): `scan_duplicates`, `trash_duplicates`, `build_index`, `create_archive`, `extract_archive`, `copy_path_to_backend`, `move_file_to_backend`, `strip_metadata`, `scan_watermarks` |
| `script`    | 610 s   | `run_script`. Es stoppt sein Kind schon bei seinem eigenen `timeout` (Default 60 s, höchstens 600 s); die Klasse rechnet Kill-Grace und Output-Drain dazu, die Deadline sichert also nur ab |

Die Klasse jedes Gruppen-Tools steht im Manifest (§9.7). Ein
`axross/tasks/start`-Task bekommt denselben Timeout wie sein Tool.

Zwei parallele Mechanismen decken den Deadline ab:

1. Ein `threading.Timer` kippt das Cancel-Event des Handlers, wenn
   die Deadline abläuft. Handler die `ctx.check_cancel()` pollen
   (`walk_tree`, `search_content`) beenden sich beim nächsten Tick sauber.
2. Der Dispatcher lässt den Handler in einem dedizierten Worker-
   Thread laufen und joined mit demselben Timeout. Wenn der Handler
   in einem einzigen blockierenden IO-Call festhängt
   (`backend.read_file` auf riesigem Blob; `backend.checksum` beim
   Stream-Hashing über langsames SFTP), gibt der Join die
   Kontrolle an den Dispatcher zurück — der **Client** wird
   entblockt und erhält `ERR_TIMEOUT` — obwohl der Hintergrund-
   Thread möglicherweise weiterläuft und seinen Seiteneffekt
   irgendwann fertigstellt.

Die Response im Hard-Stop-Fall trägt `data.hard_stop = true`
damit Clients erkennen, dass der Server das Warten aufgegeben hat
(statt eines kooperativen Cancels, bei dem der Handler mittendrin
sauber abgebrochen hat).

Error-Code **-32002** mit `data.type = "TimeoutError"` in beiden
Fällen, unterscheidbar vom Client-initiierten Cancel (-32603,
`CancelledError`).

**Ehrliche Einschränkung:** der Hard-Stop bricht den Backend-Call
*nicht* ab. Ein `write_file`, das in Timeout läuft, kann trotzdem
Bytes auf dem Remote landen lassen. Ein `delete_path` in Timeout kann
den Pfad trotzdem löschen. Der Client sieht eine Timeout-Antwort;
der Operator sollte vom unbekannten Zustand der Operation
ausgehen und entweder re-check machen oder mit einer geeigneten
Idempotency-Key neu absetzen. Beliebige blockierende IO kann
nicht sicher unterbrochen werden; wer das Gegenteil behauptet,
lügt oder forkt.

---

## 4. Rate-Limit

Standard an: 30-Token-Burst, 1 Token/Sek. Refill (60 Calls pro
Minute im Dauerbetrieb). `tools/call` und `axross/tasks/start` ziehen aus
demselben Bucket (ein Bucket pro Server auf stdio, einer pro Session
auf HTTP); `tools/list`, `initialize`, `ping`, `resources/*`,
`axross/tasks/status|cancel|list` und `logging/setLevel` bleiben frei.

Ablehnung: -32001 mit `data.type = "RateLimitError"`. Ein
`axross/tasks/start` über dem Cap laufender Tasks ist ebenfalls -32001, mit
`data.type = "TaskLimitError"`.

Einstellbar über `ServerConfig.rate_burst` /
`rate_refill_per_sec`, deaktivierbar mit
`rate_limit_enabled = False`.

---

## 5. Multi-Backend

Von der CLI aus führt die Gruppe `remote` (§9.5) zu weiteren Backends:
`open_remote_profile` macht aus einem gespeicherten Connection-Profil das
Backend `profile:<name>`, und das Default-`LocalFS` bekommt die ID
`local`. Wer den Server aus Python einbettet, kann zusätzlich ein Dict
`{id: backend}` als `ServerConfig.backends` (oder
`HTTPServerConfig.backends`) übergeben. In beiden Fällen:

 - Ein read-only `list_backends`-Tool liefert
   `[{id, class, name, is_default, remote}]` (geöffnete Profile
   zusätzlich `profile`, `protocol`, `production`), damit der LLM sie
   aufzählen kann.
 - Jedes andere Tool bekommt im inputSchema ein optionales
   `backend: string`-Feld (Tools, die ihre Backends selbst benennen wie
   `copy_path_to_backend`, oder gar keins berühren, nicht). Ohne Angabe →
   Default; mit ID → Routing. Unbekannte IDs landen auf -32602.
 - Backends einer statischen Library-Registry sind wie das Default-
   Backend an die MCP-Root gebunden; mit `open_remote_profile` geöffnete
   Profile nicht (§9.5).

Beispiel:

```python
from core.mcp_server import ServerConfig, serve
from core.local_fs import LocalFS
from core.s3_client import S3Backend

serve(ServerConfig(
    backend=LocalFS(),           # Default
    backends={
        "home": LocalFS(),
        "bucket": S3Backend(…),
    },
))
```

---

## 6. HTTP-Session-Lebenszyklus

```
┌──────────┐                                 ┌──────────┐
│  Client  │  POST /messages  {initialize}   │  Server  │
│          │ ──────────────────────────────> │          │
│          │                                 │          │
│          │  200  Mcp-Session-Id: <uuid>    │          │
│          │ <────────────────────────────── │          │
│          │                                 │          │
│          │  GET  /messages  (SSE)          │          │
│          │       Mcp-Session-Id: <uuid>    │          │
│          │ ──────────────────────────────> │          │
│          │                                 │          │
│          │   data: notifications/progress  │          │
│          │   data: notifications/message   │          │
│          │ <────────────────────────────── │          │
│          │                                 │          │
│          │  POST /messages  {tools/call}   │          │
│          │       Mcp-Session-Id: <uuid>    │          │
│          │ ──────────────────────────────> │          │
│          │                                 │          │
│          │  DELETE /messages               │          │
│          │       Mcp-Session-Id: <uuid>    │          │
└──────────┘                                 └──────────┘
```

 - Idle-Sessions werden nach 10 Minuten geräumt (einstellbar), gezählt
   ab dem Ende ihrer letzten Anfrage. Eine arbeitende Session wird nie
   geräumt: ein laufender `tools/call`, ein laufender Task oder ein offener
   SSE-Stream zählt als Aktivität. Am Session-Deckel (256) räumt ein
   `initialize` die am längsten untätige Session - mindestens 30 s untätig
   und nicht arbeitend - statt 503 zu antworten; unter mTLS hält ein Client
   höchstens 32 Sessions, auf Loopback gilt nur der Deckel des Servers.
   Jede Session hat ihren eigenen Rate-Bucket, ihr Client einen geteilten
   viermal so großen, und eine Reserve der halben Rate, wenn der geteilte
   leer ist; höchstens 16 Calls pro Session gleichzeitig; 256 Verbindungen
   (voll, ersetzt eine neue die älteste, die ihre Anfrage noch sendet;
   außerhalb von Loopback 32 pro Adresse); eine Anfrage muss in 15 s
   gelesen sein. Am Session-Deckel gehen auch Sessions, die nur ihren
   SSE-Stream halten (30 s ohne Anfrage), zuletzt und vom Client mit den
   meisten Sessions.
 - Queue-Deckel pro Session: 10 000 Notifications. Ein Client,
   der seinen SSE-Stream nie leert, lässt den Server nicht
   wachsen — Überschuss fällt raus, Warnung im Log.
 - SSE-Keepalive: Kommentar-Zeile alle 15 s, damit Idle-Killer-
   Proxys den Stream nicht abschneiden.

---

## 7. Security-Härtung

Jeder Eintrag hier ist ein expliziter Guard gegen ein durchdachtes
Red-Team-Szenario. Die MCP-Tests liegen in `tests/test_mcp_*.py`:

| Datei | Deckt ab |
|-------|----------|
| `tests/test_mcp_error_redaction.py` | Secrets in Backend-Fehlertexten werden redigiert (tools/call, Tasks, compute_tree_checksums). |
| `tests/test_mcp_http_bearer_token.py` | Reines HTTP lehnt Requests ohne Bearer-Token ab (401, `/health` ausgenommen), die Token-Datei ist 0600 und wird nie durch einen Symlink geschrieben, `--mcp-http` serviert immer mit Token. |
| `tests/test_mcp_http_hardening.py` | DNS-Rebinding (Host/Origin), Session-Cap und Idle-Eviction, kaputte Params/IDs, unvollständige TLS-Flags, idle TCP-Client vs. accept. |
| `tests/test_secfix_r7_host_header.py` | `Host` streng als `host[:port]` gelesen (`localhost:1@evil`, Pfade, Leerzeichen, nacktes IPv6 abgelehnt); zwei `Host`-/`Origin`-Header abgelehnt (MCP-HTTP und Reverse-Serve). |
| `tests/test_mcp_http_sse_lifecycle.py` | Ein SSE-Stream pro Session, DELETE/Idle-Eviction beenden ihn, Replay beim Reconnect. |
| `tests/test_mcp_search_root.py` | `search_index` liefert nie indizierte Pfade außerhalb der Root. |
| `tests/test_mcp_tasks_limits.py` | `axross/tasks/start`-Rate-Limit, Cap laufender Tasks, Tool-Timeout. |
| `tests/test_mcp_write_root.py` | `--mcp-write` braucht `--mcp-root`; `--mcp-allow-scripts` mit `--mcp-http` verweigert. |
| `tests/test_mcp_secret_reads.py` | Geheime Dateien (§7.12) werden nicht gelesen, gegrept, gehasht, als Vorschau gezeigt, kopiert, verschoben oder hart verlinkt, auch nicht über einen Symlink, ein Gruppen-Tool oder `resources/read`; ihre Namen werden gelistet; `--mcp-allow-secret-reads` (nur stdio) erlaubt das Lesen. |
| `tests/test_mcp_http_mode.py` | `--mcp-http` allein startet den HTTP-Server (es öffnete das Fenster) und löst sich nicht vom Terminal. |
| `tests/test_mcp_script_audit.py` | Script-Tools schreiben den Audit-Trail, ohne Quelltext oder Ausgabe. |
| `tests/test_mcp_script_run_child.py` | `run_script` im Kindprozess: Timeout und Gruppen-Kill, kein Enkelprozess bleibt, `input()` liest nie den stdio-Stream, Cancel, Output-Cap, Argumentprüfung, strukturierte Antwort. |
| `tests/test_mcp_stdio_write_lock.py` | Gleichzeitige stdio-Writer verschachteln sich nie innerhalb einer Zeile. |
| `tests/test_mcp_tools_flag.py` | Parsing von `--mcp-tools` / `AXROSS_MCP_TOOLS`, Exit 2 bei unbekannter Gruppe, Default-Oberfläche unverändert, read-only `all` ohne mutierendes Tool. |
| `tests/test_mcp_group_metadata_filetype.py` | Gruppen `metadata` und `filetype`: Root-Escapes, Symlinks, kein Überschreiben, Audit. |
| `tests/test_mcp_group_duplicates_index.py` | Gruppen `duplicates` und `index`: Index-Zeilen außerhalb der Root tauchen nie auf, Re-Check vor dem Dedupe, Trash unter der Root. |
| `tests/test_mcp_group_packer_archive.py` | Gruppe `archive` (packen und entpacken): Zip-Slip, Passwort nie im Log, Cancel hinterlässt nichts. |
| `tests/test_mcp_group_crypto.py` | Gruppe `crypto`: Passphrase nie in Antworten, Fehlern oder Audit; kein Überschreiben. |
| `tests/test_mcp_group_remote_transfer.py` | Gruppen `remote` und `transfer`: keine Secrets in der Liste, keine Prompts, Host-Keys, Production-Profile, Scoping pro Session, resumable Copy. |
| `tests/test_exec_everywhere.py` | `exec()` von Telnet, rsh, ADB, WinRM und Cisco: Exit-Status als `returncode`, stdin über eine temporäre Datei, Env-Keys geprüft und Werte gequotet, Output-Caps, Cisco nur `show`. |
| `tests/test_mcp_group_exec.py` | Gruppe `exec`: aus ohne `--mcp-allow-exec` (auch unter `all`), im Mode `paranoid` verweigert, Backends ohne Shell verweigert, Interpreter je Backend, Production-Profile führen nichts aus, Audit ohne Befehl, stdin oder Output. |
| `tests/test_mcp_group_extensions.py` | Gruppe `extensions`: das Auflisten importiert nie eine Extension. |
| `tests/test_mcp_manifest.py` | `--mcp-list-tools` und das eingecheckte `docs/mcp-tools.json` bleiben synchron mit dem Code. |
| `tests/test_mcp_protocol_matrix.py` | Jedes registrierte Protokoll hat einen Weg: `open_remote_profile` erreicht jedes Profil-Protokoll (gespeichertes Passwort kommt an, Dateien werden geschrieben und zurückgelesen), Browser-Sign-in und Mode `paranoid` werden mit Grund abgelehnt, die URL-Backends öffnen über `axross.open_url`. |
| `tests/test_mcp_docs_group_table.py` | Die Tabelle in §9.2 dieser Datei und ihrer englischen und spanischen Fassung listet genau die Gruppen-Tools von `docs/mcp-tools.json`. |
| `tests/test_mcp_groups_e2e.py` | Der echte Server über stdio und HTTP mit `--mcp-tools all`: ein Call pro Gruppe, `axross/tasks/start` + `axross/tasks/cancel`. |
| `tests/test_fuzz_mcp.py` | Feindliche Requests gegen Dispatcher, beide Transporte und jedes Gruppen-Tool. |

§7.1, §7.5, §7.7, §7.8, §7.11 und der Hard-Stop aus §7.4 haben in
diesem Satz noch keinen eigenen Test.

### 7.0 Script-Tools sind nicht auf die Root begrenzt

Die MCP-Root (§7.1) begrenzt nur die Datei-Tools. Die Script-Tools
(`--mcp-allow-scripts`, nur stdio) führen beliebigen Python-Code als
Server-User aus (in einem Kindprozess, ein Skript kann den Server also
weder blockieren noch seinen Protokoll-Stream lesen) und sind auf gar
nichts begrenzt — siehe §2.

### 7.1 Filesystem-Escape — Symlink-auflösender Root-Check

`_enforce_root` fährt zwei Pässe: erst `abspath` für
`..`/`.`-Kollaps, dann `realpath` um Symlinks aufzulösen und
erneut gegen die Root zu prüfen. Ohne den zweiten Pass könnte ein
Symlink unter der Root (extern oder vom LLM selbst über das
`create_link`-Write-Tool angelegt) nach `/` zeigen und
`write_file("/root/escape/etc/cron.d/evil")` durchlassen. Jetzt
`PermissionError`, beantwortet als Tool-Ergebnis mit `isError` und
`_meta.type = "PermissionError"` und einem Text, der die Root nennt (§8).
Die Capability-Gruppen (§9) schicken jeden lokalen Pfad durch
denselben Check. Tools, die in einem Call viele Pfade prüfen (`search_content`,
`search_index`, `compute_tree_checksums`), lösen die Root einmal pro Call auf und
jeden Pfad weiterhin einzeln; der nächste Call löst die Root neu auf,
eine während des Laufs umgebogene Root sieht also der nächste Call.

`delete_path`, `move_path` und `move_file_to_backend` wirken auf den Verzeichnis-
eintrag selbst: nach demselben Check lösen sie nur den Parent auf
(`_enforce_root_entry`). Auf einem Symlink löschen oder verschieben
sie also den Link, nie den Ordner oder die Datei, auf die er zeigt.
Ein Link, der aus der Root hinauszeigt, bleibt abgelehnt.

### 7.2 Log-Demux — keine Cross-Session-Leckage

Genau **ein** `_LogForwarder` pro Server, an den
`core.mcp_server`-Logger-Baum gehängt. Ein
`contextvars.ContextVar`, das der Dispatcher beim Eintritt setzt,
sagt `emit()` welche Session-Queue das Record empfängt. Session
A's SSE-Stream bekommt nie Log-Frames aus Session B's Tool-Call.
Das frühere "ein Forwarder pro Session"-Design leckte still quer
weil Python-Logging additiv ist.

### 7.3 Session-Forwarder-Unregister beim Drop

`_SessionRegistry.drop` und `evict_idle` entfernen den Sink aus
dem Forwarder bevor die Session verworfen wird. Ohne diesen
Schritt füllte der Forwarder die tote Queue weiter bis
`queue.Full` warnte, was den Forwarder erneut feuerte, der in
jede tote Queue schrieb — Log-Verstärkungs-Schleife. Jetzt: Sink
geht mit der Session.

### 7.4 Hard-Stop-Timeout

Siehe §3.3. Kurz: Handler laufen in einem dedizierten Worker-
Thread mit `join(timeout)`. Hängt der Worker in blockierendem
Backend-IO fest, gibt der Dispatcher dennoch `ERR_TIMEOUT` mit
`data.hard_stop = true` zurück; der Worker läuft als Zombie
weiter (blockierende IO kann nicht sicher unterbrochen werden),
aber der Client ist entblockt.

### 7.5 ReDoS-Preflight für search_content

Vor `re.compile` wird das Pattern geprüft auf:

 - Länge-Cap (512 Zeichen).
 - Nested-Unbounded-Quantifier-Heuristik (`(…+)+`, `(…*)*`, usw.)

Catastrophic-Backtracking-Patterns werden mit -32602 und
actionable Message abgelehnt. Nicht abgedeckt: alternation-
basiertes Backtracking (`(a|a)+`) — dafür ist der 60-s-Hard-Stop
aus §3.3 der Backstop.

### 7.6 Per-Session-Rate-Limiter

Jede `_HttpSession` hat ihren eigenen Token-Bucket. Ein feindlicher
Client drainiert seine eigenen Tokens ohne andere Sessions zu
treffen. Konfig: `rate_burst`, `rate_refill_per_sec` auf
`HTTPServerConfig` (Defaults 30-Token-Burst, 1 Token/Sek Refill).

### 7.7 Per-IP-HTTP-Edge-Cap

Vor Body-Parsing / Session-Lookup / Dispatch konsultieren `do_GET`
/ `do_POST` / `do_DELETE` einen Per-Source-IP-Bucket
(`_PerIPRateLimiter`). Ein Flood an malformed oder
unauthentifizierten POSTs kann keine CPU in der JSON-RPC-Pipeline
verbrennen. `/health` ist exempt damit Reverse-Proxy-Probes sich
nicht selbst aushungern. Bucket-Einträge > 5 min idle werden
geGC't. Konfig: `http_ip_burst`, `http_ip_refill_per_sec`,
`http_ip_rate_enabled` (Defaults 120 Burst, 60 req/s).

### 7.8 Session-ID ans Client-Cert-Fingerprint gebunden

Bei `initialize` snapshottet der Server SHA-256 des DER-Zertifikats
des Peers auf `_HttpSession.cert_fingerprint`. Jeder folgende POST
/ DELETE / SSE derriviert den Fingerprint erneut und lehnt bei
Mismatch mit 403 ab. Ein geleakter `Mcp-Session-Id`-Header ist
wertlos für jemanden mit anderem Cert. Non-TLS-Sessions (Loopback)
haben keinen Fingerprint und keine Bindung; jeder ihrer Requests muss
stattdessen den Bearer-Token tragen (§1.2), eine geleakte Session-ID
allein ist auch dort wertlos.

### 7.9 Audit "attempt" vor dem Backend-Call

Jedes Schreib-Tool — und `write_script`, `delete_script`,
`run_script` — emittet `outcome=attempt` VOR dem Backend-Aufruf (bzw.
dem Skript), dann `outcome=ok` oder `outcome=refused` danach. Ein
Prozess-Crash zwischen erfolgreichem Backend-Call und der "ok"-
Zeile hinterlässt trotzdem Spur: Operatoren sehen "attempt" ohne
matching Outcome und wissen dass der Zustand unbekannt ist.

### 7.10 Resource-URI-Decode + Query/Fragment-Strip

`_parse_resource_uri` dekodiert Prozent-kodierte Bytes
(`%2e%2e%2f` → `../`) bevor `_enforce_root` den Pfad sieht —
kodierte Traversal-Versuche werden vom realpath-Pass aus §7.1
gefangen. Query-Strings und Fragments werden entfernt damit sie
nicht in Backend-spezifische Pfade leaken.

### 7.11 `list_backends` — eindeutiger Default

Wenn ein Operator dieselbe Backend-Instanz unter zwei IDs
registriert, beansprucht nur die erste `is_default = true`. Vorher
sagte der Identity-Check beide seien Default, was Clients beim
Default-Pick verwirrte.

### 7.12 Geheime Dateien werden nicht gelesen

Der Default-Root ist der Home-Ordner, und manche Dateien dort machen
aus "lies meine Dateien" die Konten des Nutzers. Kein Tool gibt ihren
Inhalt heraus, egal welcher Root (`core.protected_places.read_refusal`):

* axross' Tokens: `~/.config/axross/*token*` (die Refresh-Tokens von
  Google Drive, OneDrive und Dropbox jedes Profils, das MCP-HTTP-Token;
  auch `$XDG_RUNTIME_DIR/axross/*token*`);
* seine Schlüssel: der Zustand der Chat-Konten
  (`~/.local/state/axross/chat/`, Schlüssel und Sync-Tokens), die
  Bluetooth-Link-Keys (`bluetooth-direct-keys.json`), sein ADB-Schlüssel
  (`~/.android/adbkey`);
* jede Datei in `~/.ssh` außer `*.pub`, `known_hosts`,
  `authorized_keys` und `config` (ein privater Schlüssel kann jeden
  Namen haben);
* GnuPGs `private-keys-v1.d/`, `openpgp-revocs.d/` und `secring.gpg`.

Verweigert: `read_file`, `compute_file_checksum`, `render_preview`, `read_file_version`,
`resources/read`; in `search_content` und `compute_tree_checksums` gilt so eine Datei
als unlesbar; `copy_file`, `copy_tree`, `move_path` und `create_link` mit `kind: "hard"` nehmen sie
(oder einen Ordner, der eine enthält) nicht als Quelle; die
Capability-Gruppen (§9) sehen sie als außerhalb des Roots. Ein Symlink
auf ein Geheimnis wird aufgelöst und verweigert. Namen bleiben
auflistbar (`list_directory`, `walk_tree`, `get_path_info`, `search_index`). In der Agent-Sandbox
zählt das Home des Hosts mit. Überall (auch in einem Projektordner): eine
Datei mit einem privaten Schlüssel oder einer Passwort-Datenbank (eine
KeePass-Signatur am Anfang; `-----BEGIN … PRIVATE KEY-----`, OpenSSH oder
PuTTY im ersten MiB – auch nach den Zertifikaten eines Bundles), und
Dateien, die ihr Name als geheim ausweist (`.env`, `.env.*` außer
`.example`/`.sample`/`.template`/`.dist`, `*.env`, `.envrc`, `.netrc`,
`.git-credentials`, `.pgpass`, `.npmrc`, `.pypirc`, `.htpasswd`,
`*.tfstate`, `*.kdbx`, `id_rsa`, `id_ed25519`, `id_ecdsa` und ihre Kopien
wie `id_rsa.bak`, `*.ppk`, `*.p12`, `*.pfx`, `kubeconfig`,
`credentials.json`, `client_secret*.json`, `secrets.yaml`,
`secrets.json`, `.aws/credentials`, `.docker/config.json`,
`.kube/config`); unter `/proc`
`environ`, `cmdline`, `mem`, `maps`, `fd` und Ähnliches eines Prozesses und
ganz `/proc/self` (eine Wurzel `/` gäbe sonst die API-Schlüssel von axross
heraus) sowie `/run/secrets`. `set_permissions` verweigert eine Datei mit weiteren
Hardlinks. `--mcp-allow-secret-reads` (nur stdio)
schaltet die Prüfung ab; die eigenen Tools des Agenten behalten sie
immer. Die Schreibseite (§2, die geschützten Orte von
`core.protected_places`) ist eine eigene Liste, die dieser Schalter nicht
ändert. Neben den Startdateien des Home und den Code-Dateien von Git (in
jeder Schreibweise: `head`, `.GIT`) verweigert sie in jeder Tiefe die
Projektdateien, aus denen andere Programme Code ausführen – die Ordner
`.claude`, `.vscode`, `.cursor`, `.idea`, `.zed`, `.devcontainer`,
`.husky` (und `.fleet`, `.gemini`, `.codex`, `.windsurf`, `.roo`, `.kiro`,
`.amazonq`, `.continue`, `.theia`) sowie `.mcp.json`,
`.devcontainer.json`, `*.code-workspace`, `.pre-commit-config.yaml`,
`lefthook.yml`, `.overcommit.yml` –, den Ordner, den `core.hooksPath`
eines Repositorys nennt (seine Konfiguration, `~/.gitconfig`,
`/etc/gitconfig`, `GIT_CONFIG_*`), und die Dateien, die seine
Konfiguration einbindet. Sie lehnt auch die Dateien ab, die ein eingeschalteter MCP-Server der
Agent-Einstellungen auf diesem Rechner ausführt (sein Skript; neben einem
Python-Skript jede Moduldatei, die Python zuerst importieren würde:
`core.mcp_script_pin`) – und dieser Server startet mit Dateien, die sich
seit der Bestätigung geändert haben, erst, wenn der Benutzer es sagt
(USAGE_de.md, MCP-Server).

Jeder Name eines Pfads wird geprüft - wie getippt, nach jedem Symlink auf
dem Weg und aufgelöst -, auf beiden Seiten: ein Schlüssel hinter
`~/.ssh/id_ed25519 -> ~/keys/id_ed25519` wird unter beiden Namen
verweigert, und `~/dotfiles/kitty/kitty.conf` wird nicht geschrieben, wenn
`~/.config/kitty` dorthin zeigt (gib das Ziel frei, um es zu erlauben). Ein
Hardlink auf eine geheime Datei wird nicht gelesen; eine Datei mit weiteren
Hardlinks wird gar nicht geschrieben (an Ort und Stelle würden sich die
anderen Namen - vielleicht `~/.bashrc` oder eine `.git/config` - mit ändern).

**Default-deny beim Lesen.** Neben den Geheimnissen wird der Inhalt eines
versteckten Eintrags des Home (`~/.config/<App>`, `~/.mozilla`, ...) und von
`~/snap` (auch `~/Library`, `%APPDATA%`) nicht herausgegeben, außer der
Betreiber hat diesen Ordner freigegeben: ein `--mcp-root` an so einem Ort
(beim Agenten: sein Ordner oder ein zusätzlicher Ordner dort; nur lesend
genügt; die Geheimnisse darin bleiben ungelesen). Ein Root für das ganze Home hebt nichts auf.
Namen bleiben auflistbar; andere Dateien werden gelesen wie bisher.
`--mcp-allow-secret-reads` hebt auch das auf.

---

## 8. Error-Codes

| Code     | Name                    | Wofür                                                |
|----------|-------------------------|------------------------------------------------------|
| -32700   | PARSE                   | JSON-Decode fehlgeschlagen.                          |
| -32600   | INVALID_REQUEST         | Method fehlt, Body ist kein Objekt.                  |
| -32601   | METHOD_NOT_FOUND        | Method/Tool unbekannt oder Capability deaktiviert.   |
| -32602   | INVALID_PARAMS          | jsonschema-Fehler, ValueError im Handler, bad URI.   |
| -32603   | INTERNAL                | Ein Ergebnis, das sich nicht senden lässt (nicht serialisierbar, über dem Größenlimit), oder ein vom Client abgebrochener Call. |
| **-32001** | **RATE_LIMITED**      | `tools/call` / `axross/tasks/start` gedrosselt, oder Cap laufender Tasks erreicht. |
| **-32002** | **TIMEOUT**           | Tool hat seinen Wall-Clock-Timeout gerissen.         |

Ein Tool, das lief und scheiterte - der Handler warf etwas anderes als
ValueError / TypeError: ein OSError (Datei fehlt, Name existiert), der
`PermissionError` eines Root-Escapes oder einer Secret-Datei, ein
verweigertes Profil, … -, ist kein JSON-RPC-Fehler. Wie die
MCP-Spezifikation es verlangt, ist es ein normales **Ergebnis mit
`isError: true`** (Text: `tool '<name>' failed: …`, redigiert wie jede
Fehlermeldung; `_meta.type` nennt die Exception), damit das Modell den
Grund sieht. Falsche Argumente bleiben -32602, ein unbekanntes Tool -32601.

---

## 9. Capability-Gruppen (`--mcp-tools`)

Ohne `--mcp-tools` bietet der Server genau die Tools aus §2.
`--mcp-tools GRUPPE[,GRUPPE...]` (wiederholbar; `AXROSS_MCP_TOOLS` wird
dazu vereinigt) fügt Gruppen hinzu; `all` fügt jede allgemeine Gruppe
hinzu – jede außer `adb`, einer Gruppe für eine Art Gerät, die es nur
beim Namen gibt: `--mcp-tools all,adb` ist jede Gruppe. Eine
unbekannte Gruppe beendet den Start mit Exit-Code 2 und einer
stderr-Zeile mit den gültigen Gruppen.

**Kompatibilität (0.15.184):** bis 0.15.183 hielt `all` jede Gruppe;
seit die Gruppe `adb` (20 Tools) da ist, lässt `all` sie weg, damit ein
Dateimanager-Client 54 statt 74 Tools bekommt (55 und 75 seit
`scan_watermarks`). Willst du die
Android-Tools, nenne sie: `--mcp-tools all,adb` oder `remote,adb`. Das Flag heißt `--mcp-tools`,
nicht `--backend`: "Backend" ist in axross schon ein Protokoll-Backend,
und Remote-Backends sind selbst eine der Gruppen.

### 9.1 Typische Setups

```bash
# Read-only: Datei-Tools plus Metadaten lesen und Dateitypen
axross --mcp-server --mcp-tools metadata,filetype

# Packen und Entpacken in ~/data (mutierende Tools brauchen --mcp-write,
# und das braucht --mcp-root)
axross --mcp-server --mcp-write --mcp-root ~/data --mcp-tools archive

# Search-Index aufbauen und Duplikate finden, read-only
axross --mcp-server --mcp-root ~/photos --mcp-tools index,duplicates

# Gespeicherte Profile als weitere Backends, Kopieren zwischen ihnen und ~/data
axross --mcp-server --mcp-write --mcp-root ~/data --mcp-tools remote,transfer

# Befehle auf den geöffneten Profilen (SSH, Telnet, rsh, ADB, WinRM, Cisco)
axross --mcp-server --mcp-tools remote,exec --mcp-allow-exec

# Ein Android-Telefon als ADB-Profil: Identität, Apps, SMS, Log;
# Änderungen (Installieren, Starten, Stoppen, Rechte, Neustart) brauchen --mcp-write
axross --mcp-server --mcp-write --mcp-root ~/apks --mcp-tools remote,adb

# Jede allgemeine Gruppe (alle außer adb), über Loopback-HTTP; all,adb für jede
axross --mcp-server --mcp-http 127.0.0.1:7331 --mcp-write --mcp-root ~/data --mcp-tools all
# ... oder mit Environment-Variablen
AXROSS_MCP=1 AXROSS_MCP_WRITE=1 AXROSS_MCP_TOOLS=all axross --mcp-root ~/data
```

### 9.2 Gruppen und Tools

Seit 0.15.183 heißen die Tools Verb, dann Ressource (`list_directory`, `get_path_info`, `search_content` …) – `tools/call` nimmt die früheren Namen (list_dir, stat, grep, …) weiter an, `tools/list` zeigt sie nicht mehr. Frühere Tools stecken jetzt in einem anderen, ihre Namen antworten weiter: export_metadata_file ist `export_metadata` mit `out`, exec_backends ist `list_backends` mit `can_run_commands`, extensions_info ist `list_extensions` mit `name`; seit 0.15.184 sind create_symlink und create_hardlink `create_link` mit `kind`, run_backend_script ist `run_backend_command` mit `script`. Die Gruppe packer gehört jetzt zu `archive`; `--mcp-tools packer` geht weiter. Umbenannte Parameter gehen ebenso: needle und limit von `search_index` (`pattern`, `max_results`), timeout_s von `run_script` (`timeout`), folder von `create_archive` (`path`), das ab 0 zählende max_depth von `scan_file_types` und `copy_path_to_backend` (`subfolder_levels`) und profile von `run_llm_agent` (`llm_profile`).

Read-only-Tools einer Gruppe brauchen nur `--mcp-tools <gruppe>`;
mutierende werden ohne `--mcp-write` gar nicht registriert (und
`--mcp-write` wird ohne `--mcp-root` verweigert). Die Gruppe `exec`
ist die Ausnahme: ihre Tools brauchen stattdessen `--mcp-allow-exec`,
und `all` lässt die Gruppe ohne dieses Flag weg (§9.8). `export_metadata`
braucht nur `--mcp-tools metadata`; sein `out` (den Export als Datei
speichern) gibt es mit `--mcp-write`.

| Gruppe | Tool | Art | Nötige Flags | Timeout-Klasse |
|--------|------|-----|--------------|----------------|
| `metadata` | `read_metadata` | read-only | `--mcp-tools metadata` | stream |
| `metadata` | `export_metadata` | mutating | `--mcp-tools metadata` | stream |
| `metadata` | `strip_metadata` | mutating | `--mcp-tools metadata` `--mcp-write` `--mcp-root DIR` | long |
| `metadata` | `scan_watermarks` | read-only | `--mcp-tools metadata` | long |
| `duplicates` | `scan_duplicates` | read-only | `--mcp-tools duplicates` | long |
| `duplicates` | `list_duplicate_scans` | read-only | `--mcp-tools duplicates` | quick |
| `duplicates` | `list_duplicate_groups` | read-only | `--mcp-tools duplicates` | quick |
| `duplicates` | `trash_duplicates` | mutating | `--mcp-tools duplicates` `--mcp-write` `--mcp-root DIR` | long |
| `duplicates` | `list_trash` | read-only | `--mcp-tools duplicates` | quick |
| `duplicates` | `restore_from_trash` | mutating | `--mcp-tools duplicates` `--mcp-write` `--mcp-root DIR` | write |
| `archive` | `list_archive_formats` | read-only | `--mcp-tools archive` | quick |
| `archive` | `create_archive` | mutating | `--mcp-tools archive` `--mcp-write` `--mcp-root DIR` | long |
| `archive` | `list_archive_members` | read-only | `--mcp-tools archive` | walk |
| `archive` | `extract_archive` | mutating | `--mcp-tools archive` `--mcp-write` `--mcp-root DIR` | long |
| `crypto` | `encrypt_file` | mutating | `--mcp-tools crypto` `--mcp-write` `--mcp-root DIR` | stream |
| `crypto` | `decrypt_file` | mutating | `--mcp-tools crypto` `--mcp-write` `--mcp-root DIR` | stream |
| `index` | `build_index` | read-only | `--mcp-tools index` | long |
| `filetype` | `identify_file_type` | read-only | `--mcp-tools filetype` | walk |
| `filetype` | `scan_file_types` | read-only | `--mcp-tools filetype` | stream |
| `transfer` | `copy_path_to_backend` | mutating | `--mcp-tools transfer` `--mcp-write` `--mcp-root DIR` | long |
| `transfer` | `move_file_to_backend` | mutating | `--mcp-tools transfer` `--mcp-write` `--mcp-root DIR` | long |
| `remote` | `list_remote_profiles` | read-only | `--mcp-tools remote` | quick |
| `remote` | `open_remote_profile` | read-only | `--mcp-tools remote` | walk |
| `remote` | `close_remote_profile` | read-only | `--mcp-tools remote` | quick |
| `remote` | `list_backends` | read-only | `--mcp-tools remote` | quick |
| `adb` | `get_device_info` | read-only | `--mcp-tools adb` | walk |
| `adb` | `list_device_properties` | read-only | `--mcp-tools adb` | walk |
| `adb` | `get_battery_status` | read-only | `--mcp-tools adb` | walk |
| `adb` | `list_apps` | read-only | `--mcp-tools adb` | walk |
| `adb` | `get_app_info` | read-only | `--mcp-tools adb` | walk |
| `adb` | `list_running_apps` | read-only | `--mcp-tools adb` | walk |
| `adb` | `get_logcat` | read-only | `--mcp-tools adb` | walk |
| `adb` | `take_screenshot` | mutating | `--mcp-tools adb` | walk |
| `adb` | `list_sms` | read-only | `--mcp-tools adb` | stream |
| `adb` | `start_app` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `stop_app` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `install_app` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | long |
| `adb` | `uninstall_app` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | stream |
| `adb` | `export_app` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | long |
| `adb` | `grant_permission` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `revoke_permission` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `reboot_device` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `write_sms` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `compose_sms` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | walk |
| `adb` | `send_at_command` | mutating | `--mcp-tools adb` `--mcp-write` `--mcp-root DIR` | stream |
| `exec` | `run_backend_command` | mutating | `--mcp-tools exec` `--mcp-allow-exec` | long |
| `agent` | `run_llm_agent` | read-only | `--mcp-tools agent` | long |
| `agent` | `list_llm_profiles` | read-only | `--mcp-tools agent` | quick |
| `extensions` | `list_extensions` | read-only | `--mcp-tools extensions` | quick |

"Read-only" heißt: keine Datei des Users ändert sich. `scan_duplicates`
und `build_index` schreiben sehr wohl in axross' eigene Indizes (den
des Duplicate Finders und den der Metadaten-Suche, unter
`~/.local/share/axross/`), dieselben, die die GUI benutzt;
`open_remote_profile` öffnet eine Netzwerkverbindung.

Was jede Gruppe tut:

* **metadata** — Metadaten von Bildern (EXIF/XMP/IPTC; JPEG, PNG,
  WebP, GIF, TIFF), Office-Dateien, PDF und Audio/Video (ffprobe) einer
  Datei oder eines Ordners lesen; als JSON oder CSV exportieren, als
  Text oder in eine neue Datei; entfernen, indem neben jeder Datei eine
  bereinigte Kopie entsteht (`photo.jpg` → `photo.clean.jpg`). Das
  Entfernen in place gibt es über MCP nicht: es legt das Original in
  den axross-Trash des Home-Verzeichnisses, außerhalb der MCP-Root.
* **duplicates** — der Duplicate Finder: einen Ordner in den
  Duplikat-Index hashen, Scans und Duplikat-Gruppen auflisten (jede
  Kopie im angefragten Ordner und in der Root — Zeilen, die die GUI
  anderswo indexiert hat, tauchen nie auf), und Dedupe: die älteste
  Kopie jeder Gruppe behalten und die anderen nach
  `<root>/.axross-trash` verschieben, nachdem jede Kopie auf der Platte
  erneut geprüft wurde. Ein Dry Run, solange nicht `dry_run=false`.
  `list_trash` listet diesen Trash (nur Einträge, deren ursprünglicher
  Ort in der MCP-Root liegt, neueste zuerst, seitenweise), und
  `restore_from_trash` holt einen zurück – an seinen ursprünglichen Pfad
  oder nach `dst`, nie über einen vorhandenen Eintrag, nie außerhalb
  einer schreibbaren Root oder an einen geschützten Ort, und gar nicht,
  wenn sein Eintrag sich nicht verifizieren lässt (das HMAC von
  core.trash).
* **archive** — packen als zip, tar.gz / tar.zst / tar.xz / tar.bz2, 7z
  (mit Passwort: AES-256, auch die Dateiliste verschlüsselt) und
  Einzeldatei-gz / zst / xz / bz2; ZIP hat keine Passwort-Option
  (ZipCrypto ist gebrochen). Einträge auflisten, ohne zu entpacken; in einen frischen
  Ordner entpacken (`x.zip` → `x`, `x-1`, …) mit den Guards aus
  `core.archive` gegen Zip-Slip, Links, Größe (1 GiB), Anzahl
  (10.000 Einträge) und Kompressionsrate (100:1, für Einträge ab
  64 MiB). Nur lokale Archive:
  ein Remote-Archiv zuerst mit `copy_path_to_backend` holen.
* **crypto** — das axross-`.axenc`-Format der GUI (AES-256-GCM,
  PBKDF2-SHA256 mit 200.000 Iterationen, höchstens 1 GiB pro Datei).
* **index** — den Offline-Metadaten-Index füllen, den `search_index` liest,
  damit `search_index` ohne GUI Daten hat; `prune` entfernt Zeilen
  verschwundener Dateien.
* **filetype** — Dateien am Inhalt erkennen (Magic Bytes, derselbe
  Detektor wie in der GUI) und eine lügende Endung melden.
* **transfer** — Dateien oder Bäume kopieren oder eine Datei
  verschieben, zwischen zwei beliebigen Backends (`local` und den mit
  `open_remote_profile` geöffneten Profilen); `resumable=true` kopiert in
  4-MiB-Segmenten mit einem Manifest unter
  `$XDG_STATE_HOME/axross/resume/`, sodass ein unterbrochener Copy
  dort weitermacht, wo er stand, wenn er mit denselben Argumenten
  erneut aufgerufen wird.
* **remote** — siehe §9.5.
* **adb** — Android-Geräte, als ADB-Profile geöffnet; siehe §9.10.
* **exec** — Befehle und Scripts auf entfernten Hosts ausführen; siehe §9.8.
* **agent** — eine Aufgabe an das eigene LLM des Users übergeben; siehe §9.9.
* **extensions** — installierte Extensions auflisten, ob eingeschaltet
  oder nicht. Keine kann über MCP laufen: `activate(api)` einer
  Extension bekommt die Qt-`ExtensionAPI` und kann nur Menü-Actions,
  Kontext-Actions und Docks hinzufügen — es gibt keine Headless-Action
  zum Aufrufen, und das Laden führt ihren Code mit den Rechten des
  Users aus.

### 9.3 Sicherheitsmodell

Jeder Guard des Basis-Servers bleibt; die Gruppen legen Schichten
darauf:

1. **Opt-in pro Gruppe.** Kein Flag, keine Gruppe.
2. **`--mcp-write` pro mutierendem Tool**, das selbst `--mcp-root`
   verlangt. Ohne es gibt es die mutierenden Tools nicht.
3. **Root-Confinement.** Jeder lokale Pfad läuft durch den
   symlink-auflösenden Root-Check aus §7.1; Walks überspringen
   Symlinks und Einträge, die außerhalb der Root landen.
4. **Nichts wird überschrieben.** Archive, entpackte Ordner, ver- und
   entschlüsselte Dateien, Metadaten-Exporte und bereinigte Kopien
   bekommen einen frischen Namen (`bundle (2).zip`, `x-1`,
   `a (2).txt`, `photo.clean (1).jpg`); Dateien, die axross selbst
   anlegt (Exporte, entschlüsselter Klartext, Ciphertext), haben
   Mode 0600.
5. **Audit.** Jedes mutierende Gruppen-Tool schreibt `attempt` und dann
   `ok` oder `refused` nach `core.mcp_server.audit` — Pfade, Namen,
   Anzahlen und Größen, nie Dateiinhalte, Passphrasen oder Passwörter.
6. **Secrets bleiben aus den Antworten.** Passphrasen und das
   7z-Passwort sind `writeOnly`-Schema-Felder, die in keinem Ergebnis,
   keinem Fehler und keiner Audit-Zeile auftauchen; `list_remote_profiles`
   listet Profile über eine Feld-Allowlist (kein Passwort, Key, Token,
   SAS oder Connection-String).
7. **Begrenzte Arbeit.** Jede Liste hat einen Cap (`max_files`,
   `max_groups`, `max_entries`, …, `truncated=true` beim Kappen); lange
   Jobs melden Progress, prüfen Cancellation und laufen unter
   `axross/tasks/start`; Ergebnisse über 16 MiB werden wie bei jedem Tool
   abgelehnt.

### 9.4 Security-Mode `paranoid`

Keine Gruppe wird als Ganzes verweigert. Was der Mode `paranoid` in der
GUI und im Scripting blockiert, bleibt hier blockiert:

* `open_remote_profile` verweigert die Legacy-Protokolle (`ftp`, `telnet`,
  `cisco-telnet`, `tftp`, `gopher`, `nntp`, `pop3`, `rsh`);
  `list_remote_profiles` meldet sie als `openable: false`.
* `metadata_*` starten kein ffprobe / ffmpeg auf Audio und Video (der
  Report nennt den Grund), genau wie in der GUI.
* `list_extensions` meldet `allowed: false` und jede Extension
  `active: false`.
* Die Script-Tools bleiben verweigert (`--mcp-allow-scripts` endet mit
  Exit 2).
* Die Gruppe `exec` bleibt verweigert (`--mcp-allow-exec` endet mit
  Exit 2).
* Die `adb`-Tools, die ein Gerät ändern (Starten, Stoppen,
  Installieren, Deinstallieren, Rechte, Neustart, SMS, AT), werden
  verweigert; die lesenden und `export_app` laufen.

### 9.5 Remote-Profile

* `list_remote_profiles` listet die gespeicherten Profile (Name, Protokoll,
  Host, Port, User, Auth-Typ, ob ein Passwort gespeichert ist,
  Production-Flag) und sagt pro Profil, ob `open_remote_profile` es verweigern
  würde (`needs_secret`: es fehlt nur ein in der GUI zu speicherndes Passwort;
  `null`, wo das von einem Keyring-Eintrag abhängt - die Liste liest keinen,
  auch nicht, um zu sehen, ob einer da ist - oder von einer SSH-Schlüsseldatei,
  die eine Passphrase wollen kann; eine Passphrase wird nie gespeichert). Daneben `protocols`: jedes Protokoll, für das axross
  ein Backend hat, aus seiner Registry zur Laufzeit (ID, Name, Anmeldeart,
  Standard-Port) - kein SDK importiert, kein Netz, kein Geheimnis.
* `open_remote_profile(profile)` verbindet über den Connection-Manager der GUI
  und registriert das Backend `profile:<name>`; jedes andere Tool
  erreicht es mit `backend: "profile:<name>"`. `close_remote_profile` gibt es
  wieder frei.
* **Credentials kommen aus dem Keyring**, und nur, wenn das Profil sein
  Passwort speichert ("Store password" im Connection-Dialog). Der
  MCP-Server fragt nie nach: ein Profil, das ein nicht gespeichertes
  Passwort braucht, ein SSH-Host-Key, der noch nicht in
  `~/.ssh/known_hosts` steht, oder ein Browser-Login (OneDrive,
  SharePoint, Google Drive, Dropbox) wird mit einem Fehler verweigert,
  der das sagt. So ein Profil einmal in der GUI verbinden.
* **`--mcp-root` gilt nicht für Remote-Pfade**: ein Profil erreicht,
  was sein Server diesem Account erlaubt. Ein Profil, das auf das
  lokale Dateisystem führt, wird verweigert, weil es die Root umgehen
  würde.
* **Production-Profile sind über MCP read-only**: der Countdown der GUI
  vor einer destruktiven Operation lässt sich nicht anzeigen, also wird
  jede Mutation auf ihnen verweigert.
* Geöffnete Profile gelten pro Session auf HTTP (ein Client sieht nie
  die eines anderen), höchstens 8 pro Session; endet eine HTTP-Session
  (`DELETE` oder Idle-Eviction), werden ihre Verbindungen geschlossen.
* Beliebige URLs zu öffnen wird nicht angeboten: eine vom LLM gewählte
  URL könnte den Server auf `sftp://localhost` mit dem SSH-Agent des
  Users richten oder auf eine lokale Datei (`sqlite://`,
  `git+local://`) und so `--mcp-root` umgehen. Ein gespeichertes Profil
  ist die eigene Entscheidung des Users.
* Welche Protokolle ein Profil nennen kann: jedes Protokoll des
  Verbindungsdialogs. Die zehn reinen URL-Backends (`exchange`, `git`, `ldap`, `mongodb`, `postgres`, `redis`, `rsh`, `slp`, `sqlite`, `wmi`)
  haben keinen Verbindungsdialog und damit kein Profil; über MCP
  erreichen sie nur die Script-Tools (`--mcp-allow-scripts`, stdio) mit
  `axross.open_url`. `tests/test_mcp_protocol_matrix.py` hält diese
  Aufteilung gegen die Backend-Registry.

### 9.6 Ein JSON-RPC-Call pro Gruppe

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_metadata","arguments":{"path":"/home/me/data/IMG_0001.jpg"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan_duplicates","arguments":{"path":"/home/me/data/photos"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_archive","arguments":{"path":"/home/me/data","names":["report","notes.txt"],"archive_name":"bundle","format":"7z","password":"…"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"extract_archive","arguments":{"path":"/home/me/data/bundle.zip"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"encrypt_file","arguments":{"path":"/home/me/data/notes.txt","passphrase":"…"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"build_index","arguments":{"path":"/home/me/data"}}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scan_file_types","arguments":{"path":"/home/me/data/inbox","mismatches_only":true}}}
{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"copy_path_to_backend","arguments":{"src":"/home/me/data/report","dst_backend":"profile:nas","dst":"/backup/report","resumable":true}}}
{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"open_remote_profile","arguments":{"profile":"nas"}}}
{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_extensions","arguments":{}}}
```

Ein langer Job im Hintergrund, auf beiden Transporten abbrechbar:

```json
{"jsonrpc":"2.0","id":11,"method":"axross/tasks/start","params":{"name":"scan_duplicates","arguments":{"path":"/home/me/data"}}}
{"jsonrpc":"2.0","id":12,"method":"axross/tasks/status","params":{"task_id":"<task_id>"}}
{"jsonrpc":"2.0","id":13,"method":"axross/tasks/cancel","params":{"task_id":"<task_id>"}}
```

### 9.7 Maschinenlesbares Manifest

`axross --mcp-list-tools` nimmt dieselben Flags `--mcp-tools`,
`--mcp-write`, `--mcp-allow-scripts` und `--mcp-allow-exec` (und
`AXROSS_MCP_*`-Variablen)
wie der Server, startet nichts und gibt JSON aus: pro Tool `name`,
`group`, `mutating`, `required_flags`, `transports`, `timeout_class`,
`timeout_seconds`, `description` und `input_schema`, dazu die
Gruppen-Tabelle und die sieben Timeout-Klassen (`quick`, `walk`, `write`,
`preview`, `stream`, `long`, `script`; Aufbau wie im Beispiel in
[MCP.md §9.7](MCP.md)).

Jedes Schema nennt Typen, Pflichtfelder, Enums, Defaults und Grenzen,
und Gruppen-Tools lehnen unbekannte Argumente ab
(`additionalProperties: false`). [`mcp-tools.json`](mcp-tools.json) ist
das Manifest für `--mcp-tools all,adb --mcp-write --mcp-allow-scripts
--mcp-allow-exec` (jede Gruppe); `tests/test_mcp_manifest.py` schlägt fehl, sobald es
nicht mehr zum Code passt. [LLM_GUIDE.md](LLM_GUIDE.md) ist die kurze
Anleitung für LLM-Clients (englisch); ihr Tool-Katalog wird aus diesem
Manifest erzeugt.

### 9.8 Befehle auf entfernten Hosts (`exec`)

`--mcp-tools exec --mcp-allow-exec` fügt ein Tool und ein Feld hinzu:

* `list_backends` gibt jedem Backend `commands` und listet mit
  `can_run_commands=true` nur die, die Befehle ausführen können;
  `commands` ist `posix-shell` (SSH, SCP, Telnet,
  rsh, ADB), `powershell` (WinRM) oder `ios-show` (Cisco Telnet). Ein
  gespeichertes Profil vorher mit `open_remote_profile` (Gruppe `remote`)
  öffnen.
* `run_backend_command(backend, command, stdin?, env?, timeout?, max_output?)`
  führt einen Befehl aus und liefert `{returncode, stdout, stderr,
  truncated_stdout, truncated_stderr}`. Ein Exit-Status ungleich 0 ist
  ein Ergebnis, kein Fehler. Telnet und ADB haben keinen eigenen
  Fehlerkanal: ihr stderr kommt in `stdout` an.
* `run_backend_command(backend, script, interpreter?, args?, env?, …)` –
  `script` statt `command` – schickt
  das Script über stdin an `sh -s --`, `bash -s --`, `python3 -` oder
  `perl -` (Default `sh`), mit `args` gequotet dahinter. Ein WinRM-Host
  führt das Script als PowerShell aus (`interpreter: "powershell"`,
  keine `args`); ein Cisco-Gerät führt keine Scripts aus. Das frühere
  `run_backend_script` ruft es so auf.

Grenzen und Schutz:

* **Eigenes Opt-in.** `--mcp-allow-exec` gibt es nur als Flag (keine
  `AXROSS_MCP_*`-Variable), `--mcp-tools all` ohne es registriert das
  Tool nicht, und `--mcp-write` schaltet es nicht frei. Der
  Security-Mode `paranoid` verweigert das Flag (Exit 2).
* **Nur entfernt.** Ein Backend ohne entfernte Shell — das lokale
  Dateisystem, S3, WebDAV, … — wird mit „has no remote shell"
  abgelehnt. Ein Befehl geht nur an die Shell des Hosts, mit dem ein
  Backend verbunden ist, nie in einen lokalen Prozess des Servers (das
  tun die Script-Tools, nur über stdio); deshalb wird `exec` auch über
  HTTP angeboten.
* **Production-Profile führen nichts aus** (§9.5).
* **Cisco: nur `show`-Befehle.** Alles andere (`configure`, `reload`,
  `write memory`, eine zweite Zeile) wird abgelehnt, bevor es gesendet
  wird, ebenso die Output-Modifier, die auf Flash schreiben
  (`| redirect`, `| tee`, `| append`, `>`); `| include`, `| exclude`,
  `| begin`, `| section` und `| count` bleiben erlaubt.
* **stdin** erreicht den Befehl bei Telnet und ADB über eine temporäre
  Datei (danach entfernt), bei SSH, SCP und rsh direkt; WinRM und Cisco
  lehnen es ab.
* **env**-Namen müssen `[A-Za-z_][A-Za-z0-9_]*` entsprechen; Werte
  werden für die entfernte Shell gequotet (`export K='v'; ` bzw.
  `$env:K = 'v'; `).
* **Begrenzt.** `timeout` 1–3600 s (Default 60), `max_output` bis 16 MiB
  stdout (Default 1 MiB), stderr höchstens 1 MiB; die `truncated_*`-Flags
  zeigen, wann Output abgeschnitten wurde.
* **Audit ohne Inhalt.** Jeder Call schreibt `attempt` und `ok` oder
  `refused` mit Backend, dessen Klasse, Länge und den ersten 16
  Hex-Ziffern des SHA-256 des Befehls, der stdin-Länge und dem
  Exit-Status — nie den Befehl, sein stdin oder seinen Output, die oft
  Passwörter enthalten.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"open_remote_profile","arguments":{"profile":"web01"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_backend_command","arguments":{"backend":"profile:web01","command":"df -h /","timeout":30}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_backend_command","arguments":{"backend":"profile:web01","interpreter":"python3","script":"import sys; print(sys.argv[1:])","args":["a b","c"]}}}
```

### 9.9 Eine Aufgabe an das lokale LLM übergeben (`agent`)

`--mcp-tools agent` fügt `list_llm_profiles()` hinzu – Namen und Modelle
der Profile und welches aktiv ist, nie einen Schlüssel, einen Endpunkt oder
einen Host – und `run_llm_agent(task, llm_profile?, groups?, max_steps?)`
(der frühere Argumentname `profile` geht weiter): der Client - ein anderes LLM - übergibt eine Aufgabe an das
eigene Modell des Users, das aktive LLM-Profil der axross-GUI (LM
Studio, Ollama, vLLM, llama.cpp; jeder OpenAI-kompatible Server) oder
das genannte. Dieses Modell arbeitet mit den Read-only-Datei-Tools von
axross innerhalb der MCP-Root, dazu den Read-only-Tools der in `groups`
genannten Gruppen, und der Call liefert
`{answer, stopped, calls, profile, model}`. `remote` und `extensions`
reichen über die Root hinaus (gespeicherte Verbindungen mit ihren
gespeicherten Zugangsdaten, der Code der Extensions): `groups` darf sie
nur nennen, wenn der Server selbst mit ihnen in `--mcp-tools` gestartet
wurde.

* **Es ändert nichts.** Der innere Agent bekommt kein Write-, Exec-,
  Script- oder Agent-Tool: auf einem headless Server könnte niemand
  eine Änderung bestätigen. Änderungen mit einem lokalen Modell laufen
  über das Agent-Dock der GUI, das vor jeder einzelnen fragt.
* **Der Inhalt bleibt, wohin das Profil zeigt.** Ein Profil, dessen
  Server nicht auf diesem Rechner oder in seinem Netz liegt (oder über
  einen Proxy erreicht wird), braucht die in der GUI gegebene
  Zustimmung; ohne sie wird der Call abgelehnt, bevor etwas gesendet
  wird.
* **Begrenzt.** `max_steps` (1–30, Default 10) Modell-Requests;
  Tool-Ergebnisse werden für das Modell gekürzt; der Call läuft in der
  Timeout-Klasse `long`; `axross/tasks/cancel` beendet ihn nach dem laufenden
  Modell-Request.
* Der API-Key kommt aus dem Keyring und steht in keinem Ergebnis und
  keiner Log-Zeile.

### 9.10 Android-Geräte (`adb`)

`--mcp-tools remote,adb` fügt 20 Tools für ein Android-Gerät hinzu, das
als ADB-Profil offen ist (`open_remote_profile`: TCP zum `adb tcpip`-Port
des Telefons, USB oder der adb-Server dieses Rechners). Jedes adb-Tool
nimmt die Backend-ID, und zwar zwingend: `backend: "profile:phone"`. Die
Tools, die das Gerät oder die MCP-Root ändern, gibt es nur mit
`--mcp-write`. `all` schließt die Gruppe nicht ein (seit 0.15.184): nenne
sie, `--mcp-tools all,adb`.

| Tool | Was es tut | Was Android erlaubt |
|---|---|---|
| `get_device_info` | Hersteller, Modell, Android-Version, SDK, Sicherheitspatch, Build, ABIs, Seriennummer, IMEI / MEID, die UID der Shell | die Build-Properties überall; die IMEI nur, wo der Telefondienst der Shell antwortet oder eine Herstellereigenschaft sie trägt (Luhn-geprüft), sonst null mit Grund |
| `list_device_properties` | `getprop`, gefiltert per Glob | überall |
| `get_battery_status` | Ladung, Zustand, Gesundheit, Temperatur, Spannung | überall; `simulated`, wenn `dumpsys battery set` die Werte überschreibt |
| `list_apps`, `get_app_info` | Pakete mit Version, UID, Installer, System / Nutzer, aktiv; Versionen, Zeiten, Flags, APK-Pfade und Rechte einer App | überall (ältere `pm`-Optionen fallen zurück) |
| `list_running_apps` | Apps mit Prozess, ihre PIDs und ihr Speicher, die App im Vordergrund | `ps -A` (vor Android 8 ein schlichtes `ps`) |
| `get_logcat` | die neuesten Log-Zeilen nach Priorität, Tag oder App | überall; nach App erst ab Android 7 |
| `take_screenshot` | der Bildschirm als Bild (mit `out` und `--mcp-write`: ein neues PNG in der Root) | sichere Fenster bleiben schwarz |
| `list_sms` | `content://sms` nach Ordner, neueste zuerst, seitenweise | nur wo die Shell READ_SMS hat (auf vielen Builds nicht) |
| `start_app` / `stop_app` | die Launcher-Activity (der Monkey, wo Android sie nicht auflöst) / `am force-stop` | überall |
| `install_app` / `uninstall_app` | eine `.apk` aus der MCP-Root über `/data/local/tmp` (danach entfernt) / `pm uninstall` | das Telefon kann ablehnen: andere Signatur, Downgrade, Installation über USB aus (Xiaomi), ein sehr altes Ziel-SDK; System-Apps werden verweigert |
| `export_app` | die APK-Dateien einer App (Basis und Splits) in einen Ordner der MCP-Root | überall |
| `grant_permission` / `revoke_permission` | `pm grant` / `pm revoke` eines Laufzeitrechts, zurückgelesen | nur Laufzeit- und Entwicklungsrechte |
| `reboot_device` | in Android, Recovery oder den Bootloader | die meisten Builds lassen die Shell neu starten |
| `write_sms` | eine Nachricht in Posteingang, Gesendet oder Entwürfe, zurückgelesen | seit Android 4.4 schreibt nur die Standard-SMS-App; das Schreiben der Shell fällt still weg, außer ihre App-Op WRITE_SMS ist erlaubt – das Tool liest zurück und sagt es |
| `compose_sms` | öffnet die SMS-App mit Nummer und Text | sendet nie selbst: ein Mensch tippt auf Senden |
| `send_at_command` | ein AT-Befehl an das Modem, eine Antwort von höchstens 4 KiB, 1–30 s | nur wo ein Modem-Knoten existiert und root ihn öffnet (`adb root`, `su`) |

Schutz:

* **Befehle sind Argumentlisten**, jedes Argument für die `sh` des Geräts
  gequotet; ein Argument mit einem Steuerzeichen außer Tab wird
  abgelehnt, ebenso eine Befehlszeile über 16 KiB. Paket-, Activity- und
  Rechtenamen, Property-Filter, Log-Tags, Telefonnummern, SMS-Ordner,
  AT-Befehle (kein `;`) und Modem-Knoten werden vorher gegen enge Muster
  geprüft.
* **Antworten sind nicht vertrauenswürdiger Text:** Steuer-, Bidi- und
  andere unsichtbare Zeichen (U+061C, U+2060–U+206F, die Tag-Zeichen)
  fallen weg, jedes Feld und jede Liste ist begrenzt, Zahlen gelten nur
  aus ASCII-Ziffern. Wo der eigene Text einer App die Zeilen einer
  Antwort nachahmen kann (ihr versionName in `dumpsys package`), sagt
  `get_app_info` `consistent: false`, statt der Kopie zu trauen.
* **Die APK** von `install_app` wird über die begrenzte Root geöffnet:
  kein `..`, kein symbolischer Link, kein zweiter Hardlink, ein reguläres
  ZIP von höchstens 4 GiB; gesendet wird aus der geöffneten Datei, bei der
  geprüften Größe abgeschnitten (eine Datei, die dabei wächst, wird
  abgelehnt), und ihre Kopie in `/data/local/tmp` wird auch entfernt, wenn
  das Senden oder die Installation scheitert.
* **Produktionsprofile und der Mode paranoid:** die Tools, die das Gerät
  ändern, werden auf einem als Produktion markierten Profil und im
  Security-Mode paranoid verweigert; die lesenden laufen.
* **Audit:** jeder ändernde Call schreibt `attempt` und `ok` oder
  `refused` mit Backend, Paket und Recht – nie einen SMS-Text, eine
  Telefonnummer oder einen AT-Befehl (nur dessen SHA-256-Anfang und
  Länge).
* **Zeit:** jeder Call hat eine Frist; danach startet kein Befehl mehr,
  und `notifications/cancelled` beendet ihn zwischen zwei Befehlen.
* `run_llm_agent` bekommt keines dieser Tools, der Agent der GUI auch
  nicht.
