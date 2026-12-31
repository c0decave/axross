# axross – Bedienung

Diese Anleitung beschreibt, was du mit axross tun kannst, sobald es
läuft. Installation: siehe [INSTALL.md](../INSTALL.md). Sie ist das
deutsche Handbuch von axross; *Hilfe → Handbuch* (**F1**) zeigt sie.

Sprachen: [English](USAGE.md) · **Deutsch** · [Español](USAGE_es.md)

## Auf einen Blick

axross ist ein Dateimanager für mehr als 30 Protokolle, im Stil des Total
Commander: Du arbeitest mit Servern, Cloud-Speichern und Postfächern
(SFTP, SMB, WebDAV, S3, IMAP, …) genauso wie mit den Dateien auf deinem
Rechner – im selben Fenster und mit denselben Handgriffen.

- **So viele Panes, wie das Fenster fasst.** Teile das Fenster waagerecht oder
  senkrecht; jedes Pane hat seine eigene Verbindung – links dein Rechner,
  rechts ein Server, darunter ein Cloud-Bucket. Mit F5 kopierst du von
  einem Pane ins andere, mit F6 verschiebst du.
- **Dieselben Funktionen auf jeder Verbindung.** Papierkorb,
  sicheres Speichern (eine Datei ist nie nur halb geschrieben),
  verschlüsselte Dateien, frühere Versionen einer Datei und die Suche nach
  doppelten Dateien funktionieren überall – auch auf Servern, die das
  selbst nicht können.
- **Ein KI-Programm kann mitarbeiten.** axross kann ohne Fenster als
  MCP-Server laufen; ein LLM-Programm wie Claude Desktop erreicht dann
  über axross deine Verbindungen. Es darf erst einmal nur lesen –
  Schreiben erlaubst du ausdrücklich mit `--mcp-write` (siehe
  [MCP-Server](#mcp-server)).

## Handbuch und Touren

- **Hilfe → Handbuch** (**F1**)
  zeigt diese Anleitung in axross, in der Sprache der Oberfläche (Deutsch
  und Spanisch haben eine eigene, jede andere Sprache bekommt die
  englische): links das Inhaltsverzeichnis, darüber ein Suchfeld (Eingabe
  findet den nächsten Treffer), Links zwischen den Abschnitten. Es holt
  nichts aus dem Netz und zeigt keine Bilder; Links auf die anderen
  Dokumente öffnen sie auf GitHub im Browser.
- **F1 öffnet den Abschnitt zu dem Bereich, in dem du gerade bist**: in
  einem Datei-Pane *Multi-Pane-Layout*, in seinem Adress- oder Filterfeld
  *Pfadleiste*, im Dock *Übertragungen* den gleichnamigen Abschnitt, im
  Agent-Dock *Agent-Dock*, im *Connection Manager* den Abschnitt
  *Verbindungen*, und in *Bearbeiten → Einstellungen…* den Teil zur
  gezeigten Seite (*Logging*, *Updates*, die Seiten
  des Agenten …; der Rest *Einstellungen*). Überall sonst öffnet F1 das
  Inhaltsverzeichnis. Die Liste der Tastenkürzel liegt auf **Strg+F1**
  (*Hilfe → Tastatur-Shortcuts*).
- **Hilfe → Touren…** listet geführte Touren über das
  echte Fenster: *Erste Schritte*, *Mit einem Server verbinden*, *Sicher
  kopieren und synchronisieren*, *Finden und ordnen*, *Automatisieren* und
  *Extensions und Funktionen*. Eine Tour dunkelt das Fenster um den Teil
  ab, den sie erklärt, und rahmt ihn ein – der Teil bleibt bedienbar –,
  daneben steht ein Kasten mit *Schritt k von n*, **Zurück**, **Weiter**
  und **Tour beenden**; **Esc** beendet die Tour auch. Ein Schritt, dessen
  Teil nicht im Fenster ist (ein Dock oder eine Extension ausgeschaltet,
  ein Pane geschlossen, eine Symbolleiste ausgeblendet), wird übersprungen, und
  der nächste Schritt sagt, welche übersprungen wurden; ein geschlossenes
  Agent-, Scripts- oder Console-Dock wird für seinen Schritt geöffnet und
  am Ende der Tour wieder geschlossen.
- **Der erste Start** bietet die Tour *Erste Schritte* einmal an, als
  Hinweis in der Statusleiste (*Tour „Erste Schritte“ starten*, *Nein
  danke*) – nie als Dialog. *Bearbeiten → Einstellungen… → Allgemein → Touren* bietet
  sie beim nächsten Start wieder an oder gar nicht (`offer_tour_at_start`
  in `settings.json`).

## Verbindungen

Im Connection Manager (Strg+Umschalt+N) legst du Profile an; die
Schnellverbindung (Strg+N) öffnet ein gespeichertes. Jedes Profil
wählt ein Protokoll und speichert Host, Benutzername, Anmeldung, Proxy und
die Optionen des Protokolls. Sensible Felder (Passwörter,
OAuth-Secrets, Azure-Verbindungszeichenfolgen) gehen in den Schlüsselbund
des Systems (Keyring); die Profil-JSON selbst enthält nie Zugangsdaten im
Klartext. Speicherst du ein Profil unter neuem Namen, wandern seine
Lesezeichen, Terminal-Lesezeichen, Smart Folders und gespeicherten Panes
zum neuen Namen mit. Ein Profil, das in einem axross umbenannt wurde,
bleibt umbenannt, wenn ein anderes axross beendet wird. Ein neues Profil darf nicht `local` heißen – so heißt
die lokale Shell in Terminal-Lesezeichen und gespeicherten Layouts.

- **Wo sich eine Verbindung öffnet.** Solange das Ziel-Pane unbenutzt ist –
  ein lokales Pane, noch im Home-Ordner, nicht weiternavigiert, nichts
  ausgewählt, kein Filter getippt –, öffnet sich eine neue Verbindung an
  seiner Stelle; beim ersten Start bekommt der Server so die rechte Hälfte
  des Fensters statt eines dritten, schmalen Panes. Das letzte lokale Pane
  wird nie ersetzt: eine zweite Verbindung öffnet sich neben der ersten.
  Sonst öffnet sie sich in einem neuen Pane rechts. Immer ein neues Pane
  bekommst du mit gedrückter **Umschalttaste** beim Klick auf die
  Verbindung (oder auf *Verbinden*),
  mit dem Haken *In neuem Pane öffnen* im Connection Manager oder per
  Rechtsklick auf ein Profil in der Schnellverbindung → *In neuem Pane
  verbinden*.

- **Eine Verbindung klonen.** Rechtsklick auf ein Profil in der
  Schnellverbindung → *Config klonen…* (oder *Datei → Verbindung
  klonen…*, mit Strg+K auch als „Verbindung klonen“ zu finden): Der
  Connection Manager öffnet sich für ein neues Profil mit allen
  Einstellungen des alten – Host, Benutzer, Port, Schlüsseldatei, Proxy,
  Protokoll-Optionen –, benannt „*Name* (Kopie)“ und markiert, sodass du
  gleich den neuen Namen tippst. Kein Passwort und kein anderes
  gespeichertes Geheimnis wird kopiert, das des Originals wird nicht
  einmal gelesen: Eine Kopie geht meist an einen anderen Host, und dort
  hat dieses Passwort nichts verloren. Tippe das eigene der Kopie ein
  (mit *Im Keyring speichern* bleibt es der Kopie), oder nutze weiter das
  Original. *Speichern* oder *Verbinden* legt das neue Profil an – ein
  vergebener Name wird abgelehnt, das Original ändert sich nie;
  *Abbrechen* legt nichts an. Vertraute Host-Schlüssel gelten weiter je
  Host und Port.
- **Verbindungen mit Bookmark.** In der Schnellverbindung zeigt ein
  Profil, das ein Bookmark öffnet – ein Ordner-Bookmark oder ein
  Shell-Bookmark (der Abschnitt *Shells*) –, das Bookmark-Symbol (mit
  seinem Sicherheitssymbol in der Ecke) und rechts „Bookmark“; sein
  Tooltip nennt die Bookmarks („Bookmarks: ~/projects, /srv/www“,
  „Shell-Bookmark: ~“). Ein Bookmark zählt für das Profil, über das ein
  Klick darauf verbindet – nie für ein anderes Profil mit ähnlichem
  Namen –, und die Liste folgt einer Bookmark-Änderung sofort, auch
  während sie offen ist.

- **Wie eine Verbindung geschützt ist.** Ein Symbol neben jeder Verbindung –
  im Pane-Kopf, im Workspace-Tab (seine schwächste Verbindung), an
  Bookmarks, in der Schnellverbindung – zeigt Klartext, nur signiert, TLS (mit einer
  Schwäche), SSH-verschlüsselt oder Ende-zu-Ende; der Tooltip sagt genau was
  und ob es auf der laufenden Verbindung ausgehandelt oder nur konfiguriert
  ist (FTP Klartext, FTPS TLS 1.3 mit geprüftem Zertifikat, SMB 3.1.1
  verschlüsselt oder nur signiert, WebDAV http oder https, NFS AUTH_SYS
  Klartext, IMAP, POP3 und LDAP mit STARTTLS ...); WinRM über HTTP (5985)
  oder mit ungeprüftem Zertifikat zeigt TLS mit einer Schwäche.

- **Fehlende Features.** *Hilfe → Funktionen…* listet jedes optionale
  Feature – Verbindungen, Dateianalyse und Archive, externe Tools wie
  ripgrep, rsync oder qemu-img, Sleuth Kit, TestDisk / PhotoRec und
  VBoxManage der Forensic- und VirtualBox-Extensions – als installiert
  oder fehlend, mit dem Weg dahin.
  *Auswahl installieren* startet `python -m pip install …` in der Python,
  die axross ausführt, nach einer Rückfrage mit dem Befehl (Ausgabe im
  Log, meist ohne Neustart); ein Frozen-Build verlinkt den
  axross-full-Download desselben Releases; ein Tool zeigt den
  Paketbefehl dieses Systems zum Kopieren. Ein Backend mit fehlenden
  Abhängigkeiten oder eine Analyse ohne sift bietet dasselbe Fenster an.
- **Host-Key-Verifizierung.** Erstkontakt bei SSH zeigt einen
  SHA-256-Fingerprint-Dialog vor dem Connect; vertraute Keys
  persistieren in `~/.ssh/known_hosts`. Ein Key, der sich seit der
  letzten Verbindung geändert hat, zeigt *Host-Key geändert*: Host und
  Port (und den Jump-Host oder Proxy), den alten und den neuen
  Fingerabdruck (`SHA256:…`) sowie Datei und Zeile des alten Keys.
  *Abbrechen* ist die Vorgabe (Eingabe und Escape). Nach einer
  Neuinstallation des Servers oder einem Schlüsseltausch, von dem du
  weißt, hake *Ich habe den neuen Fingerabdruck geprüft* an und wähle
  *Alten Schlüssel entfernen und dem neuen vertrauen*: Die alten Keys
  genau dieses Hosts und Ports verlassen known_hosts (eine Sicherung
  `known_hosts.axross-bak-<Zeit>` bleibt daneben), der neue Key wird
  eingetragen und axross verbindet sich erneut – und akzeptiert nur
  diesen Key. Sonst prüfe den Fingerabdruck zuerst mit dem Administrator
  des Servers. Skripte und der Headless-MCP-Server ersetzen nie einen
  Key; eine schreibgeschützte known_hosts bleibt, wie sie ist.
- **OAuth-Flows.** OneDrive / SharePoint / Google Drive / Dropbox
  öffnen einen Browser für den Consent-Schritt (Dropbox fragt danach den
  angezeigten Code in einem Fenster ab). Der Verbindungsdialog nennt je Dienst,
  was wo anzulegen ist; Googles Client-Datei füllt beide Felder (Import Client
  JSON…). Tokens werden unter
  `~/.config/axross/<provider>_token.json` mit `0o600` ab Geburt
  gespeichert. Profil-Proxies gelten für API-/Token-Traffic, den
  axross selbst kontrolliert; die externe Browser-Consent-Seite kann
  die Proxy-Einstellungen des Browsers oder des Systems verwenden. App-Registrierung pro Anbieter:
  [OAUTH_SETUP.md](../OAUTH_SETUP.md). Eine abgelaufene oder widerrufene
  Anmeldung sagt das und bittet um neues Verbinden; nur Verbinden oder Neu
  verbinden öffnet den Browser, und die Anmeldung dort muss binnen 5 Minuten
  fertig sein.
- **Proxy-Support.** Per Profil SOCKS5 / SOCKS4 / HTTP-CONNECT für
  Backends mit echtem Transport-Hook. SOCKS5 löst Hostnamen
  serverseitig auf (kein DNS-Leak). SOCKS4 hängt vom Transport ab:
  Raw-Socket-Backends können SOCKS4a für serverseitige Namensauflösung
  nutzen, HTTP-SDK-Stacks können lokal auflösen. Für DNS-Leak-Schutz
  SOCKS5 verwenden. rsync schickt über SOCKS4 Hostnamen als SOCKS4a. Mit
  einem Proxy braucht *IP-Version* IPv4 oder IPv6 die IP-Adresse des
  Servers: Mit einem Hostnamen verbinden SFTP und SCP nicht, weil der Proxy
  Namen auflöst; ein rsync-Host mit Shell-Zeichen wird abgelehnt. Backends ohne sauberen SOCKS/HTTP-Support warnen
  statt Proxy-Felder still zu ignorieren. S3 ist nur über HTTP-CONNECT
  proxyfähig; Rsync kann über OpenBSD `nc` `proxy_username`, aber kein
  `proxy_password` transportieren. Requests-basierte SDK-Sessions, die
  axross kontrolliert, ignorieren `HTTP_PROXY` / `HTTPS_PROXY` aus der
  Prozess-Umgebung; das Profil ist die Quelle der Route.
- **Produktionsserver.** *Produktion (destruktive Operationen mit
  Countdown bestätigen)* in der Gruppe Verbindung des Connection Managers
  markiert das Profil: das erste Löschen, Verschieben, Umbenennen oder
  Überschreiben darauf in einem Pane wartet ein paar Sekunden mit einem
  Countdown, den *Abbrechen* oder Esc abbricht. Siehe
  [DAILY_DRIVER_de.md](DAILY_DRIVER_de.md#production-tarpit).
- **OpSec-Overrides.** Profil-Felder steuern SSH-Keepalive,
  SMB-Workstation-Name, Telnet-NAWS, rsync-Metadaten-Stripping. Siehe
  [OPSEC.md](OPSEC.md) für das Threat-Modell.
- **SFTP bei verlorenem Netz und langsamen Servern.** Schickt der Server
  60 s lang nichts, fragt axross die SSH-Verbindung, ob sie noch lebt
  (eine Keepalive-Anfrage, nur dann – kein fester Takt, siehe
  [OPSEC.md](OPSEC.md)). Keine Antwort: Die Anfrage scheitert mit „hat
  nicht rechtzeitig geantwortet“, statt ewig zu warten (WLAN weg, VPN
  getrennt); die nächste Aktion öffnet einen neuen Kanal. Eine Antwort:
  Der Server lebt, ist aber langsam (Band- oder HSM-Rückruf, eine
  ausgelagerte Cloud-Datei), und axross wartet weiter, bis zu 30 Minuten
  für eine Anfrage. Dasselbe gilt für die Befehle, die axross auf dem
  Server ausführt – die Prüfsumme nach jedem Upload, eine serverseitige
  Kopie: Ein langer Befehl wird abgewartet, ein totes Netz beendet ihn.
  Die 60 s gelten pro Profil: **Verbinden → SFTP-Timeout** (*Standard
  (60 s)*, bis 3600 s). „Abbrechen“ stoppt eine SFTP- oder
  SCP-Übertragung sofort, auch während sie auf das Netz oder die
  Prüfsumme wartet; eine Übertragung, die hinter einer toten Leitung
  hängt, schließt die Verbindung nach weiteren 10 s (dann neu verbinden)
  – außer Terminals oder andere Panes nutzen die Verbindung und sie
  antwortet noch: Dann wird nur der Kanal der Übertragung geschlossen.
- **Google Drive: Docs, Sheets, Slides und geteilte Ablagen.** Ein
  Google Doc erscheint als `<Name>.docx`, ein Sheet als `.xlsx`, Slides
  als `.pptx`, eine Zeichnung als `.pdf` – ohne Größe – und wird als
  dieser Export gelesen (geöffnet, kopiert); Google exportiert höchstens
  10 MB eines Dokuments. Sie sind hier schreibgeschützt: Überschreiben
  wird abgelehnt, speichere unter einem anderen Namen. Ein Verschieben
  aus Drive heraus wird abgelehnt, bevor etwas kopiert wird – dem Export
  fehlen Kommentare, Vorschläge, Versionsverlauf und Freigaben, und das
  Verschieben würde das Original löschen: kopiere stattdessen. Ein
  gelöschtes Google Doc, Sheet oder Slides, oder ein gelöschter Ordner,
  landet im Papierkorb von Drive (dort 30 Tage wiederherstellbar); eine
  normale Datei wird gelöscht. Ein Formular oder
  eine Site hat keine Dateiform und sagt das beim Lesen. Einträge einer
  geteilten Ablage (Shared Drive), die von My Drive aus erreichbar sind
  (mit dir geteilt, der Ordner einer Verknüpfung), gehen wie alle
  anderen; die geteilten Ablagen selbst werden nicht aufgelistet (noch
  kein Ordner `/Shared drives/<Name>`) – öffne sie im Browser oder lege
  in My Drive eine Verknüpfung an; Hochladen, neue Ordner und Freigaben
  gehen auch auf solchen Elementen. Ein abgebrochenes Überschreiben auf
  OneDrive oder Google Drive, dessen letzter Teil schon beim Server sein
  kann, wird wie jedes unterbrochene Schreiben zurückgerollt, die alte
  Datei kommt also zurück.
- **Mail als Dateien (IMAP, POP3, Exchange).** Eine Nachricht heißt
  `<ID>_<Betreff>.eml`, der ganze Name höchstens 200 UTF-8-Bytes (ID und
  `.eml` ganz, ein langer Betreff an einem Zeichen gekürzt), damit sie
  sich in jeden lokalen Ordner kopieren lässt; ein Anhang behält seine
  Endung. Namen, die früher länger waren (CJK- oder Emoji-Betreffs, die
  langen ItemIds von Exchange), sind jetzt kürzer; IMAP und POP3 nehmen
  den alten Namen weiter an, und ein Mail-Dock hält die umbenannte
  Nachricht nicht für neu. Der Ordner `<UID>` neben einer IMAP-Nachricht
  listet ihre Anhänge; er lässt sich nicht für sich löschen – lösche die
  `.eml`, um die Nachricht zu löschen. POP3 verbindet sich nach einem
  Verbindungsabbruch neu; Löschungen, die über diese Verbindung gingen,
  sind nicht festgeschrieben (POP3 schreibt erst beim QUIT fest), und
  ein Fehler sagt das – ebenso, wenn das QUIT beim Trennen scheitert.
  Auf einem POP3-Server ohne UIDL wird eine Nachricht nach dem
  Neuverbinden an Headern und Größe wiedergefunden; sind zwei gleich,
  wird das Löschen abgelehnt.
- **Git-Repositories per URL.** Eine `git+https://`-Sitzung (ssh, git,
  file) ist ein zwischengespeicherter Klon, der dem Remote folgt: Beim
  Öffnen wird gefetcht, ein Branch ohne Ungepushtes folgt origin (auch
  nach einem Force-Push oder Löschen), und jedes Speichern wird sofort
  committet und gepusht (nur Fast-Forward). Scheitert ein Push, bleibt
  der Commit im Cache und das Speichern meldet es; die Statuszeile des
  Panes zeigt „nicht zu origin gepusht: main (1)“, bis das nächste
  Speichern ihn pusht. Hat jemand anderes auf den Branch gepusht, holt
  ein Speichern erst dessen Stand: Änderungen an anderen Dateien bleiben,
  deine kommt obendrauf; hat er dieselbe Datei geändert, wird das
  Speichern abgelehnt (aktualisieren und wiederholen). Noch nicht
  gepushte Commits werden auf den neuen Stand von origin gesetzt, wenn
  sie andere Dateien betreffen; sonst bleiben sie auf einem neuen Branch
  `axross/unpushed-<Datum>-<Zeit>` – die Meldung nennt ihn –, und der
  Branch zeigt den Stand von origin: Öffne den neuen Branch, um deine
  Dateien zurückzukopieren. Dieser Branch wird unter demselben Namen
  nach origin gepusht und überlebt so einen gelöschten Cache; lehnt
  origin ihn ab, sagt die Meldung, dass er nur im lokalen Cache liegt
  (`~/.cache/axross/git/...`) – kopiere die Dateien dann bald heraus.
  Verloren geht so oder so nichts. Dateien unter einem Ordner `.git`
  (in jeder Schreibweise) lassen sich nicht in ein Repository speichern
  oder verschieben, und ein neuer Branch braucht einen gültigen
  Git-Branch-Namen. Ein Umbenennen (einer Datei oder eines
  ganzen Ordners) ist ein Commit und ein Push: Es kommt ganz oder gar
  nicht an. Speichern kurz hintereinander (binnen 2 s nach dem letzten
  Fetch oder Push) fragt origin nicht erst; sein Push überschreibt
  trotzdem keine fremde Arbeit und holt wie oben auf. Ist das
  Remote nicht erreichbar, öffnet
  sich die zwischengespeicherte Kopie schreibgeschützt, und die
  Statuszeile sagt „offline“. Skripte können `auto_push=False` übergeben
  und mit `axross.git_push()` pushen.

- **Datenbanken, Verzeichnisse und mehr in „Mit Server verbinden“.**
  SQLite (*Datenbankdatei*), Git (*Repository*: eine URL, `user@host:pfad`
  oder ein lokaler Pfad), PostgreSQL und MongoDB (*Datenbank*: ein Name),
  Redis (*Datenbank*: eine Nummer, *TLS verwenden*), LDAP (Bind-DN,
  *LDAPS*), SLP (*Bereich*) und Exchange (*Server* – leer per Autodiscover aus
  der *E-Mail-Adresse*, nicht zusammen mit einem Proxy) verbinden aus einem
  gespeicherten Profil; SVN nimmt eine *Repository-URL* mit optionalem
  Benutzernamen und Passwort. Die TLS-Kästchen von IMAP, POP3, NNTP und
  LDAP stellen den Port zwischen 993/143, 995/110, 563/119 und 636/389 um;
  ein importiertes Profil ohne Port bekommt den seines Protokolls;
  *IP-Version* erscheint nur, wo das Protokoll sie beachtet. Ohne SSL/TLS
  verschlüsseln IMAP, POP3 und LDAP vor der Anmeldung mit STARTTLS (STLS,
  StartTLS) und prüfen das Zertifikat; ein Server, der es nicht anbietet,
  oder ein Netz, das es entfernt, wird abgelehnt, bevor das Passwort
  hinausgeht, und was der Server vor dem Upgrade schickte, gilt danach
  nicht. *STARTTLS vor der Anmeldung* nur für einen Server ganz ohne
  TLS abwählen: Das Passwort geht dann im Klartext. Früher gespeicherte
  Profile nutzen ebenfalls STARTTLS. In Skripten verschlüsseln `imap://`,
  `pop3://` und `ldap://`, `imap+plain://`, `pop3+plain://` und
  `ldap+plain://` sind unverschlüsselt, `ldaps://` ist TLS auf 636.
  Wartezeiten: Git 15 s zum Verbinden und 60 s je Antwort (HTTP(S), SSH,
  git://), PostgreSQL
  10 s zum Verbinden, Redis 10 s / 30 s je Befehl, MongoDB 10 s / 60 s je
  Antwort – eigene Optionen einer URL gehen vor. Eine NNTP-Verbindung, die
  der Server im Leerlauf geschlossen hat, wird von selbst neu geöffnet.
  Exchange gibt einen ausgelasteten Server nach insgesamt 60 s auf, ein
  falsches Passwort scheitert sofort (keine Wiederholungen bis zur
  Kontosperre), sein Autodiscover-Cache liegt in
  `~/.cache/axross/exchangelib`, und eine als Element angehängte
  weitergeleitete Mail lädt als ihre `.eml`-Quelle. LDAP folgt nie einem
  Referral (es trüge das Passwort zu einem anderen Host).

- **SSH-, FTP- und Shell-Verbindungen.** *IP-Version* beachten SFTP, SCP,
  FTP, FTPS, rsync, Telnet, Cisco-Telnet und rsh (TFTP kann nur IPv4).
  FTPS auf Port 21 ist explizit (AUTH TLS), auf 990 implizit; *TLS-Zertifikat
  des Servers prüfen* (FTPS, WinRM) ist standardmäßig an. WinRM: Port 5985
  ist HTTP, 5986 HTTPS (*HTTPS verwenden*); Lesen beliebiger Größe,
  Hochladen bis 32 MiB. rsh braucht keinen Benutzernamen, und rsh und WMI
  funktionieren als Profil (WMI nimmt `DOMAIN\user`, ein Konto mit
  WMI-Fernrechten; *Verbindung testen* meldet sich wirklich an). TFTP zeigt
  nur die unter *Dateien* genannten Dateien, die der Server hat, bis
  *Größte Datei*. SCP-Übertragungen laufen neben dem Blättern, SCP listet
  Ordner mit etwa 300 000 Einträgen und nimmt Namen, die kein UTF-8 sind;
  ein hängender Handshake wird nach 10 s aufgegeben. Ein unbeantworteter
  Keepalive zeigt eine SSH-Verbindung als getrennt; Host-Schlüssel werden
  ohne Groß-/Kleinschreibung verglichen; Agent-Anmeldung braucht einen
  laufenden ssh-agent mit Schlüsseln; `%h` / `%r` eines ProxyCommand lehnen
  Shell-Zeichen und ein führendes `-` ab. Der Import einer SSH-Config
  liest `Match`-Blöcke nicht mehr als Teil des Hosts darüber, macht aus
  `ProxyJump` den passenden ProxyCommand (`ssh -J … -W %h:%p`), der beim
  Verbinden wie jeder importierte ProxyCommand erfragt wird, und
  übergeht verneinte Muster (`!host`); *SSH-Schlüssel hinterlegen* fragt,
  bevor es einen importierten ProxyCommand ausführt. Der Import liest
  auch die Dateien, die eine Config per `Include` einbindet (relativ zu
  `~/.ssh`, höchstens 16 tief), nimmt wie ssh den ersten Wert einer
  Einstellung und setzt `%h` in HostName ein; *SSH-Schlüssel hinterlegen*
  liest eine entfernte `authorized_keys` bis 4 MiB. rsync über SSH braucht einen
  Schlüssel oder den Agenten (ein Passwort kann nicht eingegeben werden) und
  einen Host-Schlüssel, der einmal über ein SFTP-Profil bestätigt wurde;
  Port 873 oder leer heißt im SSH-Modus 22 und umgekehrt; Downloads
  streamen und lassen sich abbrechen, Uploads enden als ein Block. rsh und
  Telnet übertragen mit Fortschritt und Abbrechen (Telnet in Stücken, wenn
  der Server `dd` und `wc` hat). Ein rsh-Upload geht in eine temporäre
  Datei neben dem Ziel und ersetzt es erst, wenn alle Daten angekommen
  sind; ein abgebrochener oder gescheiterter Upload lässt die Datei auf dem
  Server samt Rechten unverändert. Ein Telnet-Befehl läuft nach 30 s ohne
  Ausgabe ab, nicht nach 30 s insgesamt, und beendet die Verbindung (die
  nächste Aktion meldet sich neu an). Cisco-Telnet meldet ein falsches
  Passwort sofort; show-Befehle dürfen bis zu 300 s dauern. Eine
  FTP-Liste endet bei 300 000 Einträgen. Cisco-Telnet beantwortet das
  `[confirm]` von clear counters. Ohne base64, uuencode oder xxd auf dem
  Server nimmt ein Telnet-Upload nur Text ohne Steuerzeichen (auch ohne
  Tabs). Ein NFSv3-Kernel-Mount findet mountd über rpcbind, wie mount. Auf
  S3 und Azure erscheint ein Objekt, dessen Schlüssel einen leeren, `.`-
  oder `..`-Teil hat (etwa `a//x`), unter einem Namen mit
  Ersatzzeichen; es lässt sich in axross nicht öffnen, kopieren oder
  ändern, und eine Ordnerkopie führt es als nicht nutzbar auf, statt es
  auszulassen. WinRM: Eine Ordnerkopie kopiert eine Junction oder einen
  symbolischen Link darin als Link mit demselben Ziel, nie das, worauf er
  zeigt; das Löschen eines Ordners entfernt eine Junction
  oder einen symbolischen Link darin als Link, nie das, worauf er zeigt;
  ein Ordner mit Einträgen wird nur rekursiv gelöscht; ein Name mit Punkt
  oder Leerzeichen am Ende wird abgelehnt; ein Befehl endet bei seinem
  Timeout (exec) oder nach einer Stunde. ADB: Die Antwort eines Befehls
  ist höchstens 64 MiB groß, und exec endet bei seinem Timeout. Exchange
  schickt jede Anfrage über den Proxy des Profils. Der Git-Cache unter
  `~/.cache/axross/git` ist privat (0700) und behält kein Passwort und
  kein Token der Remote-URL. iSCSI mit CHAP braucht root oder sudo, das
  `cat` und `tee` auf `/etc/iscsi/nodes` ausführen darf; das Geheimnis
  steht nie in einer Befehlszeile. SNMP: `snmp_get` eines fehlenden
  Objekts löst `FileNotFoundError` aus; SNMPv3 kennt SHA-224 bis SHA-512
  und AES-192/256, ein unbekannter Protokollname ist ein Fehler.

- **Freigaben, Geräte und Objektspeicher.** SMB und DFS-N haben eine
  Zeile *Arbeitsstation* (der NTLM-Arbeitsstationsname; standardmäßig
  WORKSTATION, nie der echte Rechnername); eine fehlende oder verweigerte
  Freigabe wird so benannt. MTP hat weder Host noch Port, sondern *Gerät*
  (die Nummer, die der Mounter auflistet, 1 ist das erste) und *Mounter*
  (Automatisch, jmtpfs, simple-mtpfs oder go-mtpfs). Azure hat eine Zeile
  *Konto*; ein SAS-Token für einen einzelnen Container oder eine Freigabe
  verbindet (es braucht das Recht List). WebDAV wartet bis zu 10 Minuten
  auf die Arbeit des Servers nach PUT, MOVE, COPY oder DELETE (eine
  Nextcloud, die einen großen Upload zusammensetzt); bei
  Zwei-Faktor-Anmeldung ein App-Passwort nehmen. Beim Hochladen,
  Löschen, Umbenennen oder Anlegen eines Ordners folgt WebDAV einer
  Umleitung nur zur selben Adresse (ein Schrägstrich am Ende, http zu
  https); jede andere Umleitung – eine Login-Seite, ein anderer Host – ist
  ein Fehler, der nennt, wohin sie zeigte, und dort geschieht nichts.
  Benutzername und Passwort gehen als UTF-8, Passwörter mit €, Umlauten
  oder kyrillischen Buchstaben funktionieren also. Ein Azure-Blob mit
  Snapshots wird samt seinen Snapshots gelöscht oder umbenannt. NFS ohne root oder sudo
  ohne Passwort: im Profil einen Rechnernamen oder eine UID setzen, dann
  nimmt axross den eingebauten Client, der nichts einhängt; ein
  Kernel-Mount, dessen Server weg ist, gilt nach etwa 10 s als getrennt.
  Falsche Passwörter, fehlende Buckets oder Container und geschlossene
  Ports werden als solche benannt, und ein abgezogenes Telefon, ein
  verschwundener NFS-Server oder eine iSCSI-Sitzung fallen auf, sodass Neu
  verbinden eine neue Sitzung öffnet.

- **Android-Telefone (ADB).** Zwei Modi im Profil. *TCP / WLAN*: das
  Telefon einmal per USB anschließen, USB-Debugging einschalten,
  `adb tcpip 5555` ausführen, dann die IP des Telefons und Port 5555
  nehmen (ein SOCKS- oder HTTP-Proxy ist möglich). *USB / adb-Server*: das Telefon am Kabel. Die Liste Gerät (Aktualisieren
  liest sie neu) zeigt die jetzt angeschlossenen Telefone mit ihrem Zustand
  – bereit, noch nicht zugelassen (die Frage auf dem Telefon bestätigen),
  offline, keine Berechtigung; die Auswahl trägt die Seriennummer ein (wie
  `adb devices` sie zeigt), leer heißt das einzige Telefon an USB. Läuft
  der adb-Server der Platform-Tools auf 127.0.0.1:5037 (`adb start-server`,
  Android Studio oder jeder `adb`-Befehl startet ihn), erreicht axross das
  Telefon über ihn und teilt es mit dem `adb` der Konsole – auch Telefone,
  die der Server über WLAN hat (`adb connect`), sind wählbar; ohne Server
  öffnet axross das Telefon selbst über USB. Der TCP-Modus auf
  localhost:5037 nimmt ebenfalls den Server. axross nutzt nur einen
  adb-Server auf diesem Rechner: ein `ADB_SERVER_SOCKET` mit einem anderen
  Rechner wird übergangen. Es gibt kein Login: axross nimmt
  den Schlüssel des adb-Werkzeugs `~/.android/adbkey` und legt ihn an, wenn
  er fehlt; das Telefon erfährt keinen Benutzer- oder Rechnernamen. Bei der
  ersten Verbindung fragt das Telefon "USB-Debugging zulassen?" – entsperren
  und binnen einer Minute zulassen (axross zeigt "Bitte aufs Telefon
  schauen", solange es wartet) und "Von diesem Computer immer zulassen" ankreuzen;
  ohne das fragt jede neue Verbindung wieder, und eine Übertragung teilt
  sich dann die eine Verbindung, das Blättern wartet auf sie. Das
  *Kabellose Debugging* von Android 11 (Kopplungscode, zufälliger Port,
  TLS) wird nicht unterstützt – `adb tcpip 5555` nehmen. USB unter Linux
  braucht libusb-1.0 vom System (`pip install 'axross[adb]'` bringt die
  Python-Seite); hält ein anderes Programm als ein adb-Server das Telefon, wird das gesagt, und ohne Rechte am Gerät eine udev-Regel für
  Android-Geräte anlegen, den Benutzer in die Gruppe `plugdev` aufnehmen
  und das Telefon neu einstecken. Nach einer abgerissenen Verbindung
  verbindet die nächste Aktion von selbst neu; lange Aktionen auf dem
  Telefon (eine Prüfsumme, Kopieren oder Verschieben dort, ein großer
  Ordner löschen, eine APK-Installation) werden bis zu einer Stunde
  abgewartet; hochgeladene Dateien bekommen `rw-r--r--`, behalten die Änderungszeit der
  Quelle und gehen erst unter einen vorläufigen Namen neben der Datei, der
  sie fertig ersetzt – ein abgebrochener Upload lässt die alte Datei, wie
  sie war.

- **Das Fenster Android-Gerät.** In einem ADB-Pane öffnet Rechtsklick >
  Mehr > *Android-Gerät…* (oder *Pane > Android-Gerät…* in der Menüleiste)
  ein Fenster für das Telefon selbst, eines je Verbindung. *Info*:
  Hersteller, Modell, Android-Version, Sicherheitspatch, Seriennummer, die
  IMEI, wo das Telefon sie der Shell gibt, Akku und freier Speicher; *Neu
  starten…* in Android, Recovery oder den Bootloader. *Apps*: die
  installierten Apps, gefiltert nach Name und Art; *Details…* zeigt Version,
  Installationszeiten und Berechtigungen einer App (*Erteilen…*,
  *Entziehen…*); *Start*, *Stopp*, *Deinstallieren…*, *APK installieren…*
  und *APK sichern…* (die APK-Dateien in einen Ordner, unter neuen Namen).
  *SMS*: die Nachrichten eines Ordners, wo Android die Shell sie lesen
  lässt; *In den Speicher schreiben…* legt eine Nachricht ab, ohne sie zu
  senden, *SMS vorbereiten…* öffnet die SMS-App des Telefons mit Nummer und
  Text – axross sendet nie selbst, ein Mensch am Telefon tippt auf Senden.
  *Logcat*: die neuesten Zeilen nach Priorität, Tag oder App, *Mitlaufen*
  liest sie alle zwei Sekunden, *Pause* hält die Ansicht an, *Speichern…*
  schreibt sie in eine Datei. *Screenshot*: der Bildschirm, *Speichern…*
  als PNG. Jede Änderung fragt vorher; Deinstallieren und Neustart zählen
  drei Sekunden herunter (Esc hält sie auf), und auf einem als Produktion
  markierten Profil läuft jede Änderung durch den Produktions-Countdown.
  Im Security-Mode paranoid sind die Änderungen aus. Das Telefon wird im
  Hintergrund gefragt: ein langsames hält das Fenster nie auf. Dieselben
  Werkzeuge sind die Gruppe `adb` des MCP-Servers (docs/MCP_de.md, §9.10).

## Multi-Pane-Layout

- Panes anlegen durch Splitten mit **Strg+Umschalt+H** /
  **Strg+Umschalt+V**, schließen mit **Strg+W**; die Tastatur bleibt in
  der Dateiliste (nach dem Schließen in der des aktiven Panes). **Pane
  schließen** (Strg+W, das Pane-Menü, das ✕ der Symbolleiste) schließt
  das Pane, in dem die Tastatur ist – ein Datei-Pane oder ein
  Terminal-Pane –, und die Quelle, wenn die Tastatur in keinem Pane ist;
  nie eines aus einem anderen Workspace, und das Fenster bleibt auf dem
  Workspace, den du siehst. Strg+W in einem Terminal geht an die Shell.
  **Rücktaste**, der Knopf Hoch und `..` öffnen den übergeordneten Ordner
  mit dem eben verlassenen Ordner ausgewählt, Eingabe geht also zurück
  hinein.
- **Sortieren**: Ein Klick auf einen Spaltenkopf sortiert nach der
  Spalte, der nächste andersherum; `.` und `..` bleiben oben und die
  Ordner vor den Dateien. **Größe** und **Geändert** beginnen mit dem
  größten bzw. neuesten zuerst und haben zwei Schritte mehr: Der dritte
  und vierte Klick mischen die Ordner unter die Dateien – nach *Geändert*
  steht der neueste (dann der älteste) Eintrag oben, ob Ordner oder
  Datei, nach *Größe* die größte (dann die kleinste) Datei, Ordner ohne
  gemessene Größe (*Größe berechnen*) am Ende. `..` bleibt oben, gleiche
  Werte gehen nach dem Namen. Die Beschriftung des Kopfs bekommt dann
  ein `*`, sein Tooltip, der Name der Spalte für Screenreader und die
  Statuszeile sagen *Ordner zwischen den Dateien*, und der fünfte Klick
  fängt von vorn an. Eine andere Spalte beginnt wieder mit den
  Ordnern oben; *Name*, *Rechte* und *Eigentümer* behalten ihre zwei
  Schritte. Die Sortierung bleibt, solange das Pane offen ist, auch in
  anderen Ordnern.
- **Spalten in einem schmalen Pane**: Die Spalten füllen das Pane,
  *Name* bekommt, was die anderen lassen. Wird das Pane schmaler,
  schrumpfen zuerst die anderen Spalten bis auf ihren Inhalt und ihre
  Überschrift, dann *Name* bis auf das, was es braucht; noch schmaler
  wird keine Spalte ausgeblendet – das Pane scrollt seitwärts. Ein
  waagerechter Rollbalken erscheint, **Umschalt+Mausrad** und ein
  seitliches Mausrad oder Touchpad rollen nach rechts und links, das
  Mausrad allein rollt auf und ab, und mit den Pfeiltasten bleibt die
  aktuelle Zelle im Blick. Spalten, die du ausgeblendet hast, bleiben
  ausgeblendet, gezogene Breiten bleiben; eine neue Pane-Größe schreibt
  nichts in die Spalteneinstellungen. Während das Pane scrollt, macht der
  Trenner rechts von *Name* (gezogen oder doppelt geklickt) *Name* selbst
  breiter, für diese Sitzung. Die Archiv-Vorschau, die Transfers-Liste
  und die Suchergebnisse scrollen genauso, statt ihre Spalten unter die
  Überschrift zu kürzen.
- Aktives Pane bekommt blauen Rahmen; das **Ziel**-Pane (Kopierziel)
  bekommt einen grünen. Letztes fokussiertes Pane wird Ziel.
- Ein Pane wird aktiv, wenn die Maus 0,5 s darin ruht.
  **Bearbeiten → Einstellungen… → Allgemein → Pane aktivieren** stellt 0,5, 1, 2 oder
  3 s ein (*Wenn die Maus … s darauf ruht*), oder **Beim Anklicken**.
  Der Tastaturfokus folgt nur aus der Dateiliste eines anderen Panes,
  nie aus einem Textfeld.
- **Infokarte**: Ruht die Maus 2 s auf einem Eintrag – in der
  Detailliste, den Vorschaubildern oder einem Archiv –, zeigt eine kleine
  Karte neben dem Mauszeiger seinen Namen (in der Mitte gekürzt, wenn er
  sehr lang ist) mit Symbol, die Art (Datei, Ordner, Link → Ziel), die
  Größe (lesbar und in Bytes), Änderungs- und Erstellungszeit, die Rechte
  (rwx und oktal), Eigentümer und Gruppe. *Erstellt* steht dort, wo System
  und Dateisystem es festhalten (eine lokale Datei); SFTP und andere ohne
  diese Angabe zeigen „—“. Zeiten stehen so da, wie deine Locale sie
  schreibt. Wechselst du bei offener Karte auf einen anderen Eintrag,
  kommt die nächste nach einer Viertelsekunde. Eine Taste, ein Klick,
  Scrollen, das Rechtsklickmenü, ein Dialog oder ein anderes Fenster
  schließen sie; sie öffnet nie während eines Ziehens oder Umbenennens,
  bei offenem Menü oder in einem Fenster, in dem du nicht arbeitest, und
  nimmt nie die Tastatur. Was sie erst lesen muss (die Erstellungszeit
  einer lokalen Datei, das Ziel eines Links), wird im Hintergrund
  gelesen: bis dahin zeigt die Karte „…“ und hält das Fenster nie auf.
  Solange die Karte an ist, ersetzt sie den Tooltip der Namenszelle; ein
  Screenreader liest sie als Beschreibung der Liste.
  **Bearbeiten → Einstellungen… → Allgemein → Infokarte** schaltet sie
  ein oder aus und stellt die Verzögerung ein (0,5, 1, 2, 3 oder 5 s);
  im Rechtsklickmenü schaltet **Weitere ▸ Infokarte unter der Maus** sie
  ebenfalls. Terminal-Panes haben keine.
- Quelle und Ziel wechseln nur durch dich: ein Klick, der Mauszeiger in
  ein Pane bewegt (im Fenster, in dem du arbeitest), Tab, die
  Tastaturbefehle, ◎. Zurück ins Fenster – aus einem anderen Programm,
  einem Dialog, einem Menü, vom Sperrbildschirm – bleiben sie, ebenso bei
  einem Pane, das sich neu verbindet. Ein Mauszeiger, der nur liegen
  bleibt, wo er war (Bildschirm entsperrt, ein Fenster darüber weg),
  aktiviert nichts, bis er in ein Pane wechselt. Schließt du die Quelle
  oder das Ziel, übernimmt ein anderes Pane des Workspaces die Rolle, und
  die Statusleiste nennt es.
- **Alt+Links / Alt+Rechts** durchschreiten Pane-Historie;
  **Tab** / **Umschalt+Tab** in einer Dateiliste wechseln das Pane.
- **Strg+F6** / **Strg+Umschalt+F6** (Ansicht → Nächster Bereich /
  Vorheriger Bereich) bringen den Tastaturfokus in den nächsten /
  vorherigen Bereich des Fensters: die Panes, Übertragungen und jedes
  andere sichtbare Panel. Tab hält nie in einem Panel, das hinter einem
  anderen Tab liegt.
- Drag-and-Drop zwischen Panes startet eine Übertragung (lokal↔remote,
  remote↔remote, cross-Protokoll). **Strg+X** / **Strg+V** sind Cut und
  Paste zwischen zwei beliebigen Ordnern (siehe Übertragungen).
- **Namen.** Ein Name, den kein Ordner fassen kann und den ein SFTP-,
  SCP- oder SVN-Server listet (`../x`, `a/b`), ist eine unbrauchbare
  Zeile – angezeigt, nie bearbeitet und von einer Ordnerkopie als nicht
  verwendbar aufgeführt. *Umbenennen*, *Neuer Ordner*, *Neue Datei…* und
  *Mehrere umbenennen…* nehmen unter Linux/macOS einen Backslash in einem
  lokalen Namen an, wie es Kopien tun.
- **Panes vergleichen** (*Tools → Panes vergleichen…*): *Löschen…*
  entfernt nur Einträge, von denen feststeht, dass es sie nur auf einer
  Seite gibt; eine Zeile, deren andere Seite nicht gelesen werden konnte,
  bleibt unangetastet.

### Terminals zwischen den Panes

Ein Terminal öffnet sich als eigenes Pane zwischen den File-Panes –
mehrere gleichzeitig, jedes mit eigenem Ordner und eigener Verbindung:

- **Terminal hier öffnen** (Rechtsklick in einem File-Pane, auf der
  ersten Ebene) öffnet rechts neben dem Pane ein neues Terminal-Pane:
  eine lokale Shell im Ordner (ein gewählter Ordner, sonst der
  angezeigte) oder bei einem SFTP-/SCP-Pane eine Shell auf derselben
  SSH-Verbindung, die in den Ordner wechselt – bei einem Telnet-, rsh-,
  ADB- oder WinRM-Pane eine Shell dieses Protokolls (siehe *Shells über
  Telnet, rlogin, ADB und WinRM* unten). Ein weiteres Mal geöffnet,
  reiht sich die nächste Shell hinter den früheren ein. Ein Ordnername,
  der sich einer entfernten Shell nicht sicher schicken lässt (ein
  Steuerzeichen; auf einem Windows-Server, dessen Shell cmd.exe oder
  PowerShell ist, ein Operator wie `&` oder ein Anführungszeichen wie `'`
  oder `‘`; ein Backslash vor einem Anführungszeichen, den fish
  als Escape liest), wird nicht geschickt: Die Shell bleibt in ihrem
  Anmeldeordner und sagt das.
- **Terminal öffnen** – der `>_`-Button der Haupt-Toolbar, **Pane →
  Terminal öffnen**, **Ansicht → Terminal öffnen** oder
  **Strg+Umschalt+T** – öffnet ein neues Terminal-Pane für das
  fokussierte Pane: im Ordner eines File-Panes, auf seiner Verbindung,
  wenn diese eine Shell gibt (SSH, Telnet, rsh, ADB, WinRM); ist ein Terminal-Pane fokussiert, dieselbe Shell noch
  einmal (eine lokale im Ordner, in dem ihre Shell gerade steht, eine
  entfernte auf derselben Verbindung). Ohne Pane oder bei einer
  Verbindung ohne Shell (WebDAV, S3, …) öffnet sich eine lokale Shell im
  Home-Ordner, und die Statusleiste sagt warum. Ein SFTP-/SCP-Pane, dessen
  Verbindung getrennt ist, öffnet keine Shell – auch keine lokale an
  ihrer Stelle, in der Befehle für den Server hier liefen: Die
  Statusleiste bittet, zuerst neu zu verbinden (ebenso bei einem Telnet-,
  rsh-, ADB- oder WinRM-Pane, dessen Verbindung geschlossen ist). Der
  Pfeil des Buttons hat
  **Terminal-Pane auf Host ▸** (auch im Menü **Pane**, für die Tastatur:
  dieselbe Liste wie **Neue Shell** eines Terminal-Panes, unten) und das
  Menü *Shell-Verlauf*.
- Öffnet sich ein Terminal, bekommen alle Panes des Workspaces gleich
  viel Platz, ebenso wenn eines schließt (sein **✕**); **Pane-Größen
  ausgleichen** gleicht von Hand aus. Hat eine Reihe keinen Platz mehr
  für ein weiteres Pane, kommt das nächste Terminal unter das zuletzt
  dort geöffnete, und hat auch keine Spalte mehr Platz, öffnet es sich in
  einem neuen Workspace (die Statusleiste sagt es): Shells schieben das
  Fenster nie über den Bildschirmrand.
- Der Titel nennt die Shell (bei einer entfernten die Verbindung), ihren
  Ordner und ihren Shell-Verlauf, z. B. `Lokale Shell · ~/src · Verlauf:
  Vollständig`; der Ordner einer lokalen Shell folgt ihrem `cd`. In einem
  schmalen Pane fällt zuerst der Verlauf weg, und der Ordner wird vorne
  gekürzt; der Tooltip zeigt alles. Die Buttons im Kopf: **+ ▾** Neue
  Shell, ☆ Bookmark, ⇄ An Workspace senden, die Pinnadel, Neustart (eine
  frische Shell im Ordner, in dem sie startete) und ✕ Schließen.
- Rechtsklick auf den Bildschirm: Kopieren, Einfügen, Alles auswählen,
  *An Workspace senden ▸*, Shell-Verlauf, dann **Shell öffnen** – eine weitere Shell auf demselben
  Host und derselben Verbindung (ein neuer Kanal auf derselben
  SSH-Verbindung oder dieselbe Telnet-, rlogin-, ADB- oder
  WinRM-Verbindung: kein neuer Login), eine lokale Shell im Ordner, in
  dem diese ist; eine Verbindung, die nicht offen ist, öffnet nichts, die
  Statusleiste sagt es –, **Bookmark für diese Shell…** und
  **Darstellung ▸**: die Schrift (die Festbreitenschriften des Systems;
  *Weitere Schriften…* listet jede, durchsuchbar), Größer / Kleiner /
  Größe zurücksetzen (auf die Größe, mit der neue Shells starten) und das
  Farbschema dieser Shell. *Für neue Shells verwenden* macht sie zum
  Standard jeder danach geöffneten Shell, *Auf alle offenen Shells
  anwenden* gibt sie den offenen. Strg+= / Strg+- / Strg+0 bleiben
  Ansicht → Vergrößern / Verkleinern / Normale Größe (ganz axross). Eine
  mit Shell öffnen oder Neue Shell ▾ aus einer Shell geöffnete Shell und
  die Shell einer wiederhergestellten Sitzung behalten Schrift, Farben und
  Shell-Verlauf – nie einen Verlauf, der mehr behält als die Shell, von
  der sie kommt.
- Ein Klick in den Bildschirm gibt ihm die Tastatur, der Cursor steht, wo
  die Shell ihn hat (Ziehen markiert). Ruht die Maus auf einem
  Shell-Pane, bekommt es die Tastatur, wie ein Datei-Pane aktiviert wird
  (Bearbeiten → Einstellungen… → Allgemein → Pane aktivieren) – nur aus
  der Liste eines anderen Panes oder einer anderen Shell, nie aus einem
  Textfeld und nie aus einer Shell, in die du gerade tippst (eine Taste in
  der letzten Sekunde). Ein Klick oder der zurückkehrende Fokus lässt eine
  zurückgescrollte Ansicht, wo sie ist; Umschalt+Klick markiert ab dem
  letzten Klick.
- Scrollen: Das Mausrad scrollt den Verlauf, drei Zeilen je Raste (die
  kleinen Schritte eines Touchpads summieren sich), ebenso Umschalt+Bild
  auf / Bild ab / Pos1 / Ende. Bist du zurückgescrollt, verschiebt neue
  Ausgabe die Ansicht nicht; eine Taste für die Shell bringt dich wieder
  nach unten. Auf dem alternativen Bildschirm bekommt ein Programm, das
  die Maus anfordert, das Mausrad als Mausereignisse (mit Strg und Alt) –
  Umschalt+Mausrad scrollt weiter die Ansicht, und ein Klick markiert
  hier weiter Text. Auf dem eigenen Bildschirm der Shell scrollt das
  Mausrad immer die Ansicht, und es sendet nie Hoch / Runter. Die Maus
  eines Programms zählt nur, wenn es sie angefordert hat, als sein
  alternativer Bildschirm schon gezeigt war, in einem späteren Stück der
  Ausgabe (axross liest in Stücken von bis zu 256 Bytes): tmux tut das,
  sobald ein Bereich die Maus anfordert, vim, wenn `:set mouse=a` nach
  seinem Start kommt – Ausgabe, die diese Modi einschaltet (`cat` einer
  feindlichen Datei), kann das Mausrad keine Tasten an der
  Eingabeaufforderung tippen lassen. less (auch `less --mouse`), man und
  vim mit der Maus aus einer vimrc oder aus `defaults.vim` fordern die
  Maus im selben Schreiben wie ihren Bildschirm an: Dort scrollt das
  Mausrad die Ansicht von axross, nicht das Programm – Bild auf / Bild ab
  oder die Tasten des Programms helfen. Umschalt+Pos1 / Ende erreichen auf dem normalen Bildschirm
  den Zeileneditor der Shell nicht mehr (PSReadLine von PowerShell markiert
  damit bis zum Zeilenanfang / -ende); ein Vollbildprogramm bekommt sie
  weiter. Neustart startet die neue Shell auf einem zurückgesetzten
  Bildschirm, und eine beendete oder neu verbundene Shell hinterlässt keinen
  Modus ihrer Programme. Der Bildschirm hat so viele Zeilen, wie ganz
  hineinpassen: seine letzte Zeile liegt nie unter dem Rand.
- **Neue Shell** (der Button **+ ▾** im Kopf eines Terminal-Panes) öffnet
  eine weitere Shell neben diesem Pane: **Lokale Shell** oder eine auf
  einem Host, der gerade irgendwo in axross offen ist – ein SFTP-/SCP-,
  Telnet-, rsh-, ADB- oder WinRM-Datei-Pane oder eine Shell darauf, in
  jedem Workspace, auch in abgelösten. Jede Verbindung steht einmal in der Liste, mit Protokoll,
  `user@host` und wo sie offen ist, z. B. `sftp · alice@nas · Datei-Pane
  /srv/www (+1 weitere)`; zwei gespeicherte Verbindungen zum selben Konto
  (andere Jump-Hosts) tragen ihre Namen, zwei gleiche ohne Namen eine
  Nummer ([1], [2] – in der Reihenfolge, in der sie geöffnet wurden). Die Liste entsteht bei jedem
  Öffnen des Menüs neu. Bei SSH ist die Shell ein neuer Kanal auf der
  schon offenen Verbindung: keine neue Anmeldung, kein Passwort wird
  gefragt oder irgendwo neu abgelegt; bei den anderen Protokollen eine
  eigene Anmeldung mit dem, was die offene Verbindung schon hat (unten). Aus einem Datei-Pane startet sie in
  dessen Ordner (das `cd` von *Terminal hier öffnen*), aus einem
  Terminal-Pane in dem Ordner, in den jenes geschickt wurde. Das neue
  Pane hält die Verbindung offen, solange es läuft, auch wenn das
  Datei-Pane schließt, und die Verbindung schließt mit dem letzten Pane,
  das sie nutzt. Jeder Eintrag ist eine Verbindung: Zwei Verbindungen
  – eine gespeicherte Verbindung, die auf einen neuen Server zeigt, zwei
  Router unter einer Adresse hinter anderen Jump-Hosts – sind zwei
  Einträge, und eine Shell öffnet sich nur auf der Verbindung, die ihr
  Eintrag nennt. Verbindungen ohne Shell – FTP, WebDAV, S3, WMI, … – und
  solche, deren Shell gerade nicht aufgeht (eine getrennte SSH- oder
  Telnet-Verbindung, rsh ohne das rlogin-Programm), stehen ausgegraut am
  Ende, der Grund als Tooltip: Ein offener Host, der in der Liste fehlt, bleibt so
  kein Rätsel. Eine Verbindung, die nach dem Öffnen des Menüs geschlossen
  wurde, öffnet nichts; eine Meldung sagt es. Ein angeheftetes Terminal
  des Fensters wird gelöst, sobald ein neues Terminal die Tastatur
  bekommt (Neue Shell, Terminal öffnen, Terminal-Pane auf Host,
  Terminal hier öffnen als Pane oder im Terminal-Panel, **Workspace →
  Terminal-Pane hinzufügen**, **Workspace → Neuer Workspace → Mit
  Terminal**), und die Statusleiste sagt es: Sonst ginge, was du in die
  neue Shell tippst, an das angeheftete.
- **Shells über Telnet, rlogin, ADB und WinRM.** Jede öffnet sich in
  einem Terminal-Pane (oder im Terminal-Panel) über **Terminal hier
  öffnen**, **Neue Shell**, **Terminal-Pane auf Host**, eine gespeicherte
  Verbindung (ein Terminal-Bookmark, ein wiederhergestelltes Layout) und
  **Terminal öffnen**; jede hält die Verbindung offen, solange sie läuft,
  wie eine SSH-Shell. Der Titel (im Terminal-Panel: der Name des
  Eintrags) sagt, was sie ist, und bei einer
  Klartext-Verbindung (Telnet, rlogin, ADB über TCP) steht
  `[unverschlüsselt]` hinter dem Namen – wie die Verbindung geschützt
  ist, im Tooltip:
  - **Telnet** (auch *Cisco IOS / IOS-XE*): eine eigene Verbindung des
    Terminals (die eine Session des Datei-Panes führt dessen Befehle
    aus), über Proxy und IP-Version des Profils, mit den Optionen, die
    ein Terminal braucht – der Server gibt das Getippte zurück, die
    Fenstergröße geht mit und folgt einer Größenänderung, der
    Terminaltyp ist `xterm-256color` – und die Anmeldung mit Benutzername
    und Passwort, die die offene Verbindung hat, an der Adresse, die diese
    Verbindung erreicht hat – nie eine neue DNS-Antwort (über einen Proxy
    löst der Proxy den Namen auf, wie beim Pane): Solange die
    Verbindung des Datei-Panes getrennt ist, gibt es kein Telnet-Terminal
    (zuerst neu verbinden). Der Anmeldedialog erscheint im Terminal, wie er
    ankommt; deutsche, spanische, französische, niederländische und
    portugiesische Abfragen
    (`Benutzername:`, `Passwort:`, `Kennwort:`, `contraseña:` …) kennt es
    auch, und legt ein Server direkt nach dem Passwort auf, gilt die
    Anmeldung als abgelehnt. Es wird nichts
    gefragt, das Passwort wird nirgends neu abgelegt und nie geloggt, und
    gibt ein Server es zurück, wird dieses Echo geschwärzt. Eine
    Eingabeaufforderung zählt nur am Ende der letzten Zeile des Servers,
    wenn er still ist – ein Banner, das „password:“ oder „login:“
    erwähnt, oder ein `####`-Banner bekommt nie eine Antwort –, und das
    Passwort geht nur an eine Passwort-Abfrage. Die Tastatur wird nie
    lange festgehalten: Tasten, die du tippst, bevor das Passwort
    gesendet ist, warten darauf höchstens eine Sekunde nach der ersten –
    höchstens eine Sekunde länger, solange eine Benutzer- oder
    Passwort-Abfrage auf dem Schirm steht und noch nicht still ist, damit
    sie beantwortet wird.
    Wird die Anmeldung übergeben, bevor ihr Passwort hinausging (der
    Benutzername gesendet, die Passwort-Abfrage nicht beantwortet), werden
    deine getippten Tasten **verworfen**, nicht gesendet – sie würden als
    Passwort genommen, eine fehlgeschlagene Anmeldung –, und das Terminal
    sagt es. Tasten nach dem Passwort werden **verworfen** (und das
    Terminal sagt es), bis der Server wieder nach Eingabe fragt – die
    Anmeldung endet an der Eingabeaufforderung einer Shell oder übergibt
    eine unbekannte Zeile, oder eine Frage stand eine halbe Sekunde still:
    eine Zeile, die auf ein Zeichen einer Eingabeaufforderung endet (`:`
    `?` `]` `>`, oder `)` nach einer Auswahl wie `(1-3)`) und ein
    Fragewort (Passwort, Code, Token, OTP, PIN) oder ein [j/n] trägt –
    „Checking password (pam_sss)“ ist ein Hinweis, keine Frage; nach 30
    Sekunden gehen sie in jedem Fall hinaus –, und eine teils verworfene
    Zeile wird bis zu ihrer Eingabetaste verworfen. Tasten, die an einer
    solchen Frage getippt werden, bevor sie stillstand, werden gehalten
    und ganz gesendet, sobald sie stillsteht: Ein sofort getippter Code
    geht vollständig hinaus (eine Taste, nachdem die Frage erschien, wird
    Teil der Antwort; eine davor ändert nichts). Die ganze erste Minute lang läuft auch eine
    getippte oder eingefügte Zeile nicht (auch jede Zeile eines
    Einfügens), die das Passwort, seine letzten vier oder mehr Zeichen oder
    eines davon mit ein, zwei Tippfehlern ist (ein Hinweis sagt es); nur
    eine Passwort-Abfrage (`password:`, die von sudo) schaltet das ab – in
    dieser Minute wird also auch eine Passphrase eines SSH-Schlüssels oder
    ein Git-Passwort verworfen, das dem Anmeldepasswort gleicht, und in
    Vollbildprogrammen hält der Gurt einzelne Tasten bis zur nächsten.
    Nicht erkannt: eine Zeile mit einer Steuertaste darin (Tab, Pfeil,
    Pos1, Strg+A), drei oder mehr Zeichen vor dem Passwort, ein Rest davon
    von sechs oder weniger Zeichen mit einem Tippfehler (sieben mit zwei),
    nachdem sich das Tor mitten darin öffnete.
    Die
    eigenen Antworten des Terminals an den Server (eine Meldung der
    Cursorposition) sind kein Tippen. Was nach dem Passwort kommt und die
    Anmeldung nicht kennt – ein Einmalcode, eine unbekannte
    Eingabeaufforderung wie `➜  ~` –, gehört nach einer Sekunde dir; nur
    auf eine leere Zeile (PAM, eine Tagesmeldung) wird gewartet.
    Verlaufsmodus und Startordner gehen nur hinaus, wenn die automatische
    Anmeldung an einer Eingabeaufforderung endete, die auf `$`, `#` oder
    `%` endet – 0,3 s still, außer du hast getippt. Eine
    Eingabeaufforderung auf `>` (ein Menü, eine Netzwerk-CLI, `cmd.exe`,
    PowerShell, fish) bekommt nichts. Sie gehen als zwei Zeilen: das
    Verlaufs-Skript, dann das `cd` und eine unsichtbare Marke, die die
    Shell nur zurückgibt, wenn der Verlaufsmodus greift
    (`HISTFILE=/dev/null`) – gelesen, nachdem die Verlaufsdatei weg ist,
    sodass eine Shell, die jede Zeile beim Lesen schreibt (zsh
    `INC_APPEND_HISTORY`, `SHARE_HISTORY`), weder Ordner noch Marke behält.
    Jede Zeile beginnt mit einem Leerzeichen (`ignorespace`) und einer
    Expansion, die csh und tcsh nicht parsen, sodass eine csh (deren
    Eingabeaufforderung auch auf `%` oder `#` endet) nichts davon
    ausführt. Bei Verlauf Voll geht nur das `cd`, ohne Marke (ohne
    `ignorespace` steht diese Zeile im Verlauf). Kommt die Marke nicht
    binnen fünf Sekunden zurück – eine Frage in `.profile` hat eine Zeile
    gelesen, eine csh, oder selten ein Fehlalarm: kein `printf` auf einem
    minimalen Gerät, tmux vor der Eingabeaufforderung gestartet, eine
    langsamere Leitung –, sagt das Terminal es. In all diesen Fällen wird
    nichts für dich getippt, weder dann noch später: Der Titel sagt
    *Verlauf nicht angewandt*, die Statusleiste warum (bei Verlauf Aus
    kann das Getippte auf dem Server bleiben), und **Jetzt anwenden** im
    Kopf schickt diese Zeilen, wenn du es drückst – nur an einer leeren
    Eingabeaufforderung: Die Zeile des Cursors endet auf `$`, `#` oder
    `%`, nach dem Cursor steht nichts, und du hast seit deiner letzten
    Eingabetaste, Strg+C oder Strg+U nichts getippt (Tasten in einem
    Vollbildprogramm zählen: drück an der Eingabeaufforderung zuerst die
    Eingabetaste oder Strg+U). Anderswo (dein halb getippter Befehl, eine
    Passwort- oder sudo-Abfrage, ein
    Menü, ein Programm) tippt es nichts und sagt warum. Ein Echo des
    Passworts wird geschwärzt – in Stücken, spät, hinter Farbcodes,
    Steuerzeichen, Zeichensatzwechseln oder Escape-Strings wie einem
    Fenstertitel, oder mit einer Rücktaste und dem Zeichen neu
    gezeichnet; was als gezeichnet zählt, entscheidet der Parser des
    Terminals selbst –, die ganze Anmeldung lang und ein paar Sekunden
    danach. Nicht abgedeckt: ein Echo in anderen Zeichen oder anderer
    Schreibung, ein teilweise maskiertes (`hu*****`), eines, das per
    Cursorbewegung anderswo auf dem Schirm neu gezeichnet wird, das
    Passwort, das du nach dieser Zeit selbst noch einmal tippst, und ein
    Lauf, der über die Grenze hinaus offen gehalten wird (das Vierfache
    des Passworts plus 4 KiB Ausgabe, die nichts zeichnet) – dann
    gezeigt, geschwärzt, wenn er mindestens das halbe Passwort ist. Ein Terminal aus einer
    gespeicherten Verbindung, die nicht offen ist, fragt einmal nach dem
    Passwort, wie die Schnellverbindung, wenn keines gespeichert ist.
    Eine abgelehnte Anmeldung, ein Server, der die Verbindung schließt,
    oder ein Abbruch steht im Terminal. Cisco: nur ein Terminal auf dem
    Gerät – `enable` ist deine Sache; dort werden kein `cd` und kein
    Verlaufs-Skript geschickt.
  - **rlogin** auf einem rsh-Pane: rsh selbst führt nur einzelne Befehle
    aus; sein Terminal ist rlogin (Port 513), als das `rlogin`-Programm
    des Systems (Debian: `rsh-client`) in einem lokalen Terminal – wie
    rsh muss rlogin sich von einem privilegierten Port verbinden, was nur
    der setuid-Wrapper des Systemprogramms kann. Es läuft mit `-8`
    (Umlaute und andere 8-Bit-Zeichen kommen durch) und `-E` (kein
    `~.`-Escape, das die Verbindung trennt oder rlogin anhält) und mit
    der IP-Version des Profils, wo das Programm eine nimmt (inetutils).
    Vertrauen über den Host (`.rhosts`) wie bei rsh: Endet die Ausgabe von
    rlogin an einer Eingabeaufforderung auf `$`, `#` oder `%`, gehen
    Verlaufs- und Ordnerzeile sofort hinaus (getippte Tasten warten
    höchstens eine Sekunde darauf; vor der eigenen Passwort-Abfrage des
    Servers getippt, werden sie verworfen); fragt ein Server nach einem Passwort,
    fragt er im Terminal, und dann wird nichts für dich getippt (**Jetzt
    anwenden**, wie bei Telnet). Ohne das Programm –
    oder wo `rlogin` (oder `rsh`) OpenSSH unter diesem Namen ist – ist der
    Eintrag ausgegraut und sagt das.
  - **ADB**: eine Shell auf dem Telefon (`shell,v2,TERM=xterm-256color,pty:`)
    über die eigene Verbindung des Panes zu ihm – über den adb-Server,
    eine eigene Verbindung zum Telefon oder USB – mit Fenstergrößen; ein
    Telefon ohne Shell v2 (vor Android 7) bekommt die alte Shell, ohne
    Fenstergrößen. Das Datei-Pane arbeitet daneben weiter. Schickt ein
    Telefon ein Paket, das größer ist, als das Shell-Protokoll erlaubt
    (1 MiB), endet die Shell mit einer Meldung.
  - **WinRM** (eine Preview – noch nicht mit einem echten Windows-Host
    erprobt, wie ihr Tooltip sagt): *PowerShell (WinRM, Zeilenmodus)* – WinRM hat kein
    Terminal, daher ist es eine Konsole im Zeilenmodus: Was du tippst,
    wird in axross bearbeitet und angezeigt und geht mit der **Eingabetaste**
    hinaus (Rücktaste, Strg+U und Strg+C leeren, Strg+D in einer leeren
    Zeile beendet); PowerShell führt jede vollständige Anweisung aus (ein
    offenes `{` wartet auf weitere Zeilen, `>>`) und fragt mit
    `PS Ordner>`. Sie meldet sich mit der Methode und der
    Zertifikatsprüfung der Verbindung an (nie schwächer), auf einer
    eigenen Verbindung, und startet im Ordner des Panes
    (`Set-Location -LiteralPath`). Warnungen sowie Verbose-, Debug- und
    Informationsmeldungen erscheinen als Text (`WARNING: …`),
    Fortschrittsbalken fallen weg. Vollbild-Programme laufen dort nicht,
    Abfragen (`Read-Host`, Bestätigungen) schlagen sofort fehl, ein
    Programm, das seine Eingabe liest, bekommt die getippten Zeilen,
    Strg+C hält einen laufenden Befehl nicht an (das Schließen des
    Terminals schon), und die Shell behält keinen Verlauf. Eine Shell,
    die beim Beenden von axross übrig bleibt, schließt Windows nach
    10 Minuten.

  WMI führt gar keine Befehle aus (es liest Dateiinformationen): Sein
  Pane hat keine Shell und sagt, dass eine WinRM-Verbindung eine gibt.
- Die Tastatur: **Strg+F6** / **Strg+Umschalt+F6** wechseln zwischen den
  Panes, Terminals eingeschlossen; im Terminal gehören Tab und die
  Pfeiltasten der Shell. Am Titel gezogen, wandert das Pane wie ein
  File-Pane an seinem Kopf.
- *Bearbeiten → Einstellungen… → Terminal → „Terminal hier öffnen“
  öffnet* wählt *Ein neues Terminal-Pane neben den Dateien* (der
  Standard) oder *Das Terminal-Panel unten* (das Dock, wie bisher).
  „Terminal öffnen“ öffnet immer ein Pane; das Terminal-Panel bleibt
  unter **Ansicht → Panels → Terminal**.
- Die Wahl *Shell-Verlauf* (Aus / Nur Session / Vollständig) gilt für
  ein Terminal-Pane wie für jede Shell: die eigene Wahl einer
  gespeicherten Verbindung für ihre Terminals, sonst die im Startmenü,
  sonst *Bearbeiten → Einstellungen… → Terminal*.
- Das Layout behält Terminal-Panes: Beim nächsten Start ist ein lokales
  eine frische Shell im Ordner, in dem die alte stand, ein entferntes
  einer gespeicherten Verbindung ein Platzhalter, dessen **Neu
  verbinden** eine frische Shell öffnet und sie in den Ordner schickt, in
  dem sie geöffnet wurde. Nichts Getipptes wird wiederholt: kein Befehl,
  kein Bildschirminhalt und kein Verlauf steht im Layout.

### Workspaces – mehrere Layouts, auf mehreren Bildschirmen

Ein Workspace ist ein eigenes, benanntes Pane-Layout. **Workspace → Neuer
Workspace → Mit Dateiliste** (**Strg+Alt+N**) öffnet einen mit einem
lokalen Pane, **Mit Terminal** (**Strg+Alt+Umschalt+N**) einen mit einer
lokalen Shell; ab dem zweiten stehen die Workspaces als Tabs über den
Panes. **Strg+Alt+Bild ab /
Bild auf** schalten durch, und jeder behält sein eigenes Quell- und Ziel-Pane.

- **Mehrere Shells:** **Workspace → Terminal-Pane hinzufügen** (auch im
  Rechtsklick-Menü des Tabs) legt eine weitere lokale Shell in den
  Workspace, neben die Panes, die schon da sind. Eine angeheftete
  Terminal-Pane (**Strg+Umschalt+P**) bekommt jede Taste in ihrem Fenster,
  egal was den Fokus hat; Dialoge, Menüs und die eigene Suchleiste des
  Terminals behalten ihre Tasten.
- **Umbenennen:** Doppelklick auf den Tab, sein Rechtsklick-Menü oder
  **Workspace → Workspace umbenennen…**.
- **In eigenes Fenster lösen** (Workspace-Menü oder Rechtsklick auf den Tab)
  legt den Workspace in ein eigenes Fenster – etwa auf einen anderen
  Bildschirm. Schließt man das Fenster, kommt der Workspace als Tab
  zurück.
- **Pane in einen anderen Workspace schicken:** Rechtsklick auf das Pane
  → **An Workspace senden** – in der Liste eines File-Panes (auf einer
  Datei oder auf der leeren Fläche, unter den ersten fünf Einträgen), auf dem Header
  eines Panes oder im Terminal – und einen Workspace oder **Neuer Workspace** wählen. Die Workspaces sind nummeriert, wie ihre Tabs
  stehen (**1: Workspace 1**, **2: Logs**; ein abgelöster trägt
  *(Fenster)*), und bei 1 bis 9 wählt die Ziffer den Eintrag, solange das
  Menü offen ist. **Workspace → Pane an Workspace senden** tut dasselbe für
  das aktive Pane; oder den Pane-Header auf ein Pane eines anderen
  Workspace oder Fensters ziehen. File-Panes und Terminal-Panes lassen
  sich gleich ziehen (ein Terminal-Pane auch über seinen ⇄-Button); ein
  Workspace, dessen letztes Pane geht, schließt; hält man ein gezogenes Pane
  eine halbe Sekunde über einen Workspace-Tab, öffnet sich dieser Tab –
  so erreicht ein Pane auch einen Workspace im Hintergrund.
- **Extension-Panels** (Media Player, Drives Overview, Markdown Preview,
  …) sind auf allen Workspaces, bis man eines auf einen Workspace legt:
  der ⇄-Button in seiner Titelleiste (oder ein Rechtsklick darauf, *An Workspace senden*) bietet jeden Workspace (der, auf dem es liegt, mit
  Haken), **Neuer Workspace** und **Alle Workspaces**, und
  **Workspace → Extension-Panel hinzufügen** (auch im Rechtsklick-Menü des Tabs)
  holt ein Panel in einen Workspace – auch das **Agent**-Dock, das dort
  wie ein Extension-Panel ein Pane wird (**Strg+Umschalt+K** holt seinen
  Workspace nach vorn). Dort ist es ein Pane: es erscheint
  nur mit seinem Workspace, geht mit, wenn der Workspace abgelöst wird,
  lässt sich an der Titelleiste auf ein anderes Pane ziehen und nimmt
  gezogene Panes an, wird über den Splitter in der Größe geändert und von
  **Pane-Größen ausgleichen** mit ausgeglichen. Sein [x] nimmt es aus dem
  Workspace; über das **Extensions**-Menü wieder eingeblendet, kommt es
  an seinen Platz zurück. Schließt der Workspace, parkt er seine Panels
  auf All Workspaces (ausgeblendet, mit ihrem Zustand); wird die
  Extension ausgeschaltet, gehen ihre Panels heraus, eingeschaltet kommen
  sie zurück.
- **Nur auf Workspace zeigen** lässt ein Dock ein Dock bleiben, bindet es
  aber an einen Workspace – jedes Dock: Agent, Log, Übertragungen, Terminal,
  Console, Scripts, Bookmarks und Analysis ebenso wie die Extension-Panels
  im Dock-Bereich (Media Player, Bluetooth …). Die Stecknadel in seiner
  Titelleiste (oder ein Rechtsklick darauf) bietet **Alle Workspaces**,
  jeden Workspace und **Neuer Workspace**; die Nadel leuchtet, solange das
  Dock gebunden ist, und ihr Tooltip nennt den Workspace. Ein gebundenes
  Dock behält seinen Platz, erscheint aber nur, solange sein Workspace im
  Fenster ist (ein abgelöster Workspace: solange er der aktuelle ist);
  wird es auf einem anderen Workspace geöffnet (Ansicht → Panels, sein
  Symbolleisten-Knopf), kommt sein Workspace nach vorn. Auf seinem Workspace
  geschlossen bleibt es zu; schließt der Workspace, gilt es wieder für
  alle. Die Bindung kommt beim nächsten Start wieder.
- **Workspace schließen** schließt ihn mit seinen Panes (nach Rückfrage);
  schließt das letzte Pane eines Workspace, geht der Workspace mit. Ein
  Workspace bleibt immer.
- **Pane-Größen ausgleichen** (**Strg+Umschalt+E**) gleicht den Workspace auf
  dem Bildschirm aus – auch einen, der nur Terminals oder
  Extension-Panels hält. Jede Änderung eines Layouts gleicht ihren
  Workspace von selbst aus: ein Pane oder Terminal hinzugefügt,
  geschlossen, geteilt oder gezogen, ein Pane in einen anderen Workspace
  geschickt (den, den es verlässt, und den, in den es kommt), ein
  Layout-Preset. Hast du in einem Workspace einen Trenner gezogen, gleicht
  eine Änderung dort nur den Teil aus, der sich geändert hat: Ein neues
  Pane bekommt seinen Anteil, die anderen behalten die Größen, die du
  ihnen gegeben hast – bis **Pane-Größen ausgleichen**. Ein gelöster oder
  zurückgeholter Workspace behält seine Proportionen, eine
  wiederhergestellte Sitzung die gespeicherten Größen.
- Ein Layout-Preset (**Ansicht → Layout-Preset**) ersetzt nur die Panes
  des aktuellen Workspace.
- Alle Workspaces – Namen, Reihenfolge, der aktuelle, Layouts mit ihren
  Terminals und Ordnern, welche abgelöst sind und wo ihre Fenster stehen
  – kommen beim nächsten Start zurück (siehe unten).

### Das Layout kommt beim Start zurück

Beim Beenden speichert axross das Layout in `session.json`; der
nächste Start baut es automatisch wieder auf:

- die Aufteilung der Panes mit ihren Größen, Größe und Lage des Fensters, das
  Dock-Layout (welche Docks offen sind und wo, und welche Tabs axross
  selbst gemacht hat) und das Theme;
- lokale Panes auf ihren Ordnern – ein inzwischen gelöschter Ordner
  öffnet stattdessen den Home-Ordner, ohne Dialog;
- lokale Terminal-Panes als frische Shell an derselben Stelle, im
  Ordner, in dem die alte Shell stand (Home, wenn er fehlt); ein
  entferntes Terminal-Pane behält den Ordner, in dem es geöffnet wurde.
  Kein Befehl und kein Bildschirminhalt bleibt: eine wiederhergestellte
  Shell beginnt leer.

**Ein Start verbindet nie.** Ein Pane oder Terminal eines gespeicherten
Verbindungsprofils kommt als Platzhalter zurück, *Nicht verbunden –
&lt;Profil&gt;*, mit einem **Neu verbinden**-Button. Bei einem File-Pane
verbindet Reconnect genau wie das Öffnen des Profils über die Schnellverbindung
(Passwort-Prompt, Host-Key-Prüfung) und setzt das Pane an die Stelle
des Placeholders, auf seinen gespeicherten Ordner. Bei einem Terminal
öffnet es das Terminal des Profils wie ein Layout-Preset (gespeichertes
Passwort, kein Prompt). Der Restore führt keine Scripts und keine
Extensions aus, und der Paranoid Security Mode bleibt unberührt.

*Beim Start das Layout der letzten Session wiederherstellen* (**Bearbeiten → Einstellungen… →
Allgemein**, standardmäßig an) schaltet das ab;
die Wahl landet sofort in `session.json`, und ein Start zeigt dann das
Default-Layout mit einem Pane. Eine fehlende, unlesbare oder ungültige
`session.json` startet ebenfalls mit dem Default-Layout; der Grund steht
im Log. Eine `session.json`, die sich lesen, aber nicht wiederherstellen
lässt, wird als `session.json.unrestorable-<Zeit>-<ID>` daneben
aufbewahrt, bevor das Default-Layout sie ersetzt; eine, die sich gar nicht
lesen lässt (kein JSON, kein UTF-8), kommt als
`session.json.unreadable-<Zeit>-<ID>` beiseite, und eine über 1 MB wird
nie wieder geschrieben. Ein Layout mit mehr als 256 Einträgen kommt
zurück, so weit es passt: die ersten Workspaces der Reihe nach.
Einstellungen, die ein axross gespeichert hat, bleiben, wenn ein anderes
beendet wird, und ein Terminal eines Profils, das es nicht mehr gibt,
kommt als Platzhalter zurück, der das sagt, nie als lokale Shell. **Datei → Letzte Session wiederherstellen** (**Strg+Umschalt+R**) baut das
gespeicherte Layout weiterhin auf Wunsch auf, und dort verbinden
Remote-Panes.

### Docks: die rechte Spalte und automatische Tabs

- Die rechte Dock-Spalte (Analysis, Agent, abgelöste Konversationen,
  Extension-Panels wie der Media Player) reicht bis zur Unterkante des
  Fensters; der untere Bereich (Übertragungen, Terminal, Log, Console,
  Scripts) ist so breit wie die Panes und die Bookmarks-Spalte. Die
  Bookmarks-Spalte endet über dem unteren Bereich, so bleiben dessen
  Tabellen und Terminal-Zeilen breit.
- Brauchen die Docks einer Spalte mehr Höhe, als die Spalte hat – jedes
  einen brauchbaren Teil seines Inhalts (200 px, oder alles, wenn es
  weniger braucht), nicht nur seine Titelleiste –, werden benachbarte
  Docks zu Tabs zusammengelegt, bis sie passen; die Tabs stehen unten
  an der Gruppe. Nichts überlappt, auch wenn ein Window Manager das
  Fenster kleiner hält (Tiling, maximiert).
- Ist wieder Platz (größeres Fenster, ein Dock geschlossen, gefloatet
  oder weggezogen), stehen die Docks, die axross getabbt hat, wieder
  untereinander, wo sie waren. Docks, die du selbst getabbt hast,
  bleiben Tabs, und ein Dock, das du aus einer automatischen Tab-Gruppe
  ziehst, wird dafür nicht wieder getabbt – nur wenn die Spalte nicht
  einmal die Titelleisten der Docks fassen könnte.
- Solange eine Maustaste gedrückt ist (ein Separator oder ein Dock wird
  gezogen), bewegt sich nichts; geprüft wird, wenn das Resize zur Ruhe
  gekommen ist. Panels, die auf einem Workspace liegen, sind dort Panes
  und gehören zu keiner Spalte.
- Welche Tabs axross gemacht hat, steht mit dem Dock-Layout in
  `session.json`; nach einem Neustart gehen sie bei genug Platz wieder
  auseinander.

## Übertragungen

Bevor eine Kopie oder ein Verschieben (F5, F6, Drag & Drop) in die
Warteschlange kommt, prüft axross das Ziel im Hintergrund und fragt bei
jedem Namen, den es dort schon gibt: *Überschreiben*, *Überschreiben,
wenn neuer*, *Überspringen*, *Umbenennen* (`name (1).ext`), jeweils
wahlweise für alle weiteren Konflikte, oder *Abbrechen* (nichts wird
kopiert). Ordner werden zusammengeführt; gefragt wird nach den Namen
darin. Auf einem Ziel, das Groß- und Kleinschreibung in Namen nicht
unterscheidet (SMB, Windows, macOS, eine FAT- oder exFAT-Platte), wird
auch nach einem Namen gefragt, der sich nur darin unterscheidet. Ein übersprungenes Verschieben behält seine Quelle, und eine
Datei, die nach der Rückfrage am Ziel auftaucht, lässt ihren Job
scheitern, statt überschrieben zu werden. Ein Verschieben entfernt seine
Quelle nur, wenn sie noch die Größe hat, die sie vor dem Kopieren hatte;
eine, die sich inzwischen geändert hat (ein Log, in das noch geschrieben
wird), lässt ihren Job scheitern und bleibt erhalten. Eine Kopie oder ein
Verschieben auf einen Hardlink der eigenen Quelle tut nichts und sagt es;
beide Namen bleiben. Ein Verschieben behält eine lokale Quelle, in die
während des Kopierens geschrieben wurde oder die ersetzt wurde, auch bei
gleicher Größe.

**Ausschneiden und Einfügen.** *Ausschneiden* (Strg+X oder Rechtsklick)
merkt sich nur die ausgewählten Einträge – nichts wird entfernt; solange
sie auf das Einfügen warten, sind sie abgeblendet. *Einfügen* (Strg+V
oder Rechtsklick, auch auf freier Fläche) in einem beliebigen Pane –
anderer Ordner, andere Verbindung – verschiebt sie über die
Übertragungen in dessen Ordner: mit derselben Prüfung auf vorhandene
Namen wie bei F5 / F6, und jede Quelle wird erst entfernt, wenn ihre
eigene Kopie fertig und geprüft ist; eine fehlgeschlagene, abgebrochene
oder unvollständige Übertragung lässt sie stehen. Ausschneiden ohne
Einfügen entfernt nichts: erneutes Ausschneiden ersetzt die Auswahl,
Esc in ihrem Pane verwirft sie, ebenso das Schließen des Panes oder ein
Wechsel seiner Verbindung. Einfügen in den Ordner, aus dem die Einträge
stammen, tut nichts; ein Ordner in sich selbst wird abgelehnt. Sobald
das Verschieben in der Warteschlange steht, ist das Ausschneiden
erledigt.

Jede Kopie und jedes Verschieben zwischen zwei Panes kommt in die
Warteschlange der Übertragungen. Das untere Dock *Übertragungen* zeigt
Fortschritt, Datenrate und Restzeit. Übertragungen laufen in eigenen
Threads und überstehen einen abgelehnten Dialog oder ein geschlossenes
Pane. Wer axross beendet, während Übertragungen laufen oder warten, wird
vorher gefragt (Beenden bricht sie ab); ein Ordner, der beim Durchlaufen
nicht lesbar ist, wird zu einer fehlgeschlagenen Zeile der Liste, und
ein Durchlauf, der mittendrin abbricht, sagt, wie viel eingereiht wurde.

- **Atomares Schreiben.** Jeder Schreibvorgang geht in eine versteckte
  temporäre Datei daneben (`.<name>.part-<job>-<fingerprint>`), die am
  Ende umbenannt wird. Auf S3 / Azure / Dropbox / GDrive / OneDrive /
  IMAP / Rsync ist schon der Upload selbst atomar; sonst macht erst das
  Umbenennen die Datei gültig.
- **Fortsetzen.** Fehlgeschlagene Übertragungen lassen sich fortsetzen;
  die schon übertragenen Bytes am Ziel werden weiterverwendet. Eine
  Übertragung, die an einem vollen Ziel scheitert, löscht ihre
  Teildatei. Bevor eine Teildatei fortgesetzt wird, werden ihre ersten
  und letzten 64 KiB und über sie verteilte Fenster (eins je 256 MiB,
  mindestens eins) mit der Quelle verglichen. Auf der lokalen Platte
  wird die Teildatei nur fortgesetzt, solange sie eine normale Datei von
  dir mit nur einem Namen ist (nie
  durch einen Link, den jemand in einem geteilten Ordner an ihre Stelle
  gesetzt hat), und jede temporäre Datei wird über den einen Deskriptor
  geschrieben, mit dem sie geöffnet wurde, angelegt mit den Rechten der
  Quelle (ein 0600-Schlüssel ist nie für andere lesbar, keinen Moment) –
  auch über SFTP, SCP und auf einem NFS-Mount, wo die temporäre Datei
  gleich mit diesem Modus angelegt wird.
- **Wiederholen.** *Fehlgeschlagene wiederholen* startet jede
  fehlgeschlagene Übertragung der Warteschlange erneut, jede genau
  einmal.
- **Alle abbrechen** stoppt auch eine Kopie oder ein Verschieben, dessen
  Ordner noch durchlaufen wird: keine seiner Dateien kommt in die
  Warteschlange.
- **Während es läuft.** Eine Ordnerkopie liest zuerst die Ordner und legt
  sie im Ziel an, reiht dann jede Datei ein und kopiert sie danach: Die
  Ordner können lange vor ihren Dateien erscheinen. Die Statusleiste sagt
  es, bis die Kopie fertig ist, auch bei geschlossenem
  Übertragungen-Dock – „Vorbereitung: 3.210 Dateien eingereiht…“, dann
  „Kopieren: 1.210 von 10.000 Dateien – 12 %“; ein Klick darauf öffnet
  das Übertragungen-Dock. Die Statuszeile des Ziel-Panes zeigt „Kopieren
  läuft: 1.210 von 10.000“ mit einem schmalen Balken, der Gesamtbalken
  des Docks „12 % – 1.210 von 10.000 Dateien“.
- **Am Ende.** Fehlgeschlagene, übersprungene und abgebrochene Dateien
  zählen in „x von y Dateien“ als erledigt, der Balken erreicht also das
  Ende, was auch geschah; dann bleibt er voll und sagt, wie der Stapel
  ausging – „Fertig – 10.000 kopiert, 0 fehlgeschlagen, 0 übersprungen“
  oder „98.312 kopiert, 1.688 fehlgeschlagen, 0 übersprungen“ in der
  Fehlerfarbe. Ein Klick darauf (oder *Alle Fehler…* im Rechtsklickmenü
  eines Jobs) öffnet die fehlgeschlagenen Übertragungen in einer eigenen
  Liste – Datei, Quelle, Ziel, Fehler – zum Lesen, *Alles kopieren* oder
  *Speichern unter…* als tabulatorgetrennte Datei. Ein Job, dessen Fehler
  seiner eigenen Fehlerbehandlung entkommt, endet trotzdem als
  fehlgeschlagen („internal error: …“), und die anderen Jobs laufen weiter.
- **Viele kleine Dateien.** Zu und von SFTP gehen die kleinen Dateien
  eines Ordners in Gruppen (bis zu 64 Dateien zu höchstens 64 KiB, ihre
  Anfragen zugleich unterwegs): Jede Datei wird trotzdem in ihre eigene
  versteckte Temp-Datei geschrieben, ihre Größe geprüft, das Ziel direkt
  vor dem Umbenennen angesehen (eine Antwort wie „nicht ersetzen“ gilt
  auch für eine Datei, die inzwischen aufgetaucht ist), an ihren Platz
  umbenannt und einzeln im Journal vermerkt; schlägt eine fehl, dann nur
  sie. axross bestätigt, was der Server schickt, sofort (TCP_QUICKACK unter
  Linux), sodass ein Server, der seine zweite Antwort bis zur Bestätigung
  zurückhält (Nagle), nicht 40 ms darauf wartet. Ein Ordner mit 10.000
  Dateien zu wenigen Bytes ist in Sekunden kopiert, nicht in Minuten –
  auch von einem SFTP-Server auf einen anderen. Die Integritätsprüfung
  einer Gruppe hasht alle ihre Dateien mit einem einzigen `sha256sum` auf
  dem Server (jeder Name gequotet, lange Gruppen aufgeteilt), nicht mit
  einem Befehl pro Datei; eine Datei, deren Zeile in der Antwort nicht
  eindeutig ist, wird einzeln gehasht.
- **Links in einem Ordner.** Ein symbolischer Link in einem kopierten
  Ordner wird als Link kopiert, mit demselben Ziel – auf eine Datei, einen
  Ordner oder nichts, im kopierten Ordner oder außerhalb: Worauf er zeigt,
  wird weder gelesen noch verfolgt, und ein Verschieben verschiebt den
  Link. Kann eine Seite keine symbolischen Links aufnehmen (S3 und andere
  Objektspeicher, FTP, WebDAV, ein SFTP-Server, der keine Links liest),
  wird der Link mit einem Hinweis im Übertragungen-Dock übersprungen
  („übersprungen: symbolischer Link nicht kopiert …“); die Kopie läuft
  weiter. Einen Link, den du allein auswählst, kopiert axross wie bisher:
  einen Link auf eine Datei als diese Datei, einen Link auf einen Ordner
  lehnt es mit Begründung ab.
- **Verschieben auf einem Server.** Ein Verschieben, dessen Quelle und
  Ziel auf derselben Verbindung liegen (Ablegen auf einem Ordner im
  selben Pane, F6 zwischen zwei Panes einer Verbindung, Ausschneiden und
  Einfügen), benennt jede Datei auf dem Server um (SFTP RENAME, FTP
  RNFR/RNTO, WebDAV MOVE, SMB, serverseitige S3-Kopie): kein Byte läuft
  durch axross. Ein Name, den die Antworten auf einen Konflikt
  überschreiben lassen, ein Link oder ein Umbenennen, das der Server
  ablehnt, geht stattdessen über die normale Kopie.
- **Änderungszeiten.** Eine Kopie behält die Änderungszeit der Quelle
  auf lokalen Platten, SFTP (ganze Sekunden), SMB und FTP-Servern, die
  `MFMT` anbieten. WebDAV und S3 können sie nicht setzen: Die Kopie dort
  trägt die Upload-Zeit, die *Panes vergleichen* und *Überschreiben, wenn
  neuer* als die neuere lesen. *Überschreiben, wenn neuer* vergleicht
  ganze Sekunden.
- **Was passiert ist.** Ist eine Kopie oder ein Verschieben fertig, fasst
  die Statusleiste zusammen: „2 kopiert, 1 übersprungen (Ziel
  behalten)“, „3 übersprungen (Ziele nicht älter)“, Fehler mitgezählt.
  Der Gesamtbalken des Docks endet nur dann auf *Fertig*, wenn jeder Job
  des Durchgangs gut ausging, sonst rot auf „N fehlgeschlagen“ /
  „N abgebrochen“.
- **Widerrufen.** *Bearbeiten → Letzte Aktion widerrufen* (`Strg+Z`)
  macht das neueste Verschieben oder *In den Papierkorb verschieben*
  rückgängig, dessen Verbindung offen ist, und zwar ganz: ein F5 / F6 /
  Ablegen / Einfügen oder ein *In den Papierkorb verschieben* einer
  Auswahl ist eine Aktion und eine Frage. Ein verschobener Ordner kommt
  mit seinen Ordnern zurück (die das Verschieben angelegt hat, werden
  entfernt, wenn sie leer sind, die Quellordner neu angelegt) und mit
  seinen Tags; ein Name, der wieder da ist, stoppt das Widerrufen, bevor
  sich etwas bewegt, und was nicht zurückkam, bleibt für das nächste
  `Strg+Z`. Eine Kopie lässt sich nicht rückgängig machen.
- **Produktions-Verbindungen.** Jeder Schreibvorgang, der auf einer als
  *Produktion* markierten Verbindung überschreibt oder löscht, wartet
  zuerst den Countdown ab: F5 / F6 / Drag & Drop / Einfügen mit
  Überschreiben, ein Verschieben von ihr weg oder auf sie, und *Panes
  vergleichen* → *Abgleich* für jede Seite, die der Abgleich
  überschreibt.
- **Prüfen.** Das Job-Flag `verify_checksum` berechnet die Prüfsumme des
  Ziels nach dem Upload neu und verwirft das Ergebnis, wenn sie nicht
  passt.
- **Parallele Übertragungen.** Jobs werden nach den Verbindungen
  eingeplant, die sie nutzen, nicht einer nach dem anderen. Jeder Job
  belegt seine Quell- und seine Zielverbindung (die Platte dieses
  Rechners zählt als eine, gleich aus welchem Pane); Jobs ohne
  gemeinsame Verbindung laufen nebeneinander – ein Download von Server A
  neben einem Upload auf Server B, oder die andere Richtung auf einem
  anderen Server. Jobs, die sich eine Verbindung teilen, folgen deren
  eigener Grenze: SFTP 3 (SSH-Kanäle auf einer Verbindung; Server
  erlauben 10 pro Verbindung, OpenSSH `MaxSessions`, die sich Panes und
  Terminals teilen; lehnt der Server einen weiteren ab, wartet ein Job
  vor seinem Start bis zu zwei Minuten auf einen Kanal und kommt dann
  wieder an seinen Platz in der Warteschlange – er scheitert erst, wenn
  er insgesamt 10 Minuten gewartet hat und auf diesem Server kein Byte
  bewegt wurde; ein Ordner von einem solchen Server wird aufgelistet,
  sobald ein Kanal frei wird – das Auflisten wartet einmal je Auswahl,
  höchstens zwei Minuten –, sonst sagt es sein Job), SMB, WebDAV und S3 4, FTP 2, solange der Server
  für jede Übertragung eine zweite Anmeldung annimmt (1, sobald er eine
  ablehnt), ADB 2 über eine gemultiplexte Verbindung, lokale Dateien und
  RAM-Workspaces keine eigene Grenze, und 1 für MTP, SCP, die
  Cloud-Dienste und jedes andere Protokoll. Eine Kopie nur zwischen
  lokalen Dateien oder RAM-Workspaces (auf keiner Seite ein Netz) läuft
  einzeln: sie hat keine Wartezeit zu überdecken, mehrere nebeneinander
  waren langsamer; Downloads und Uploads laufen weiter daneben. A -> B und B -> A nutzen
  beide Verbindungen und folgen beiden Grenzen. Darüber begrenzt
  *Bearbeiten → Einstellungen… → Dateien & Panes → Parallele
  Übertragungen* (1–8, vorgegeben 4) die gleichzeitig laufenden Jobs;
  das Übertragungen-Panel zeigt „2 von 4 gleichzeitig“ neben dem
  Gesamtbalken. Jobs zwischen denselben zwei Verbindungen starten in der
  Reihenfolge der Warteschlange; ein Job startet nie vor einem früheren,
  von dem er abhängt (ein Verschieben nach einer Kopie derselben Datei,
  zwei Kopien auf ein Ziel), und zwei Jobs schreiben nie zugleich
  dasselbe Ziel. Konfliktfragen (überschreiben / überspringen) kommen,
  bevor die Jobs in die Warteschlange gehen, eine Kopie nach der
  anderen. Eine Änderung der Grenze gilt für die Jobs, die danach
  starten.

## Backend-übergreifender Feature-Layer

Diese Module funktionieren auf **jedem** Backend – auch dort, wo das
native Protokoll sie nicht kennt.

| Modul | Was es liefert |
|---|---|
| `core.atomic_io` | `atomic_write(backend, path, data)` – auf S3 / Azure / Dropbox / GDrive / OneDrive / IMAP / Rsync nativ atomar; überall sonst erst eine temporäre Datei, dann Umbenennen. Eine über SFTP gespeicherte Datei behält Besitzer und Gruppe; die temporäre Datei bekommt sie vor dem ersten Byte (eine lokale Datei ihre Gruppe). |
| `core.atomic_recovery` | Räumt nach einem Absturz verwaiste `.tmp-*.tmp`-Dateien auf: beim Navigieren eines Panes werden Reste entfernt, die älter als 1 h sind. Das alte Präfix `.axross-atomic-*.tmp` wird weiter erkannt. |
| `core.server_ops` | `server_side_copy` / `server_side_move`, mit automatischem Rückgriff auf `open_read` + `open_write`, wenn das Backend selbst nicht kopieren kann. |
| `core.watch` | API zum Beobachten von Dateien: nativ inotify auf LocalFS (mit watchdog), sonst Polling. Ein- und ausschaltbar in der Pfadleiste. |
| `core.trash` | Ein Papierkorb für jedes Backend: `trash` / `list_trash` / `restore` / `empty_trash`. Die Metadaten liegen in einer Begleitdatei je Eintrag, es gibt kein zentrales Verzeichnis. |
| `core.xlink` | Protokollübergreifende Symlinks über `.axlink`-Dateien, die als JSON auf ihr Ziel zeigen. |
| `core.encrypted_overlay` | Verschlüsselung gespeicherter Dateien mit AES-256-GCM, Schlüssel per PBKDF2-HMAC-SHA256 mit 200 k Iterationen. |
| `core.cas` | Inhaltsadressierte Schicht: SQLite-Index `(backend, path) → checksum`, Erkennung von Duplikaten, `ax-cas://<algo>:<hex>`-URLs. |
| `core.snapshot_browser` | Eine einheitliche Versionshistorie über S3, Dropbox, GDrive, OneDrive und Azure Blob. |
| `core.metadata_index` | Offline-Suche in SQLite nach Name / Endung / Größe / Änderungszeit. Eine Datei: `$AXROSS_METADATA_DB`, sonst `$XDG_DATA_HOME/axross/metadata.sqlite`, sonst `~/.local/share/axross/metadata.sqlite` (ein Index, der schon dort liegt, bleibt in Gebrauch). Gefüllt nur über *Aktiven Ordner indizieren…*, nicht durchs Browsen – siehe *Der Offline-Index* unter *Dateien finden*. |
| `core.file_search` | Die Suche von *Dateien finden*: Name / Typ / Inhalt / Größe / Datum in Ordnern jedes Backends, auch in Archiven, mit laufenden Ergebnissen und abbrechbar; lokal mit `fd` / `rg`, wenn installiert. |
| `core.file_categories` | Die Typ-Vorgaben von *Dateien finden* (Bilder, Datenträger- & VM-Images, Krypto-Wallets, Schlüssel & Zertifikate, …) nach Name, Ordner und Merkmalen im Inhalt. |
| `core.previews` | Lokale Bild-Thumbnails mit strenger MIME-Allowlist, Größengrenzen und einer Sperre für zu große Qt-Speicheranforderungen. F3 / Doppelklick. |
| `core.archive` | Sicheres Entpacken von zip / tar / 7z und einzelnen komprimierten Dateien (`.zip .xpi .jar .war .apk .epub .docx .xlsx .odt .tar .tar.gz .tgz .tar.bz2 .tbz2 .tar.xz .txz .tar.zst .tzst .7z .gz .bz2 .xz .zst`). Schutz vor Zip-Slip, Archivbomben und falschen Größenangaben; Symlink- und Hardlink-Einträge (tar, und ZIP-Symlinks) werden ausgelassen – nie angelegt oder verfolgt –, und das Ergebnis nennt sie; `.7z` braucht das Extra `[archive]`, zstd Python 3.14 oder dieses Extra. Ein Archiv, dessen Elementnamen Steuerzeichen oder Richtungs-Overrides enthalten (ein Name, der als `invoiceexe.jpg` erscheint, aber auf `.exe` endet), wird abgelehnt. Ein verschlüsseltes 7z und mit ZipCrypto verschlüsselte ZIP-Einträge öffnen sich mit ihrem Passwort: das Pane und die Archiv-Ansicht fragen danach und halten es nur im Speicher, solange das Archiv offen ist; ein falsches wird gemeldet und erneut erfragt; ein mit AES verschlüsselter ZIP-Eintrag wird benannt – öffne ihn mit 7-Zip. ZIP-Namen ohne UTF-8-Flag werden gelesen, wie unzip und 7-Zip sie lesen: als UTF-8, wenn sie gültig sind, sonst in der über alle Namen erkannten Codepage, sonst als cp437. Ein 7z, dessen Ordner schreibgeschützt oder verschlossen (0000) gespeichert sind, wird vollständig entpackt; eines mit mehr Einträgen als die Obergrenze wird abgelehnt, bevor es gelistet wird. *Abbrechen* hält ein 7z, ein RAR oder eine einzelne komprimierte Datei auch an, während ihre Daten geschrieben werden. Mit angegebenem Passwort sagt ein 7z, das keins braucht oder schon vor seinem verschlüsselten Teil beschädigt ist, genau das statt „falsches Passwort“. Ein ZIP-Ordnereintrag, der auf einen Backslash endet, ist ein Ordner; ein tar, das eine Datei mehrfach enthält, entpackt die letzte Fassung, wie tar es tut. Namen, die Windows nicht zulässt (CON, NUL, COM1.txt, a:b, ein Punkt oder Leerzeichen am Ende), werden unter Windows abgelehnt und wenn das Ziel auf einer Windows-Freigabe, einer NTFS- oder einer FAT-Platte liegt. |
| `core.packer` | Rechtsklick → **Packen**: zip, tar.gz / .zst / .xz / .bz2, 7z (wahlweise AES-256 mit verschlüsselten Dateinamen) oder eine einzelne Datei als .gz / .zst / .xz / .bz2 – von jedem Backend, ohne zu überschreiben (`name (2).zip`) und ohne je ein halb geschriebenes Archiv zu hinterlassen. Während es entsteht, ist das Archiv eine versteckte Datei `.tmp-….tmp` im Ordner; eine, die ein abgebrochenes Packen zurücklässt, räumt die Ordner-Bereinigung weg, sobald sie eine Stunde alt ist. Das Archiv bekommt den üblichen Modus einer neuen Datei (0666 ohne die umask); enthält es eine Datei oder einen Ordner, den Gruppe oder andere nicht lesen können, bleibt es auch ihnen verschlossen. Ein Name in einem gepackten Ordner, der kein Archiveintrag sein kann (`../x` eines Servers), wird ausgelassen und gezählt. Eine lokale Quelle wird so gelesen, wie sie gelistet wurde: wurde sie inzwischen durch einen Link oder eine andere Datei ersetzt, scheitert das Packen. Ein Packen nimmt höchstens 200 000 Dateien und Ordner zusammen. Ein 7z behält die Rechte einer Datei ohne setuid, setgid und sticky, wie ZIP und tar. |
| `core.elevated_io` | Lokales Lesen von `/etc/shadow` & Co. über `pkexec` – axross hält selbst nie Root-Rechte. Eintrag *Als root öffnen…* im Kontextmenü. |
| `core.fuse_mount` | Jedes Backend als FUSE-Mount. Standardmäßig read-only; `writeable=True` erlaubt create / write / unlink / mkdir / rename. Dateien und Ordner zeigen die Rechte, die die Verbindung meldet (ohne setuid und setgid; auf einem nur lesbaren Mount ohne Schreibrechte). Auf einem beschreibbaren Mount hat eine neue Datei vom ersten Byte an den Modus, mit dem sie angelegt wurde, und chmod funktioniert. Optionales Extra `[fuse]`. |
| `core.mcp_server` | MCP-Server mit JSON-RPC über stdio, der das eingestellte Backend als Tools anbietet. `--mcp-write` ergänzt Tools, die Dateien ändern, beschränkt auf einen Root, aus dem kein Pfad hinausführt. |

## Rechtsklick-Aktionen

Das Rechtsklick-Menü ist eine Spalte; **F10**, **Umschalt+F10** und die Menütaste
öffnen es von der Tastatur aus an der aktuellen Zeile. Seine ersten fünf
Einträge sind immer, wo sie passen: **Öffnen** (ein Ordner öffnet sich im
Pane, eine Datei in ihrem Viewer, wie mit `Eingabe` und Doppelklick), dann
*Öffnen mit ▸* (als Text, als Hex, als root, Ausgewählte Medien ansehen…,
Archiv-Preview), *Neuer Ordner* (`F7`), *Neue Datei…* und *An Workspace
senden ▸* für das Pane selbst; auf freier Fläche oder bei mehreren
gewählten Einträgen rücken die passenden nach oben. Dann bei einem Archiv
auf der lokalen Platte *Entpacken…* (fett) und *Terminal hier
öffnen* (bei einer Datei der Ordner, der sie enthält, bei einem Ordner dieser
Ordner; grau und mit dem Grund, wo die Verbindung keine Shell hat);
*Kopieren* (`Strg+C`), *Ausschneiden*, *Einfügen*, *Umbenennen*, *Ins
Ziel-Pane kopieren*, *Ins Ziel-Pane verschieben*; *In den Papierkorb
verschieben* (`Entf`) und *Endgültig löschen* (`Umschalt+Entf`);
*Analysieren ▸* (Dateityp, Disk-Image, Prüfsumme, Versionen, Größe, sift,
Duplikatsuche, In diesem Ordner suchen), *Tags ▸* und *Weitere ▸*:
*Aktualisieren*, Ansicht, Medien ansehen…, Bookmark, Papierkorb anzeigen…,
*Packen ▸*, *Pfad kopieren*, *Links ▸*
(Link-Ziel, neuer Symlink / Hardlink / XLink), *Metadaten ▸*, externes
Terminal, *Shell-Verlauf ▸*, FUSE, Berechtigungen…, Ver- und Entschlüsseln,
der Agent. Danach kommen die Einträge von Extensions – mehr als drei in
*Extensions ▸* – und *Eigenschaften…* ist immer der letzte Eintrag. Die
oberste Ebene bleibt auch auf einem Bildschirm mit 1024x600 eine Spalte.
Dieselbe Reihenfolge gilt im Menü *Aktionen* der Menüleiste, im Rechtsklick
auf einen Pane-Header und in ein Terminal (*An Workspace senden ▸* weit
oben) und in der Archiv-Preview (*Eigenschaften…* zuletzt). Die Tabelle
nennt jeden Eintrag mit seiner Beschriftung.

Ein leerer Ordner sagt *Dieser Ordner ist leer.* und bietet an, was dort
passt: *Neuer Ordner* (`F7`), *Einfügen* (`Strg+V`), solange etwas
Ausgeschnittenes oder Kopiertes wartet, und den Hinweis, dass sich Dateien
aus dem anderen Pane hineinziehen lassen – jeweils der Befehl des
Rechtsklickmenüs. *Mit einem Server verbinden…* (`Strg+Umschalt+N`)
erscheint nur in einem Pane auf diesem Computer, solange keine Verbindung
gespeichert ist (der allererste Start); das Pane einer geschlossenen
Verbindung zeigt stattdessen *Neu verbinden*. Die Tasten wirken in der
Dateiliste (`Tab` wechselt dort das Pane); der Tooltip des Hinweises nennt
sie. Eine Verbindung, die nichts anlegt (Gopher, POP3, SVN, LDAP, SLP, WMI,
Cisco Telnet), bietet nichts davon an: *Neuer Ordner*, *Neue Datei…* und
*Einfügen* sind dort grau, mit dem Grund, und `F7`, *Neue Datei…* und `Strg+V` sagen, warum. NNTP und
TFTP senden und laden Dateien hoch, kennen aber keine Ordner: nur *Neuer
Ordner* ist grau. Ein Ordner auf diesem Computer, der für dich
schreibgeschützt scheint, zeigt *Neuer Ordner* und *Einfügen* grau mit dem
Grund, sie versuchen es aber trotzdem – die Prüfung kann veraltet sein (ein
`chmod` oder Remount seitdem): der Vorgang sagt, was fehlschlug. Geprüft
wird erneut, wenn das Pane den Fokus bekommt, bei den Meldungen der
Ordnerüberwachung und mit `F5`.

| Aktion | Aufruf | Was passiert |
|---|---|---|
| Disk-Image… | Rechtsklick (eine `.img .raw .dd .iso .qcow2 .vdi .vmdk .vhd(x) .e01 …`-Datei) | Container (qcow2, VDI, VMDK, VHD/VHDX, E01), Partitionstabelle (MBR mit logischen Partitionen, GPT) sowie Dateisystem und Label jedes Volumes, in reinem Python über jedes Backend gelesen. Ein lokales Image mountet ein Volume über ein Loop-Device genau über dessen Bytes: zuerst `udisksctl` ohne Abfrage (wo polkit es erlaubt), dann `sudo`, dann `pkexec`, zuletzt `udisksctl` mit polkit-Abfrage. Das sudo-Passwort wird einmal gefragt und im Speicher gehalten, solange axross läuft (nie auf Platte, nie auf einer Kommandozeile); *Das sudo-Passwort merken* (*Bearbeiten → Einstellungen… → Sicherheit*) schaltet das ab, dann gilt wieder `udisksctl` (polkit fragt), `pkexec`, `sudo` mit Abfrage jedes Mal. Im paranoiden Sicherheitsmodus wird es nie gemerkt. sudo, pkexec und udisksctl laufen nur aus root-eigenen Systemordnern, nie aus `$PATH`. **Nur lesend**, außer *Schreiben erlauben* ist angehakt und bestätigt. Der Mount-Ordner öffnet sich in einem neuen Pane; *Unmounten* gibt das Loop-Device zurück. Von axross angelegte Mounts bleiben über Neustarts bekannt (`~/.config/axross/mounts.json`, nur noch gemountete kommen zurück). *Dateityp erkennen…* erkennt Disk-Images auch am Inhalt (GPT, MBR, virtuelle Disks) und bietet für so eine Zeile *Disk-Image…* an, egal wie die Datei heißt. qcow2 / dynamisches VDI / VMDK erst konvertieren (`qemu-img convert -O raw`); ein festes VDI mountet direkt. |
| Tags ▸ | Rechtsklick auf eine Auswahl | Einen farbigen Tag anhaken (Wichtig und Später ansehen gibt es; Neuer Tag… legt einen an) für jede gewählte Datei auf jedem Backend; Punkte in der Namensspalte, die Tags im Tooltip; `tag:<name>` im Filterfeld zeigt nur diese Dateien; *Suche → Getaggte Dateien…* listet die Dateien jedes Tags; *Zur Datei gehen* zeigt die Datei ausgewählt in einem Pane (eine geschlossene Verbindung wird wie ein Lesezeichen geöffnet, im Ordner der Datei). Gespeichert in `~/.config/axross/tags.json`. |
| Neuer Ordner | Rechtsklick | `backend.mkdir(path)` auf jedem schreibfähigen Backend. |
| Neue Datei… | Rechtsklick | Leere Datei (0 Byte) über `backend.open_write(path).write(b"")`; ersetzt nie eine Datei dieses Namens (auch keine, die inzwischen gespeichert wurde). |
| Neuer Symlink… | Rechtsklick | Zwei Abfragen. Nur sichtbar auf Backends mit `supports_symlinks=True`. |
| Neuer Hardlink… | Rechtsklick | Ebenso; ein Hardlink über Gerätegrenzen hinweg endet mit `OSError(EXDEV)`. |
| Im Index suchen | `Strg+Umschalt+F` | Sucht im Offline-Index nach Name / Endung / Größe. |
| In diesem Ordner suchen… | Rechtsklick (auch auf freie Fläche) | Dateien finden mit diesem (oder dem gewählten) Ordner angehakt – siehe *Dateien finden*. |
| Größe berechnen (N Ordner) | Rechtsklick auf Ordner | Gesamtgröße, Datei- und Ordnerzahl jedes gewählten Ordners, im Hintergrund über die Verbindung gezählt (*Abbrechen* in der Statuszeile); die Ergebnistabelle sortiert, und die Größen stehen in der Spalte *Größe* des Panes, bis der Ordner neu geladen wird. **Versteckte Dateien zählen mit**: Dotfiles, versteckte Ordner und Einträge, die das Backend als versteckt markiert, werden wie jeder andere Eintrag summiert – wie bei `du` –, egal ob das Pane sie anzeigt. Ein Link zählt mit seiner eigenen Größe und wird nie verfolgt; ein Ordner, der sich nicht lesen lässt, wird im Ergebnis genannt und übersprungen, und ein Eintrag, dessen Größe sich nicht lesen lässt, macht die Summe zur Untergrenze (der Hinweis sagt, wie viele). |
| Dateien in diesem Ordner identifizieren… | Rechtsklick (auch auf freie Fläche); der Button im Fenster *Dateityp erkennen* | Jede Datei direkt im Ordner (ein gewählter Ordner, sonst der angezeigte; Unterordner werden gezählt, nicht betreten; versteckte Dateien eingeschlossen) wie bei *Dateityp erkennen…* am Inhalt erkannt, im Hintergrund und über die Verbindung – also auch in Remote-Panes. Begrenzt: höchstens 2000 Dateien, 64 KiB je Datei, 15 s Zeitlimit je Lesevorgang, *Abbrechen*; `file(1)` wird nicht gefragt. Die Spalten sortieren: Name, erkannter Typ, MIME-Typ, das Urteil *Abweichung*, Größe, eine Notiz – bei einem Disk-Image Container, Partitionstabelle und Partitionszahl (`Raw disk image, MBR, 2 partitions, 4.0 MiB`; dafür höchstens 4 MiB gelesen) – und für lokale Dateien mit installiertem `sift`-Extra die Art laut sift. Eine Zeile öffnet *Disk-Image…* (Disk-Images) oder *Eigenschaften…*; Doppelklick nimmt das Passende. |
| Mit sift analysieren / Ordner mit sift analysieren | Rechtsklick (der Ordner-Eintrag auch auf freie Fläche), das Menü Aktionen, *Tools → Mit sift analysieren* | Öffnet das Dock *Analyse (sift)* (sifts Sieb-Icon, `Strg+Umschalt+I`) und erklärt die Datei dort ohne Modell. Mehrere gewählte Dateien oder ein Ordner (der gewählte, sonst der angezeigte) werden als ein Batch für das aktive LLM-Profil angeboten; *Tools → Mit sift analysieren* nimmt die Auswahl, ohne Auswahl den angezeigten Ordner. sifts eigene Ordner-Zusammenfassung (`sift --dir-summary`, ab sift 0.1.96) gehört nicht zum Dock: ein Ordner wird Datei für Datei analysiert. Ohne sift (axross-slim oder eine Installation aus dem Quellcode ohne das Extra `sift`) sagt jeder Eintrag, dass sift in axross-full oder im Extra `axross[sift]` steckt, mit Link auf *Hilfe → Funktionen…*. |
| Dateityp erkennen… | Rechtsklick (Auswahl) | Eine Zeile pro Eintrag: der echte Typ laut Inhalt (Magic Bytes über Qts MIME-Datenbank, puremagic, eine eingebaute Signaturtabelle), der MIME-Typ, was die Endung behauptet, und eine hervorgehobene *Abweichung*, wenn sie sich widersprechen, Größe, bei Text die Zeichenkodierung und die Zeilenenden. Liest höchstens 64 KiB je Datei über das Backend, außerhalb des GUI-Threads, mit 15 s Zeitlimit je Datei – ein Server, der nicht antwortet, ergibt eine Zeile „timed out“. Lokale Dateien zeigen auch die Beschreibung von `file(1)`, wenn es installiert ist. Skripte: `axross.file_type(b, path)`. |
| Terminal hier öffnen | Rechtsklick (auch auf freie Fläche) | Öffnet eine Shell in einem neuen Terminal-Pane neben dem Pane (oder im Terminal-Panel, wenn *Bearbeiten → Einstellungen… → Terminal* es so festlegt) im Ordner: ein gewählter Ordner, sonst der angezeigte. Lokale Panes bekommen eine lokale Shell, die in dem Ordner startet; SFTP-/SCP-Panes eine Shell auf derselben SSH-Verbindung, gefolgt von `cd -- '<ordner>'` (mit `shlex.quote` maskiert); Telnet-, rsh- (rlogin), ADB- und WinRM-Panes eine Shell ihres eigenen Protokolls im Ordner (WinRM: `Set-Location`; Cisco IOS: ohne Ordner) – siehe *Terminals zwischen den Panes*. Ausgegraut, mit dem Grund als Tooltip, bei Protokollen ohne Shell. |
| Externes Terminal hier öffnen | Rechtsklick (lokale Panes) | Startet `$TERMINAL`, sonst das erste installierte von x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, alacritty, kitty, foot, wezterm, xterm – mit dem Ordner als Arbeitsverzeichnis, eigenständig, ohne Shell dazwischen. |
| Duplikatsuche | Menü Tools, `Strg+Umschalt+D` | Gruppiert indizierte Dateien nach Inhalts-Hash und verschiebt überzählige Kopien in den Papierkorb – siehe *Duplikatsuche* unter *Werkzeuge*. |
| Medien ansehen… / Ausgewählte Medien ansehen… | Rechtsklick, Menü Ansicht | Bilder, PDFs und Videos des Ordners (optional rekursiv) oder der Auswahl als Übersichtsraster, Viewer zum Durchklicken oder Diashow – siehe *Editoren und Viewer*. |
| Metadaten anzeigen… / entfernen… / exportieren… | Rechtsklick | EXIF / GPS / XMP / IPTC, Office-Eigenschaften, PDF-Info, Audio-/Video-Tags der Auswahl – oder des ganzen Ordners, wenn nichts ausgewählt ist (Unterordner optional) – siehe *Datei-Metadaten*. |
| Kopieren / Ausschneiden / Einfügen | Rechtsklick (Einfügen auch auf freier Fläche), `Strg+C` / `Strg+X` / `Strg+V` | Kopieren merkt sich die Auswahl für Einfügen und legt ihre Pfade als Text für andere Programme in die Zwischenablage; Ausschneiden merkt sich die Auswahl und entfernt nichts (die Einträge sind abgeblendet); Einfügen in einem beliebigen Pane kopiert die kopierten Einträge oder verschiebt die ausgeschnittenen über die Übertragungen in dessen Ordner – siehe *Übertragungen*. Ausgeschnitten, aber nie eingefügt, bleibt alles, wo es ist. *Weitere ▸ Pfad kopieren* legt nur die Pfade in die Zwischenablage. |
| In den Papierkorb verschieben | Rechtsklick, `Entf` | Ein Papierkorb auf jeder Verbindung (ein Ordner `.axross-trash` im Home der Verbindung, er geht also überall, wo die Verbindung umbenennen kann; *Papierkorb anzeigen…* holt die Einträge zurück). Nur lesende Protokolle und solche ohne Umbenennen – Gopher, LDAP, NNTP, PJL, POP3, SLP, SVN, TFTP, WMI – haben keinen; dort fragt `Entf` stattdessen, ob endgültig gelöscht werden soll. Läuft wie *Endgültig löschen*: im Hintergrund, mit derselben zweiten Rückfrage für versteckte Einträge. Eine Datei auf einer RAM-Disk (`/run/user`, `/dev/shm`) kommt nicht in einen Papierkorb auf einer anderen Platte; lösche sie endgültig. Auf der Platte dieses Rechners und über SFTP ist der Papierkorb ein Ordner, den nur du öffnen kannst (0700); auf S3, SMB, WebDAV, FTP und den Cloud-Backends ist es der Ordner `.axross-trash` oben in der Freigabe, wo das Verschobene die Rechte dieses Ordners hat – In den Papierkorb verschieben, Metadaten entfernen und die Duplikatsuche sagen das, bevor sie etwas dorthin legen, und bieten *Endgültig löschen* oder bereinigte Kopien an. |
| Endgültig löschen | Rechtsklick, `Umschalt+Entf` | Zählt zuerst abseits des GUI-Threads, was wegfällt (Ordner, Dateien, Bytes, versteckte Einträge), dann die Rückfrage – mit **Nein** als Standardknopf, `Eingabe` behält also die Dateien. Ein ausgewählter Ordner mit versteckten Einträgen (Dotfiles oder vom Backend als versteckt markiert) – oder einer, den die Prüfung nicht vollständig lesen konnte – braucht ein zweites OK mit *Nein* als Standard. Das Löschen läuft im Hintergrund: die Statuszeile zeigt den Fortschritt, *Abbrechen* hält beim nächsten Eintrag an – auch innerhalb eines Ordners, der lokal, per SMB, SFTP oder FTP gelöscht wird (SFTP entfernt die Dateien eines Ordners in Gruppen von 16 gleichzeitigen Anfragen und hält nach der laufenden Gruppe an); die Statuszeile sagt dann, wie viel von diesem Ordner schon weg ist (Gelöschtes bleibt gelöscht; ein Server, der einen ganzen Ordner mit einer Anfrage löscht, etwa WebDAV oder S3, löscht diesen Ordner zu Ende) – Fehler werden je Eintrag gemeldet, danach wird der Ordner neu geladen. Ein Pfad, der gerade gelöscht wird, wird abgewiesen, auch aus dem anderen Pane. Drei Löschvorgänge fragen noch einmal, jeweils mit eigener Erklärung und **Nein** als Standard: INBOX auf einem IMAP-Server, auf dem alle Ordner darunter liegen (Courier, Cyrus, Dovecot mit dem Präfix `INBOX.`) – *Ja* löscht diese Ordner, INBOX und ihre Nachrichten bleiben, denn kein IMAP-Server löscht INBOX; ein DFS-Link auf SMB – *Ja* löscht den Inhalt der Freigabe, auf die er zeigt (die Frage nennt sie), der Link selbst bleibt; und auf WinRM/WMI ein Name nur aus Punkten und Leerzeichen, den Windows als den Ordner darüber liest. *Nein* löscht nichts. Ein Skript sagt Ja mit `keep_namespace_root=True`, `follow_dfs_link=True` oder `confirm_alias=True`; der Agent und MCP-Clients können das nicht, sie bekommen die Erklärung und sagen sie dir. |
| Papierkorb anzeigen… | Rechtsklick | Dialog zum Wiederherstellen und endgültigen Löschen. |
| Versionen anzeigen… | Rechtsklick | Versionsliste – *Version speichern unter…*, *Als aktuelle wiederherstellen*. |
| Prüfsumme anzeigen… | Rechtsklick | Die Prüfsumme, die der Server selbst liefert (S3 ETag, Drive md5, ssh sha256sum…), sonst ein Hash über die gelesenen Daten; eine lokale Datei mit Fortschritt und *Abbrechen*, und scheitert die Prüfsumme des Servers, bietet axross SHA-256 durch Lesen der Datei an. |
| Entpacken… | Rechtsklick auf ein Archiv auf der lokalen Platte (der Eintrag nach *An Workspace senden ▸*) | In einen gleichnamigen Ordner daneben, abbrechbar, mit den Schutzprüfungen von `core.archive`. Nur lokale Backends. |
| Ein Element öffnen | `Eingabe` / Doppelklick in der Archivansicht | Ein Element, dessen Inhalt eine Office- / OpenDocument-Datei, ein PDF, E-Book, Bild, Ton oder Video ist, öffnet in der System-Anwendung; alles andere in der Hex-Ansicht. *Mit der System-Anwendung öffnen…* fragt erst; Starter und Skripte werden nie übergeben. |
| Auswahl entpacken | Knopf in der Archivansicht | Auf einem Ordner nimmt es den Ordner mit allem darin mit – auch seine gespeicherten Rechte und leeren Unterordner. |
| Mit Passphrase verschlüsseln… / entschlüsseln… | Rechtsklick | AES-256-GCM. Entschlüsseln schreibt eine neue Klartext-Datei, die nur du lesen kannst (0600). |
| Als root öffnen… | Rechtsklick | Nur lokal; läuft über `pkexec`. Ausgeblendet, wenn polkit/pkexec fehlen. |
| XLink erstellen… | Rechtsklick | Protokollübergreifende Verweisdatei. |
| Als FUSE mounten (read-only / read-write)… | Rechtsklick | Zwei Menüeinträge, damit der Mount-Modus von vornherein sichtbar ist. Solange gemountet, heißt der Eintrag *FUSE unmounten*. Dateien und Ordner zeigen die Rechte, die die Verbindung meldet (ohne setuid und setgid; auf einem nur lesbaren Mount ohne Schreibrechte). Auf einem beschreibbaren Mount hat eine neue Datei vom ersten Byte an den Modus, mit dem sie angelegt wurde, und chmod funktioniert. |
| Mehrere umbenennen… | Rechtsklick (Mehrfachauswahl) | Suchen und Ersetzen oder regulärer Ausdruck, mit Live-Vorschau und atomarem Umbenennen. |
| Berechtigungen… | Rechtsklick | chmod-Dialog mit einem Raster aus Kästchen und oktaler Eingabe. setuid, setgid und sticky erscheinen wie bei `ls -l` (`-rwsr-xr-x  (4755)`) – in der Spalte *Rechte*, in *Eigenschaften…* und in *Berechtigungen…*. |

## Dateien finden

**Suche → Dateien finden…** (`Alt+F7` oder `Strg+Alt+F`; im Rechtsklick eines
Panes *In diesem Ordner suchen…*) durchsucht Ordner auf allen offenen
Verbindungen gleichzeitig – lokal, SFTP, SMB, S3, … – und auf Wunsch den
Offline-Index. `Strg+F` bleibt der Live-Filter des Panes.

| Feld | Was es tut |
|---|---|
| Name | Text ohne `*` oder `?` passt irgendwo im Namen, Klammern eingeschlossen (`report` findet `Q3-report.pdf`, `Song [Remix]` sich selbst); ein Muster (`*.jpg`, `IMG_????.*`, `IMG_[0-9]*`) auf den ganzen Namen, `[0-9]` ist dabei eine Menge. Groß-/Kleinschreibung und Unicode-Form zählen nicht (`strasse` findet `Straße`, ein auf dem Mac geschriebenes `Ärger` wird gefunden). Eine Namenssuche listet auch passende Ordner (Kategorie *Ordner*), außer *Enthält*, *Größe* oder *Typen* ist gesetzt. *Regex* nimmt stattdessen einen regulären Ausdruck. |
| Enthält | Text in der Datei, Zeile für Zeile, in den ersten 32 MiB jeder Datei – UTF-8, UTF-16 mit Byte-Order-Mark und bei einfachem Text (nicht *Regex*) auch Latin-1 / Windows-1252; *Regex* und *Groß-/Kleinschreibung beachten* wie üblich. |
| Typen | Eine der angehakten Vorlagen: Bilder, Videos, Audio, Dokumente, Archive, Datenträger- & VM-Images (dd / raw / img, ISO, qcow2, VDI, VMDK, VHD(X), E01 / AFF, DMG, LUKS…), Krypto-Wallets (Bitcoin Core / Litecoin `wallet.dat`, Electrum, Ethereum-`UTC--…`-Keystores, Exodus, Monero, MultiBit / Armory, Wasabi, Atomic, Ledger Live, MetaMask / Phantom / … Browser-Wallets), Schlüssel & Zertifikate (PEM / DER, `.p12` / `.pfx`, Java-Keystores, SSH- und PuTTY-Schlüssel, KeePass), Quellcode, E-Mail, Datenbanken. Entschieden nach Name und Ordner; bei lokalen Dateien, deren Endung nichts sagt (`blob`, `wallet.dat`, `UTC--…`), auch nach den ersten Bytes und – mit dem Extra `sift` (`axross[sift]`) – durch sift. Typen benennen Datei-*Arten*: nichts sucht in Dateien nach Passwörtern oder Schlüsseln. |
| Größe / Geändert | `10K`, `1.5M` (oder `1,5M`), `2G`; ein Zeitraum, beide Tage eingeschlossen. |
| In Archiven | Sucht auch in zip, tar, tar.gz / .bz2 / .xz / .zst, einzelnen .gz / .bz2 / .xz / .zst-Dateien und darin verschachtelten Archiven (3 Ebenen); in 7z und rar nach Member-Namen. Ein Treffer heißt `archive.zip!/ordner/datei.txt`. Begrenzt: 10 000 Member und 1 GiB entpackt pro Archiv, 64 MiB pro verschachteltem Archiv, das 100:1-Zip-Bomb-Verhältnis des Entpackens für Einträge ab 64 MiB (kleinere werden nicht nach dem Verhältnis geprüft, ein ZIP eines Disk-Images voller Nullen lässt sich also entpacken); ein entferntes Archiv wird zuerst (höchstens 256 MiB) in eine private Temp-Datei kopiert. |
| Tag | Nur Dateien mit dem gewählten Tag (Rechtsklick → *Tags*); ein getaggtes Archiv gilt für seine Member. Ein Smart Folder behält den Tag. Offline-Index-Treffer werden ebenso gefiltert. |
| *Versteckte Dateien*, *.git, node_modules und Caches überspringen*, Tiefe | Was der Durchlauf einschließt. Symlink-Ordnern wird nie gefolgt. |
| Suchen in | Der Ordner jedes offenen Panes (der aktive angehakt), *Ordner hinzufügen…* und *Auch den Offline-Index durchsuchen* (Namen, Größen, Daten; kein Inhalt). |

Treffer erscheinen, während die Suche läuft; *Stopp* oder Schließen des
Fensters bricht sie ab. Die Spalten sortieren; Doppelklick oder `Eingabe`
zeigt die Datei markiert in einem Pane (ein Archiv-Member öffnet die
Archiv-Ansicht), das Kontextmenü hat *Öffnen*, *Im Pane zeigen*, *Pfad kopieren*
und *An den Agenten senden*. Würden der Filter des Panes oder die Einstellung für
versteckte Dateien den gezeigten Eintrag verbergen, leert *Im Pane zeigen* den
Filter oder blendet versteckte Einträge in diesem Ordner ein (bis das
Pane in einen anderen wechselt), und die Statuszeile sagt es.

In einem lokalen Ordner listet die Suche Dateien mit
[`fd`](https://github.com/sharkdp/fd) und durchsucht ihren Inhalt mit
[`ripgrep`](https://github.com/BurntSushi/ripgrep) (`rg`), wenn sie
installiert sind (im `PATH`, `fdfind` unter Debian / Ubuntu, oder `bin/`
neben einem gefrorenen Build); ohne sie liefert ein eingebauter Walker
dieselben Ergebnisse, nur langsamer. Entfernte Ordner werden über die
Verbindung durchlaufen.

**Als Smart Folder speichern…** legt die Suche bei den Bookmarks ab (Sidebar und
Bookmarks-Menü, mit Lupen-Icon); ein Klick führt sie erneut auf den
Ordnern aus, deren Verbindung offen ist. Gespeichert wird sie in
`bookmarks.json` bei den anderen Bookmarks.

**Suche → Aktiven Ordner indizieren…** trägt Namen, Größen und Daten unterhalb
des Ordners des aktiven Panes in den Offline-Index ein – nur so wird er
gefüllt. *Suche → Im Index suchen…* (`Strg+Umschalt+F`) durchsucht ihn in einem
Fenster, das neben dem Hauptfenster offen bleibt (Strg+Umschalt+F holt es
wieder nach vorn); das Fenster zeigt die Index-Datei.

### Der Offline-Index

- **Was er speichert.** Eine SQLite-Datei mit einer Zeile pro Datei und
  Ordner: die Verbindung, der volle Pfad, Name, Größe, Ordner oder nicht,
  Endung, Änderungszeit und wann indiziert wurde. Kein Dateiinhalt und
  keine Prüfsummen – die liegen im Duplikat-Index (`cas.sqlite`, daneben).
- **Wo.** `$AXROSS_METADATA_DB`; sonst `$XDG_DATA_HOME/axross/metadata.sqlite`,
  wenn `XDG_DATA_HOME` ein absoluter Pfad ist; sonst
  `~/.local/share/axross/metadata.sqlite`. Ein Index am alten Ort bleibt in
  Gebrauch, solange es am neuen keinen gibt – `XDG_DATA_HOME` zu setzen
  verwaist also nichts. `cas.sqlite` folgt denselben Regeln
  (`$AXROSS_CAS_DB`). *Bearbeiten → Einstellungen… → Suche* zeigt beide Pfade.
- **Wie er gefüllt und aktualisiert wird.** *Suche → Aktiven Ordner indizieren…*
  (oder *Aktuelles Pane indizieren…* in *Im Index suchen*) durchläuft den Ordner des
  aktiven Panes rekursiv über seine Verbindung – jedes Backend, versteckte
  Einträge eingeschlossen, höchstens 50 Ebenen und 1 000 000 Einträge pro
  Lauf, in Paketen zu 500 geschrieben, abbrechbar (was indiziert ist,
  bleibt). Browsen indiziert nie. Denselben Ordner erneut zu indizieren
  aktualisiert seine Zeilen und entfernt die Zeilen inzwischen gelöschter
  Dateien – nur nach einem vollständigen Lauf: ein abgebrochener oder einer,
  der an die Grenze der Einträge stieß, entfernt nichts, und Zeilen unter
  einem Ordner, dessen Auflistung scheiterte, bleiben. Das MCP-Tool
  `build_index` fügt nur hinzu; mit `prune` fragt es zusätzlich das Backend
  nach jedem indizierten Pfad unter dem Ordner und entfernt die Zeilen,
  deren Datei fehlt.
- **Wie er durchsucht wird.** Teilstring im Namen (ohne Groß/Klein in
  jeder Schrift: „ärger“ findet `Ärger.txt`, „strasse“ findet `Straße.pdf` –
  auch im MCP-Werkzeug `search_index`), Endung, Größen- und Zeitraum, eine
  Verbindung. Endung, Größe und Datum nutzen SQLite-Indizes; ein
  Namens-Teilstring (`LIKE '%…%'`) kann keinen nutzen und liest jede Zeile.
  Die Suche läuft im Hintergrund, das Fenster listet die ersten 5000
  Treffer (und sagt, wenn es mehr gibt).
- **Wie schnell – gemessen** auf dem Entwicklungsrechner mit `/usr`
  (290 872 Einträge, lokale Platte, Rechner unter anderer Last): erster Lauf
  125 s (etwa 2 300 Einträge/s), zweiter Lauf über denselben Baum 53 s,
  Index-Datei 98 MiB; eine Namenssuche 0,4–1,2 s (jede Zeile wird gelesen;
  viele Treffer dauern länger), eine Endungssuche 37 ms. Gut für „wo war
  diese Datei“ über Verbindungen, die gerade offline sind; keine
  Inhaltssuche (das ist *Dateien finden → Enthält*, live).

### Dateien finden und sift

sift (das optionale Extra `sift`) ist ein Datei-*Analysierer*, keine
Suchmaschine: es baut keinen Index und hat keine Suche – seine
Kommandozeile und API fassen Dateien zusammen, und sein einziger Speicher
ist ein Cache dieser Zusammenfassungen, nach dem Inhalts-Hash der Datei.
Ordner durchsuchen, nach Art und in Archiven, ist axross' eigenes Dateien
finden (`core.file_search`, `core.file_categories`, `core.archive`).

- **Wofür Dateien finden sift nutzt.** Mit installiertem Extra fragt der Filter
  *Typen* `sift.detect` nach lokalen Dateien, deren Name nichts sagt (keine
  Endung, die eine Vorlage beansprucht), und ordnet die erkannte Art –
  Bild, PDF, DOCX, Archiv, SQLite, E-Mail, Quellcode, … – einer Vorlage zu.
  Entfernte Dateien und Archiv-Member werden nur nach Name und Ordner
  eingeordnet. Es gibt keinen Schalter: Dateien finden nutzt sift, wenn es da ist.
- **In Archiven.** sift listet die Member eines Archivs in seiner
  Zusammenfassung (das Analysis-Dock), durchsucht sie aber nicht. *Dateien
  finden → In Archiven* tut es: zip, tar.*, Einzeldatei-Kompressoren und
  darin verschachtelte Archive (3 Ebenen), 7z und rar nach Member-Namen.
- **Wo sifts Optionen und Funktionen sind.** *Ansicht → Panels → Analyse (sift)*
  (`Strg+Umschalt+I`; Rechtsklick → *Mit sift analysieren*) erklärt die gewählte
  Datei: ohne Modell automatisch, mit dem aktiven LLM-Profil über *Mit LLM analysieren*. Der Knopf *LLM…* des Docks öffnet *Bearbeiten → Einstellungen… → LLM-
  Profile*, wo die Modell-Server eingestellt werden; *Bearbeiten → Einstellungen… →
  Analyse (sift)* hält sifts eigene Optionen (automatische Analyse,
  Lese-Limit, Zeitbudget, Vision, Kontext, Tags, Kategorien, den Cache) und
  das Profil, das die Analyse nutzt. *Hilfe → Funktionen…* zeigt, ob das Extra
  sift installiert ist, und bietet die Installation an
  (`pip install axross[sift]`; ein gefrorener Build bietet stattdessen den
  axross-full-Download an). *Dateien in diesem Ordner identifizieren…* zeigt sifts
  Art lokaler Dateien als eigene Spalte.

## Pfadleiste

- **Auto-Refresh ◉** abonniert das Pane auf `core.watch`; debounced
  Refresh bei Backend-Änderungen.
- **Live-Filter** in der Pfadleiste filtert die Liste in Echtzeit.
  **Strg+F** springt ins Filterfeld; **Esc** dort löscht den Filter und
  kehrt zur Liste zurück. Esc in der Liste stoppt zuerst einen laufenden
  Ladevorgang, löscht dann einen aktiven Filter, dann die Auswahl, dann ein
  wartendes Ausschneiden dieses Panes.
- **Strg+L** springt ins Pfadfeld – auch aus dem Filterfeld heraus, und
  Strg+F von dort zurück ins Filterfeld; **Esc** im Pfadfeld verwirft das
  Getippte, zeigt wieder den aktuellen Ordner und kehrt zur Liste zurück.
  In einem lokalen Pane ist `~` der Home-Ordner, und ein relativer Pfad
  liegt unter dem gezeigten Ordner; lässt sich ein Ordner nicht öffnen,
  zeigt die Leiste wieder den gezeigten Ordner (ein getippter Pfad bleibt,
  solange die Leiste den Fokus hat). Ein Pfad mit einer Bidi-Steuerung oder
  einem unsichtbaren Zeichen bleibt in der Leiste, wie er ist, mit einer
  orangen Fahne am Ende; ihr Tooltip nennt den Pfad, wie die Liste ihn
  zeigt (ein solches Zeichen als �).
- **Bookmarks** als linkes Dock; F8 setzt Bookmark, F12 toggelt das
  Dock. Ordner, die aus einem Pane ins Dock gezogen werden (freie
  Fläche, Gruppe oder zwischen zwei Einträge), werden dort zu Bookmarks,
  Remote-Ordner mit ihrem Connection-Profile. Dateien und Ordner, die
  *auf* ein Bookmark fallen, werden in dessen Ordner verschoben (Strg
  kopiert), mit derselben Prüfung auf vorhandene Namen wie F5 / F6;
  ein fehlender Ordner oder ein Remote, das nicht antwortet, wird
  gemeldet und nichts eingereiht, ein Remote-Bookmark ohne offene
  Connection verbindet zuerst und überträgt dann. Bookmark-Gruppen lassen
  sich bis zu 16 Ebenen tief verschachteln; eine tiefere Gruppe wird
  abgelehnt. Ein Bookmark, das ein neueres axross mit einer Art angelegt
  hat, die diese Version nicht kennt, öffnet sich als Ordner und wird
  gespeichert, wie es ist – mit jedem Feld, das diese Version nicht kennt.
  Einträge, die sich nicht lesen lassen, werden vor dem nächsten Speichern
  in `bookmarks.json.unreadable-<Zeit>-<ID>` aufbewahrt.
- **Dokument-Bookmarks** merken sich eine Datei (`.txt`, `.md`, `.pdf`,
  Office-Dokumente, E-Books – jede normale Datei). Lege sie an mit
  *Dokument als Bookmark anlegen* im Rechtsklickmenü einer Datei (unter
  *Weitere ▸*, auch für mehrere ausgewählte Dateien), mit *Bookmarks →
  Ausgewählte Dateien als Bookmarks anlegen* (Strg+Umschalt+O) für die im
  aktiven Pane ausgewählten Dateien, durch Ziehen von Dateien
  in die Sidebar (freie Fläche, eine Gruppe oder den Abschnitt
  **Dokumente**), mit dem Eintrag *Dokument als Bookmark anlegen* im Editor
  (in seinem Datei-Menü) und im Markdown-Viewer (im Menü *Ansicht* des
  Viewers) oder dem Knopf im Media-Viewer (PDF). Dieselbe Datei wird nicht
  doppelt angelegt.
  Sie stehen unter **Dokumente** in der Sidebar, in *Bookmarks verwalten* und
  im Menü Bookmarks. Ein Klick öffnet die Datei im selben Viewer wie ein
  Doppelklick – ausgeführt wird sie nie. Das Rechtsklickmenü hat *Öffnen*,
  *Datei bearbeiten*, *Im Ordner zeigen*, *Pfad kopieren*, *Umbenennen…*,
  *Bookmark-Eigenschaften…* (Icon, Farbe, Gruppe) und *Bookmark löschen* –
  das entfernt nur den Bookmark, nie die Datei. Ein Dokument auf einem
  Server verbindet zuerst über sein Profil (ohne gespeicherte Verbindung wird
  kein Bookmark angelegt); kein Passwort und kein Pfad einer temporären Kopie
  wird gespeichert. Fehlt die Datei oder wurde sie
  verschoben, meldet das Öffnen es mit *Ordner zeigen*, *Datei neu wählen…*
  und *Bookmark löschen* – zum Zeichnen der Liste wird keine Datei angefasst.
  Ein PDF öffnet auf der ersten Seite. Ältere axross-Versionen behalten
  Dokument-Bookmarks unverändert; ein Klick meldet dort, dass der Pfad kein
  Ordner ist.
- **Terminal-Bookmarks** öffnen eine Shell statt eines Ordners: eine
  lokale Shell, eine auf einem SSH- (SFTP/SCP), Telnet-, rsh- (rlogin),
  ADB- oder WinRM-Profil oder eine auf einem bloßen Host – *SSH-Host (ohne Profil)*: Host oder IP-Adresse, Port (22),
  User, optional eine Key-Datei –, optional mit Arbeitsverzeichnis, in
  das gewechselt wird. Angelegt über den ☆-Button eines Terminal-Panes
  (*Bookmark für dieses Terminal*) oder *Neues Terminal-Bookmark…* im
  Rechtsklickmenü der Sidebar; ein Klick öffnet ein Terminal-Pane neben
  dem aktiven Pane. Ein Bookmark enthält nie ein Credential: ein
  Profile-Bookmark nennt das Profile; ein Host-Bookmark verbindet wie
  die Schnellverbindung – im Hintergrund, fragt bei unbekanntem Host-Key, ob er
  vertraut werden soll (known_hosts, nie stillschweigend), nimmt die
  Key-Datei oder einen laufenden ssh-agent, fragt das Passwort, wenn das
  nicht reicht, und die Passphrase eines verschlüsselten Keys; nichts
  Eingetippte wird gespeichert, der Proxy aus *Einstellungen → Netzwerk & Proxy*
  gilt. Ein fehlendes Profile, eines ohne Shell oder ein Host, der kein
  Hostname ist, wird gemeldet, und nichts öffnet sich. Die Shell eines
  Host-Bookmarks gehört nicht zum gespeicherten Layout. Terminal-Bookmarks
  stehen getrennt von den Ordnern unter **Shells** in der Sidebar und im
  Bookmarks-Menü (mit ihren Gruppen); ein aus einer Shell angelegtes
  Bookmark behält ihren Shell-Verlauf und – wenn angehakt – Schrift, Größe
  und Farbschema. Gespeichert wird in derselben Datei wie bisher: Eine
  ältere Bookmark-Datei zeigt ihre Shells dort, wie sie ist.

## Editoren und Viewer

Jeder Viewer, Editor, Dialog und jedes Zusatzfenster hat seine eigene
Titelleiste: Symbol und Name, dann `_` (in die Dock-Leiste legen), den
Maximize-Button und [x]. Der Fenstermanager zeichnet keine eigene (das
Fenster ist rahmenlos): Ziehen an der Titelleiste verschiebt das Fenster,
ein Doppelklick maximiert oder stellt es wieder her, die schmalen Ränder
ändern die Größe. *Einstellungen → Darstellung → Eigene Titelleisten von axross*
schaltet zurück auf Titelleiste und Knöpfe des Fenstermanagers, für offene
Fenster sofort. [x] schließt das Fenster, der Button links daneben maximiert ihn über den ganzen
Bildschirm und stellt die vorherige Größe wieder her. `Strg+M` tut
dasselbe, ebenso der Maximize-Button der Titelleiste. Im Dialog
verschiebt ein Ziehen mit der linken Maustaste auf dem Rest dieser
oberen Zeile den Dialog, auf der Titelleiste eines floating Panels das
Panel – auch wo der Window Manager keine Titelleiste zeichnet
(spectrwm, andere Tiling-Setups) oder das Fenster maximiert hält
(spectrwm-Layout `fullscreen`), und unter Wayland: axross lässt es dann
vom Window Manager verschieben. Ein Doppelklick auf die Titelleiste
eines floating Panels dockt es wieder an.

Was ein Doppelklick (oder `Eingabe`, *Öffnen*) öffnet, hängt allein von der
Datei ab, nie davon, wo sie liegt: Markdown im Markdown-Viewer, ein Bild
im Bildbetrachter, ein PDF oder ein Video im Medien-Viewer, eine
Audiodatei im Mediaplayer, eine Schrift in der Schriftvorschau, ein
Archiv (ZIP, tar) in der Archivansicht, eine SQLite-Datenbank (an ihren
ersten Bytes erkannt) im SQLite-Browser, ein Office-Dokument oder ein
HEIC-Bild in der Anwendung des Desktops (axross hat dafür keinen eigenen
Viewer; *Öffnen mit ▸ Archiv-Preview* listet eine .docx trotzdem),
andere Binärdateien im Hex-Editor, Text (auch HTML; *Öffnen mit ▸
Gerendert öffnen (sicher)* zeichnet es, ohne etwas zu laden, das es nennt) im
Editor; eine Datei, deren Name nichts sagt, wird an ihren ersten Bytes
erkannt (ein PNG ohne Endung öffnet als Bild), ein bekannter Textname ist
Text. F3 öffnet dasselbe, die Editoren schreibgeschützt. Auf einem Server,
einem Telefon oder im RAM-Workspace bekommen der Bildbetrachter, die
Archivansicht, die Schriftvorschau, ein Video und die Anwendung des
Desktops eine private Kopie (nur du kannst sie lesen, im Spool-Ordner von
axross), geholt mit einem Fortschrittsfenster und Abbrechen; über 64 MB
erst nach einer Rückfrage. Die Kopie der System-Anwendung ist
schreibgeschützt: Was jenes Programm speichert, wird nicht auf den Server
zurückgeschrieben (kopiere die Datei in ein lokales Pane, um sie dort zu
bearbeiten). Text- und Hex-Editor und der SQLite-Browser schreiben selbst
zurück, nachdem sie geprüft haben, ob sich die Datei inzwischen geändert
hat. Die Kopie geht, wenn das Bild dekodiert ist, wenn die Archivansicht
schließt oder ein anderes Archiv zeigt, und spätestens, wenn axross
endet. Eine entfernte Datei, die in ein anderes Programm gezogen wird,
kommt als solche Kopie an: Das erste Ziehen holt sie im Hintergrund, das
nächste übergibt sie. Ein Sicherheitsmodus ohne Vorschauen öffnet Bilder,
PDFs, Videos und Datenbanken in den Editoren, überall gleich.

- **Texteditor** (built-in) – jede zum Bearbeiten geöffnete Datei ist
  ein Tab eines Editor-Fensters (F4 oder *Öffnen mit ▸ Als Text öffnen* im Pane, lokal oder
  remote): Syntax-Highlighting (Pygments; die Sprache nach Name oder
  `#!`-Zeile, in der Statusleiste änderbar), Zeilennummern, Suchen und
  Ersetzen mit Regex, Case und ganzem Wort (Strg+F / Strg+H, F3), Gehe
  zu Zeile (Strg+G), Umbruch, Zoom, Zeilenenden (LF / CRLF / CR) und
  Encoding (UTF-8, UTF-8 BOM, Latin-1, UTF-16) unter *Format*, Save /
  Save All. *Datei → Neu* (Strg+N) öffnet einen Tab ohne Datei, *Öffnen…*
  (Strg+O) lokale Dateien (Remote-Dateien öffnet ihr Pane), *Save As…*
  (Strg+Umschalt+S) schreibt einen lokalen Tab in eine lokale Datei und
  einen Remote-Tab in einen Pfad auf seinem Backend und fragt, bevor er
  eine Datei ersetzt; Save All ist Strg+L. Eingabe übernimmt die
  Einrückung der Zeile, nach `:` (Python, YAML) oder `{`
  (Klammer-Sprachen) eine Ebene mehr. *Tools → Text-Editor* öffnet das
  Fenster ohne Datei. Das Highlighting läuft in einem eigenen Prozess:
  Eine Datei, die sich nicht innerhalb von 60 Sekunden einfärben lässt,
  bleibt reiner Text, bis eine andere Sprache oder Datei gewählt wird,
  und das Fenster wartet nie länger als eine Sekunde darauf. Ein Save behält das Zeilenende jeder unberührten Zeile, ein
  BOM und geschützte Leerzeichen, schreibt atomar und fragt nach, wenn
  die Datei seit dem Öffnen geändert wurde; das Pane mit dem Ordner
  wird aktualisiert. Schließen mit ungespeicherten Änderungen fragt Save
  / Discard / Cancel; der letzte geschlossene Tab schließt das Fenster,
  rechts in der Menüleiste sitzen Maximize und [x]. Im Menü *Datei*
  schließt *Fenster schließen* (Strg+Umschalt+W) das Fenster, *Beenden*
  (Strg+Q) beendet axross wie das Beenden des Hauptfensters – erst wird
  nach laufenden Übertragungen und ungespeicherten Tabs gefragt, Cancel
  behält alles; in axross-markdown schließt es alle Fenster des
  Programms. Geöffnet werden Dateien bis zum Open-Size-Limit
  (32 MB vorgegeben, *Bearbeiten → Einstellungen… → Dateien & Panes*).
  Eine Zeile über 200 000 Zeichen öffnet umgebrochen; über 1 000 000
  öffnet die Datei außerdem schreibgeschützt, mit Hinweis und *Trotzdem
  bearbeiten*. Eine Zeile ohne Stelle zum Umbrechen wird irgendwo
  umgebrochen; ohne Hauptfenster geöffnet, wird die Datei im Hintergrund
  gelesen („Wird geladen…“).
- **Hex-Editor** – nützlich für Triage auf Remote-Dateien.
- **SQLite-Browser** – ein Doppelklick oder Eingabe auf eine SQLite-Datenbank
  öffnet sie in einem eigenen Fenster: links ihre Tabellen, Ansichten,
  Indizes und Trigger, rechts die Zeilen der gewählten. Eine Datenbank wird
  an ihren ersten 16 Bytes erkannt, nicht am Namen: Eine Datei namens `.db`,
  die keine ist, öffnet weiterhin der Hex-Viewer, und *Öffnen mit ▸ Als
  SQLite-Datenbank öffnen* (auch *Pane → Als SQLite-Datenbank öffnen*)
  öffnet jede Datei. F3 öffnet sie schreibgeschützt (in einem eigenen
  Fenster, wenn sie schon zum Schreiben offen ist).
  - **Lokal und entfernt.** Eine lokale Datei wird an Ort und Stelle
    geöffnet, gelesen und geschrieben. Eine Datei auf jeder anderen
    Verbindung (SFTP, S3, WebDAV, ADB, ein MTP-Telefon, …) wird in eine
    private temporäre Kopie heruntergeladen (über 64 MB mit Rückfrage) und
    in dieser Version nur gelesen: Das Fenster sagt *Entfernte Datenbank:
    in dieser Version nur lesbar* und bietet keinen Schalter – um sie zu
    ändern, kopiere sie in einen lokalen Ordner, bearbeite sie dort und
    kopiere sie zurück. Das Zurückschreiben einer entfernten Datenbank ist
    für eine spätere Version geplant. Ein lokaler Pfad, der der Mount
    eines entfernten Dateisystems ist, wird ebenso behandelt – in eine
    private Kopie geholt und nur gelesen, dort wird nichts geschrieben
    (auch nicht SQLites `-shm`) –, und das Fenster sagt, welcher: der Ordner
    eines MTP-Telefons (axross' eigener oder der `gvfs/mtp:`-Ordner eines
    Desktops), jeder andere GVFS-Mount, ein FUSE-Mount (sshfs, rclone, *Als
    FUSE mounten*), ein Netzwerk-Dateisystem (NFS, SMB/CIFS, 9p, Ceph, …),
    ein mit einem Host oder einer virtuellen Maschine geteilter Ordner
    (vboxsf, virtiofs, drvfs von WSL, …);
    ein FUSE-Dateisystem auf einer lokalen Platte (NTFS, exFAT) ist eine
    lokale Platte. Bis der Pfad geprüft ist, sagt das Fenster *WIRD
    GEÖFFNET…*. (Ein Hochladen, das eine frühere Version nicht
    abschloss, wird einmal gemeldet, mit jeder Datei, die es auf dem Server
    gelassen haben kann, und wie der alte Stand wiederherzustellen ist;
    daran wird nichts automatisch geändert.) Die Kopie wird entfernt, wenn
    das Fenster schließt.
  - **Daten.** Zeilen kommen seitenweise (200; *Einstellungen → Dateien &
    Panes → SQLite-Browser*), beim Scrollen mehr – nie eine ganze Tabelle.
    Ein Klick auf einen Spaltenkopf sortiert, die Zelle über jeder Spalte
    filtert (`abc` enthält, `=abc`, `<>abc`, `<5`, `>=5`, `NULL`, `!NULL`),
    *Gehe zu* (Strg+G) beginnt bei einer rowid – alles erledigt SQLite,
    nichts geschieht im Speicher. Die Zeilenzahl wird im Hintergrund
    gelesen. Eine Zelle zeigt, was gespeichert ist: `NULL` in Grau, ein
    BLOB als seine Größe und ersten Bytes, und die Statuszeile nennt die
    Speicherklasse (SQLite typisiert Werte, nicht Spalten: Ein Text in
    einer INTEGER-Spalte wird als Text gezeigt, und das wird gesagt). Ein
    Doppelklick auf ein BLOB oder einen langen Text öffnet die Zelle: der
    Text zum Bearbeiten, ein Hex-Dump, ein Bild, wo das BLOB eines ist,
    *In Datei speichern…* und *Aus Datei laden…* (ein Text, den der Editor
    verändert zurückgäbe – CRLF-Zeilenenden, ein geschütztes Leerzeichen,
    ein Zeilentrenner –, wird gezeigt, nicht bearbeitet: *Speichern als*
    NULL lässt sich weiter übernehmen, einen anderen Text setzt ein UPDATE
    im SQL-Editor). Eine Änderung im Zellenfenster, die nicht gespeichert
    wird – die Zeile hat sich inzwischen geändert, durch eine eigene frühere
    Änderung, einen Trigger oder ein anderes Programm –, öffnet das Fenster
    wieder mit dem Eingegebenen und dem, was an der Zeile anders ist (wird
    die Zeile nicht mehr gezeigt, kommt der Text in die Zwischenablage). Das
    Kontextmenü wirkt auf die Zeile der Tabelle, auf der es geöffnet wurde,
    oder sagt, dass sie nicht mehr da ist (*Zelle öffnen…*, *Nach diesem
    Wert filtern*, *Nach dieser Spalte sortieren* – Sortieren auch von der
    Tastatur –, *Zeile duplizieren*); *Auf NULL setzen* und *Zeilen
    löschen…* wirken auf die Auswahl – *Zeilen löschen…* höchstens 2.000
    Zeilen auf einmal, *Auf NULL setzen* höchstens 200 Zeilen (2.000
    Zellen), und es sagt, wenn es dort aufhört – und tun nichts, wenn die
    Zeilen neu gelesen wurden, während das Menü offen war. *Auf NULL
    setzen* ist eine Änderung für alle seine Zeilen: Es lässt den INTEGER
    PRIMARY KEY, den Schlüssel einer WITHOUT-ROWID-Tabelle und
    NOT-NULL-Spalten aus (unter dem Raster gesagt), und eine Zeile, die es
    nicht setzen kann, nimmt die ganze Änderung zurück, einmal gesagt.
    *Kopieren* nimmt höchstens 5.000 Zeilen und 8 MB Text (es sagt, wenn
    es dort aufhört); eine große Kopie entsteht im Hintergrund, unter dem
    Raster gesagt, und entfällt, wenn inzwischen anderer Text kopiert,
    eine andere Tabelle gezeigt oder das Fenster geschlossen wird. Bei
    einer Tabelle mit
    mehr als 256 Spalten wählt *Spalten…*, welche angezeigt werden.
  - **Änderungen warten auf Festschreiben.** Eine Zelle an Ort und Stelle
    bearbeiten, *Zeile hinzufügen…* (Einfg), *Duplizieren* (Strg+D: die
    ausgewählten Zeilen, höchstens 200, als eine Änderung; die aktuelle
    Zeile, wenn keine ausgewählt ist), *Löschen…* (Entf), *NULL setzen*
    (Strg+0): Jede Änderung kommt in eine
    ausstehende Transaktion. Die Leiste zeigt, wie viele warten, der Reiter
    *Änderungen* führt sie mit ihren Anweisungen auf, *Letzte zurücknehmen*
    (Strg+Z) nimmt die neueste zurück, *Verwerfen* alle, und *Festschreiben*
    (Strg+S) schreibt sie. Bis dahin sehen andere Programme die Datenbank,
    wie sie war – und können nicht in sie schreiben: Das Fenster hält ihre
    Schreibsperre, solange Änderungen ausstehen (nach einer großen Änderung
    können sie sie womöglich nicht einmal lesen), also schreibe bald fest
    oder verwirf. Eine Zeile wird nur geändert, solange sie noch enthält,
    was gelesen wurde: Hat ein anderes Programm sie inzwischen geändert,
    wird die Änderung abgelehnt und die Zeilen werden neu gelesen; über eine
    Ansicht nur, wenn genau eine Zeile der Ansicht diese Werte hat. Andere
    SQLite-Programme hält SQLites eigene Sperre in Ordnung.
  - **Lass kein anderes Programm eine Datei über eine Datenbank kopieren
    oder verschieben, während sie hier offen ist** – das verlangt SQLite
    selbst (sqlite.org, *How To Corrupt An SQLite Database File*). axross
    lehnt das Festschreiben ab, wenn eine andere Datei an ihre Stelle
    umbenannt oder sie verschoben oder gelöscht wurde (es prüft beim
    Festschreiben, ob es noch dieselbe Datei ist), und bietet *Kopie
    speichern…* und *Verwerfen* an. Ein Überschreiben an Ort und Stelle
    (`cp andere.db app.db`) wird nie erkannt: Ein Festschreiben danach
    schreibt in die andere Datei und kann sie beschädigen. Eine ausstehende
    Änderung liegt bis 256 MB im Speicher, nicht in der Datei; eine
    inzwischen darüber verschobene Datei beschädigt sie nicht. Eine größere
    Änderung wird vor dem Festschreiben zum Teil in die Datei geschrieben,
    wie SQLite es tut, und die Zeile unter der Leiste sagt es: Bis zum
    Festschreiben oder Verwerfen wird dann eine Datei, die ein anderes
    Programm über die Datenbank verschiebt, beim nächsten Öffnen
    beschädigt. Schreibe fest oder verwirf, bevor ein anderes Programm die
    Datei ersetzt. *Aktualisieren* (Strg+R) einer Arbeitskopie holt die
    Datei erneut, sobald nichts aussteht.
    *Datenbank ▸ Kopie speichern…* schreibt die Datenbank, wie das Fenster
    sie zeigt – mit den ausstehenden Änderungen –, jederzeit in eine neue
    Datei (steht nichts aus, als SQLites eigene Seitenkopie, genau): unter
    einem vorläufigen Namen daneben angelegt und an ihren
    Platz umbenannt, nie über eine Datenbank, die ein anderes axross-Fenster
    offen hat, und nie über eine Datei, neben der ein Journal oder Log liegt
    (das nächste Programm spielte es in die Kopie). *Aktualisieren*
    (Strg+R) öffnet die Datei, die jetzt den Namen trägt, sobald nichts
    aussteht. Rollt SQLite die ausstehenden Änderungen von sich aus zurück –
    beim Festschreiben auf eine volle Platte, bei einer Anweisung, der der
    Speicher ausgeht, bei einer angehaltenen schreibenden Anweisung –, sagt
    das Fenster es sofort, und was sie waren, kommt als Skript in den
    SQL-Editor, um es wieder auszuführen, sobald die Ursache weg ist;
    Festschreiben meldet nie Änderungen, die es nicht geschrieben hat.
  - **Sicherungen.** Vor der ersten Änderung einer lokalen Datei wird
    daneben eine Sicherungskopie geschrieben (`name.axross-datum.bak`,
    unter einem vorläufigen Namen geschrieben und umbenannt, wenn sie
    vollständig ist; eine Einstellung); nur die neuesten drei davon bleiben
    (*Sicherungen je Datenbank*, 0 behält alle) – eine eigene `.bak`-Datei
    wird nie angerührt. Lässt sich die Sicherung nicht schreiben (eine
    volle Platte), wird gefragt, ob ohne sie geändert werden soll. Eine Datenbank mit Triggern sagt das zuerst
    – sie laufen, wenn Zeilen geschrieben werden.
  - **Schema.** Spalten, Typen, Schlüssel, Standardwerte, Fremdschlüssel,
    Indizes, Trigger und die `CREATE`-Anweisung; *Tabelle anlegen…*,
    *Tabelle umbenennen…*, *Spalte hinzufügen / umbenennen / löschen…*,
    *Index anlegen…*, *Löschen (DROP)…*. Was SQLite nicht an Ort und Stelle
    ändern kann (eine Spalte, die indiziert oder Teil eines Schlüssels
    ist), wird gesagt; der Browser baut keine Tabellen neu auf.
  - **SQL.** Ein Editor mit Hervorhebung, ein Verlauf je Datenbank, Werte
    für `?` und `:name`, *Abfrageplan erklären*. F5 oder Strg+Eingabe führt
    das Skript aus (oder den markierten Teil), *Stopp* unterbricht es. Ein
    Skript, zu lang für den Editor – über 2.000.000 Zeichen oder 10.000
    Zeilen, eine Zeile über 100.000 Zeichen oder lange Zeilen von über
    300.000 insgesamt, gemessen an dem, was der Editor nach einem Einfügen
    hielte –, wird beiseite geladen: sein Anfang wird gezeigt, Ausführen
    führt alles aus, weitere Einfügungen kommen dazu, und *Geladenes Skript
    verwerfen* gibt den Editor zurück, wie er vorher war (nichts Getipptes
    geht verloren; Schließen fragt, solange so ein Skript nicht ausgeführt
    wurde). Ein Skript aus dem Verlauf ersetzt den Text des Editors als eine
    Bearbeitung, die Strg+Z zurücknimmt. Ein Skript, das die Datenbank ändert, läuft in der ausstehenden Transaktion
    und fragt zuerst, wenn es etwas löscht (DROP), jede Zeile löscht oder
    ändert oder aus mehr als einer Anweisung besteht. `ATTACH`, `VACUUM`,
    Transaktionsanweisungen und die Pragmas, die einen Schutz schwächen,
    werden abgelehnt – auch `journal_mode` `OFF` oder `MEMORY` und
    `synchronous=OFF`: Sie geben das atomare Festschreiben auf, und
    Verwerfen könnte eine halbe Änderung in der Datei lassen. Wird eine schreibende Anweisung angehalten, rollt
    SQLite die ganze ausstehende Transaktion zurück, nicht nur diese
    Anweisung: Warten Änderungen, fragt das Fenster vorher.
  - **Datenbank.** Seitengröße, Kodierung, Journal-Modus, Journal-Dateien,
    der geltende Schutz sowie *Integritätsprüfung*, *Schnellprüfung*,
    *Fremdschlüsselprüfung*. *Datenbank ▸ CSV importieren…* (eine Vorschau
    mit erratenem Trennzeichen, Kodierung und Typen) und *Exportieren…*
    (die angezeigten Zeilen oder das Ergebnis als CSV, JSON oder SQL; die
    ganze Datenbank als SQL-Skript, mit `user_version`, `application_id`
    und ihren FTS- und R*Tree-Tabellen) – nie auf die offene Datenbank
    selbst.
  - **Schreibgeschützt** öffnet eine Datenbank, wenn die Datei nicht
    geschrieben werden kann oder die Einstellung es sagt; das Abzeichen
    zeigt es, und die Schaltfläche daneben schaltet um (gibt es keine, sagt
    die Zeile unter der Leiste, warum). Eine Datenbank eines als Produktion
    markierten Profils oder eine aus einem Archiv wird hier nur gelesen,
    ganz ohne Schalter: Nimm die Markierung vom Profil, oder exportiere eine
    Kopie. Eine leere Datei öffnet schreibgeschützt, als noch keine
    Datenbank: *Schreibbar machen…* macht sie mit der ersten Änderung zu
    einer. Eine Datenbank im WAL-Modus, die nur angesehen wird, öffnet
    schreibgeschützt, wie SQLite sie für jeden Leser öffnet, und die `-wal`
    und `-shm`, die das anlegt, werden beim Schließen wieder entfernt, wenn
    kein anderes Programm sie nutzt; nur wo ihr Ordner keine solche Datei
    nimmt, öffnet sie *unveränderlich* (immutable) und wird neu gelesen,
    sobald ein anderes Programm sie geschrieben hat. Eine Datei schreibt
    immer nur ein Fenster. In einem schmalen
    Fenster kommt, was nicht passt, unter *Mehr* (auch *Zu rowid gehen…*),
    und unter 640 Pixeln klappt die Schema-Liste weg (*Datenbank ▸
    Schema-Liste* oder Strg+F holt sie zurück; von dir weggeklappt, bleibt
    sie weg); in einem niedrigen Fenster rollt der Reiter. Der Zustand der
    Datenbank – Produktion, eine entfernte oder nur lesbare Datei, eine
    Arbeitskopie – bleibt in höchstens zwei Zeilen unter der Leiste,
    *Details…* sagt alles. Escape leert ein Feld mit Text, sonst schließt es
    das Fenster (im SQL-Editor tut es nichts).
  - **Eine Datenbank von woanders gilt als feindlich.** Das SQL in ihren
    Ansichten und Triggern darf keine Funktionen mit Nebenwirkungen
    aufrufen und keine Erweiterungen laden, keine andere Datei lässt sich
    anhängen, jede Anweisung hat ein Stopp, jedes Lesen – eine Seite, eine
    Zählung, ein Export, eine Kopie, eine Zelle –, das mehr als 3 GB von
    SQLites Speicher braucht, wird angehalten (die ausstehenden Änderungen
    bleiben; eine schreibende Anweisung, auch eine TEMP-Tabelle, hält es
    nie an), ein Wert, den eine Ansicht, eine Anweisung des SQL-Editors oder
    eine generierte Spalte
    berechnet oder liest, ist höchstens 256 MB groß – auch ein gespeicherter
    Wert einer Tabelle, durch sie gelesen (lies ihn im Raster der Tabelle
    selbst, das jeden Wert liest, oder mit `length()` oder `substr()`) –, und
    eine TEMP-Tabelle oder -Ansicht
    darf nicht den Namen einer Tabelle der Datei tragen (sie träte an ihre
    Stelle). Eine Zeile entsteht ganz, bevor sie angehalten werden kann:
    Ihr Speicher ist durch 256 MB mal ihre Spalten begrenzt. (SQLites
    `printf()` und `format()` geben für einen längeren Wert NULL, keinen
    Fehler: Ein solcher Wert erscheint als NULL.) Eine Pipe, ein Gerät oder
    ein Ordner mit dem Namen der Datenbank, ihres Journals, ihres WAL oder
    ihres gemeinsamen Speichers wird in Worten abgelehnt – erscheint er,
    während das Fenster offen ist, vor dem nächsten Lesen oder Ändern, das
    für immer darauf warten würde. Eine Datei, deren
    Ansichten, Trigger oder Fremdschlüssel tief genug verkettet sind, um
    SQLite zum Absturz zu bringen, wird nicht geöffnet. Nichts davon läuft
    im Thread des Fensters.
- **Markdown-Viewer** – F3 / Doppelklick auf eine `.md`-, `.markdown`-,
  `.mdown`- oder `.mkd`-Datei, lokal oder remote (F4 bearbeitet sie
  weiterhin): GitHubs Markdown (Tabellen, Aufgabenlisten, Durchstreichen,
  Autolinks, Fußnoten) mit den Überschriften als Gliederung daneben, die
  der Lesestelle folgt, hervorgehobenem Code, Zoom (Strg +/-/0), Suche
  (Strg+F markiert jeden Treffer und sagt, der wievielte von wie vielen;
  Eingabe oder F3 der nächste, Umschalt+Eingabe oder Umschalt+F3 der
  vorige), Neu laden (F5) und Bearbeiten (F4). Strg+Mausrad, Strg++ (oder
  Strg+=) und Strg+- zoomen den Text zwischen 25 % und 400 %; der Knopf
  zeigt die Stufe, und ein Klick darauf (oder Strg+0) stellt die
  Originalgröße wieder her. Eine lokale Datei wird neu
  gezeigt, wenn sie sich auf der Platte ändert; die Lesestelle bleibt.
  *Export* speichert die Seite als HTML (ihre Bilder darin, nichts, was
  sie anderswo laden könnte) oder PDF oder druckt sie (Strg+P) – die ganze
  Seite, mit Fortschritt und *Abbrechen*, während das Fenster bedienbar
  bleibt. Im PDF (und auf Papier) wird ein Kasten, der über einen
  Seitenumbruch geht (eine Hinweisbox, ein Codeblock), auf beiden Seiten
  zwischen den Seitenrändern gezeichnet. Eine lange Datei zeigt ihren
  Anfang sofort und wird während des Lesens in Teilen aufgebaut
  („Rendering… 40 %“). Ein langer Text mit Inline-Fußnoten (`^[...]`)
  erscheint wie andere lange Texte Teil für Teil – es sei denn, eine
  Fußnote geht über ein Zeilenende oder enthält Code. Ein Sprung geht direkt an seine Stelle – den
  Rollbalken loslassen, Suche (ab oben im sichtbaren Teil; ihre Zahl lautet
  „12+“, bis die Seite vollständig ist), ein Link auf eine Überschrift,
  Strg+Ende, Neu laden –, und die Teile dazwischen erscheinen, wenn man
  dorthin scrollt, ohne dass sich das Gelesene verschiebt. Alles markieren,
  Export und Drucken nehmen die ganze Seite. Ein Treffer oder ein
  `#…`-Link in einem zugeklappten `<details>` klappt es auf; die Suche
  zählt und erreicht solche Treffer in Seitenreihenfolge. Eine Tabelle,
  die zu breit für den Text ist, wächst darüber hinaus, und die Seite
  scrollt seitwärts, statt ihre Wörter zu brechen. Neu laden
  (auch wenn sich die Datei ändert), Auf- und Zuklappen, Zoom und eine
  andere Fenstergröße behalten die Lesestelle, und Neu laden zeigt die alte
  Seite, bis die neue da ist; die Suche geht in Seitenreihenfolge und
  beginnt am Ende wieder vorn; Alles markieren und Kopieren wirken sofort, auch auf einer langen Seite,
  und kopieren genau, was die Seite zeigt (Formeln als ihr TeX: `$$…$$` auf
  eigener Zeile, `$…$` im Text, ein Listenpunkt mit seiner Nummer oder seinem Aufzählungszeichen, eine
  Tabellenzeile mit ihren Zellen durch Tabs getrennt –
  Ziehen und die Auswahl-Zwischenablage liefern dasselbe); die
  Gliederung listet von Anfang an jede Überschrift. Unter 700 px blendet sich die
  Gliederung aus (*Gliederung* holt sie zurück); das Fenster geht bis 440 px. Ein
  Rechtsklick auf eine Überschrift der Gliederung bietet *Link zur
  Überschrift kopieren*, auf einen Codeblock *Codeblock kopieren*.
  Links öffnen im selben Fenster – eine andere Markdown-Datei an der
  Überschrift, die ihr `#…` nennt, das README eines Ordners, eine
  Textdatei als Text, ein Bild in seiner eigenen Größe –, Zurück / Vor
  (Alt+Links / Alt+Rechts, die Maustasten) gehen durch sie. Ein Link
  oberhalb des Ordners der Datei öffnet sich erst nach einer Frage (Nein
  ist voreingestellt), eine geheime Datei nie. Ein Web-Link
  öffnet sich im Browser (ein `mailto:`-Link im Mailprogramm) erst nach
  einer Frage, die seine echte Adresse
  zeigt (im Sicherheitsmodus `paranoid` gar nicht) – ein Doppelgänger-Host
  (kyrillische, gemischte oder lateinisch aussehende Ersatzbuchstaben) erscheint und verlinkt als
  Punycode (`xn--…`), auch als Text eines `www.…`- oder E-Mail-Links und in der
  Mail-Frage; alles andere
  (`file:`, ein absoluter Pfad, eine geheime Datei) wird in der
  Statuszeile genannt, nicht geöffnet.
  Was die Datei enthält, wird gezeigt, nie ausgeführt: von rohem HTML
  bleibt nur eine kurze Liste harmloser Tags (`<p align>`, `<img>`,
  `<br>`, `<details>`/`<summary>` (zugeklappt, außer mit `open`; ein Klick auf
  die Zusammenfassung klappt auf oder zu), `<kbd>`, `<sub>`/`<sup>` und
  ähnliche; Skripte, Styles und Frames fallen samt Inhalt weg, andere Tags
  fallen weg und ihr Text bleibt), nichts wird aus dem Netz geladen (ein
  entferntes Bild oder Badge ist ein kleines „▣ Alt-Text“-Feld (im Terminal „🖼 Alt-Text“), seine
  Adresse im Tooltip; ein als `data:` eingebettetes Bild wird gezeigt), Bilder werden nur
  aus dem Ordner der Datei und den Ordnern darunter gelesen (kein
  Elternordner, kein absoluter Pfad, kein `file:`), nur reguläre Dateien,
  nie eine geheime Datei, höchstens 8 MiB und 40 Millionen Pixel je Bild
  und 200 pro Datei. Im Editor zeigt der Eintrag *Markdown-Preview* seines
  Menüs *Ansicht* (Strg+Umschalt+M) den Text daneben dargestellt und folgt
  dem Tippen (nach einer Pause): die Vorschau des Editors hält die Zeile,
  in der du tippst, sichtbar, auch in langen Texten und in Texten ohne
  Überschriften.
  Mit markdown-it-py (axross-markdown bringt es mit) zeigt der Viewer den
  vollen Umfang – Fußnoten (nummeriert wie auf GitHub: ein Verweis auf eine
  Fußnote, die es nicht gibt, bleibt wie geschrieben, jede Stelle hat ihren
  eigenen Rücksprung), Definitionslisten, Front Matter (einfaches `key: value` als
  Tabelle wie auf GitHub, anderes YAML in einem beschrifteten Kasten),
  ausgerichtete
  Tabellen, GitHubs Hinweisboxen (`> [!NOTE]` …), Mathematik im Satz
  wie KaTeX (`$x^2$`: kursive Variablen, aufrechte Funktionsnamen, große Summen
  und Integrale mit ihren Grenzen, gestapelte Brüche und Binomialkoeffizienten,
  mitwachsende Klammern, Matrizen und Fallunterscheidungen als Raster,
  `\tag`-Nummern rechts; ohne installierte Mathe-Schrift eine Serifenschrift,
  und eine zu tief verschachtelte oder zu lange Formel steht als Text in ihrer
  Zeile), Emoji-Kürzel (`:tada:`), nackte `https://…`-, `www.…`- und
  E-Mail-Adressen als Links, Code in GitHubs Farben – für helle und dunkle
  Themes; ohne es nimmt er Qts eigenes Markdown, mit demselben erlaubten
  HTML, Hinweisboxen, Emoji, Referenz-Links und Mathematik (auch in Codeblöcken der Sprache `math`),
  aber `<details>` immer aufgeklappt. Riesige Blöcke (ein Log mit 100 000 Zeilen in einem
  Codeblock, Tausende Formeln) frieren das Fenster nie ein, auch in einem Listenpunkt,
  Zitat, einer Hinweisbox, Definition oder Fußnote und bei HTML-Tabellen und -Listen:
  ein solcher Block bleibt, wo er steht, und wird beim Scrollen in Stücken gesetzt. Eine
  Überschrift, Tabellenzeile oder ein Begriff mit mehr als 100 Formeln zeigt den Rest als
  TeX, mit einem Hinweis. Ist der Text einer Überschrift oder einer Tabellenzelle länger
  als 2000 Zeichen, wird er im Fenster mit „…“ gekürzt (der Hinweis sagt das); der
  Editor zeigt die ganze Zeile. Eine Fußnote, die oft zitiert wird, zeigt ihre ersten
  20 Rücksprünge, gefolgt von „und N weitere“. Code über 500 Zeilen oder 40 000 Zeichen steht auf seinem
  grauen Grund ohne Rahmen. Codeblöcke werden in einem eigenen Prozess
  eingefärbt; einer, der länger als 5 Sekunden braucht, erscheint ohne
  Farben. Listen, die tiefer als 16 Ebenen, und Zitate, die tiefer als 8
  verschachtelt sind, erscheinen in jeder Ansicht flacher, mit einem Hinweis. Ein langes
  Kopieren läuft in Stücken ("Wird kopiert… 40 %"); ein Neuladen währenddessen bricht es ab
  und sagt das. Anker `<a id>` / `<a name>` dürfen Ziffern
  und Punkte enthalten (`#26.8.0`), Fußnoten-Bezeichner passen ohne Rücksicht auf Groß-
  und Kleinschreibung, und GitHubs `` $`…`$ `` ist ebenfalls eine Formel, ebenso `$$ … $$`
  mit Leerzeichen innen. `$$…$$` auf eigenen Zeilen ist eine abgesetzte Formel, auch
  direkt nach einer Textzeile oder der `[!NOTE]`-Zeile einer Hinweisbox, wie auf
  GitHub. Die Mathematik kennt die gängigen Symbole von KaTeX, Argumente aus
  einem Zeichen (`\frac12`, `\sqrt5`), `\choose`, `\bigcup`, `\lbrace`, `\ket`, `\mathscr`,
  `\operatorname*` und verschachtelte Indizes; `\cfrac`, `\overset`,
  `\underset` und `\stackrel` werden nur in abgesetzten Formeln gestapelt (im Text und im
  Terminal stehen sie daneben), und ein unbekannter Befehl erscheint, wie er geschrieben
  ist. Eine Datei, die nicht UTF-8 ist, wird als Windows-1252 / Latin-1
  gelesen. Einen Text, den der Parser nicht lesen kann (oder der zu lange
  dauert), zeigt der Viewer, wie er geschrieben ist, mit einem Hinweis auf
  den Grund – nie eine leere Seite oder ein Hänger. Bei einer Datei, die
  sich nicht lesen lässt, steht der Grund in der Seite. Eine Formel, die mehr
  als 64 Gruppen tief verschachtelt ist, erscheint als ihr TeX mit dem
  Hinweis „(nested more than 64 deep: shown as written)“. Ein Bild, dessen
  Adresse nicht erlaubt ist (`file:` oder eine `data:`-Adresse, die kein
  Bild ist), ist ein Kasten, der sie nennt; von einer Datei, die kein Text
  ist, sagt der Viewer das, und ein Emoji-Kürzel, das keine installierte
  Schrift zeichnen kann, bleibt wie geschrieben; HTML-Export behält
  relative Links wie `notes.md`. Im Terminal zeigt
  `axross-mdcat DATEI.md` (axross-markdown) dasselbe in Farbe, mit Links
  und Bildern, wo das Terminal sie zeigen kann; `--watch` zeigt die Datei
  neu, wenn sie sich ändert (gibt es sie nicht, sagt es das und wartet, bis
  sie erscheint), `--toc` listet ihre Überschriften; eine lange Datei wird geschrieben,
  während sie entsteht; eine nummerierte Liste von Aufgaben behält ihre
  Nummern (`1. ☐ a`). Das eigenständige `axross-markdown [DATEI…]` öffnet den Viewer;
  `--term` (die Terminal-Ausgabe, mit den Optionen von mdcat), `--html DATEI|-` (eine
  HTML-Seite), `--help` und `--version` starten kein Qt, und eine unbekannte Option ist ein Fehler.
  Unter Windows öffnet `axross-markdown.exe` kein Konsolenfenster; die
  Terminal-Ansicht ist `axross-mdcat.exe` (oder `axross-markdown --term`
  aus einer Konsole), und ihre Ausgabe in eine Pipe oder eine Datei ist
  UTF-8.
  Fehlt eine Systembibliothek, die das Fenster braucht (libEGL auf einem
  minimalen Linux), nennt es die Bibliothek und das Paket, das sie
  liefert, und verweist auf `--term` / `--html`. Mit *Ansicht → Theme*
  (Alt+A) färbst du im Betrachter die Seite – Grund, Text, Überschriften,
  Links, Code, Zitate, Tabellen, Hinweise und Formeln – in einem von zwölf
  Themes: Hell, Dunkel, Sepia, Solar hell, Solar dunkel, Arktis, Retro,
  Nachtviolett, Schiefer, Papier, Hoher Kontrast hell und Hoher Kontrast
  dunkel. Jedes hält Fließtext und Links auf WCAG-AA-Kontrast, die beiden
  mit hohem Kontrast auf AAA. *Automatisch (wie axross)* ist die
  Voreinstellung und folgt dem Theme von axross, hell oder dunkel. Deine
  Wahl gilt für jeden offenen Betrachter und die Vorschau im Editor, und
  axross merkt sie sich in seinen Einstellungen. Ein Wechsel ist eine
  einzige Änderung ohne Aufblitzen: Die Seite behält ihre alten Farben,
  bis sie in den neuen fertig gesetzt ist. Das eigenständige
  axross-markdown hat dasselbe Menü und speichert deine Wahl in
  `~/.config/axross-markdown/settings.json`. Es gibt ein einziges Theme
  für Seite und Fenster (Automatisch folgt dem hellen oder dunklen Schema
  des Desktops); ein altes eigenes Fenster-Theme wird ignoriert. Seine Programme aus
  einer Datei aktualisieren sich aus signierten Releases (im Menü Hilfe
  unter *Updates*: aus, melden oder automatisch installieren; `--check-update`,
  `--update`). Mit `axross-mdcat --theme NAME` nutzt du dieselben Themes
  im Terminal, und `--list-themes` listet sie auf.
  Im Terminal erscheint ein Link über 2083 Zeichen als sein Text, eine
  Tabelle mit mehr als 500 Zeilen wird beim Schreiben gezeichnet, und eine
  mit mehr als 64 Spalten steht wie geschrieben da (das Ende der Ausgabe
  sagt es). axross-mdcat hört auf, sobald das Programm, in das es
  schreibt, beendet ist (`… | head`); kann es seine Ausgabe nicht
  schreiben (eine volle Platte), sagt es das und endet mit Status 1. Wie
  das Fenster zeichnet es höchstens 200 Bilder eines Textes; danach sagt
  es, dass der Rest nicht gezeichnet wird.
- **Bild-Viewer** – F3 / Doppelklick, MIME-Allowlist, Größen-
  kappen. Strg+Plus / Strg+Minus (oder `+` / `-`, Strg + Mausrad) zoomen,
  Jedes Bild öffnet eingepasst ins Fenster und bleibt beim Ändern der
  Fenstergröße eingepasst, bis du zoomst; Strg+0 (oder `0`) zeigt 100 %, `F` passt wieder ein.
- **PDF** – F3 / Doppelklick öffnet das PDF allein im Media Viewer
  (braucht QtPdf; ohne QtPdf oder im Security-Mode `paranoid` öffnet
  stattdessen der Hex-Editor, das Log nennt den Grund).
- **Media Viewer** – *Ansicht → Medien ansehen…* oder Rechtsklick → *Medien
  ansehen…* auf den Ordner (*Ausgewählte Medien ansehen…* für ausgewählte
  Dateien und Ordner). Wählbar sind die Typen (Bilder inkl. SVG,
  PDFs, Videos über QtMultimedia), ob Unterordner einbezogen werden
  (Tiefe 1–32; höchstens 5000 Dateien, Symlink-Ordner werden nicht
  verfolgt, unlesbare Ordner übersprungen und gezählt) und der
  Start: **Zuerst die Übersicht** (Thumbnail-Grid mit Filter, Sortierung
  nach Name / Datum / Ordner und Größen-Slider; Eingabe oder
  Doppelklick öffnet), **Diashow starten** oder **Durchklicken**.
  Im Viewer: Links / Rechts / PageUp / PageDown / Space gehen zur
  vorigen / nächsten Datei (Stopp am ersten und letzten Element; auch
  im PDF, und die Slideshow blättert nur in einem allein geöffneten PDF;
  eine gehaltene Pfeiltaste blättert höchstens drei Bilder oder Seiten pro
  Sekunde). **Ein Video** hat unter dem
  Bild eine eigene Leiste (Wiedergabe / Pause, Positionsregler mit
  verstrichener und Gesamtzeit, -60 / -10 / +10 / +60 s, Einzelbild bei Pause,
  Lautstärke und Stumm, Tempo 0,5-2x, Wiederholen, Vollbild) und eigene
  Tasten, daher verlassen Links / Rechts / Leertaste es nicht: Leertaste
  oder K pausiert, Links / Rechts (oder J / L) springen 10 s, mit Umschalt
  60 s, Hoch / Runter ändern die Lautstärke (Umschalt: um 10), M schaltet
  stumm, Pos1 / Ende springen zum Anfang / Ende des Videos, `,` / `.` gehen bei
  Pause ein Einzelbild, `[` / `]` ändern das Tempo, R wiederholt, F oder F11
  ist Vollbild (dort verschwinden die Leisten nach 3 s Ruhe; Esc verlässt
  erst das Vollbild). **Bild auf / Bild ab, Alt+Links / Alt+Rechts und
  Rücktaste (zurück) gehen immer zur vorigen / nächsten Datei**, auch wenn
  ein Regler oder Knopf der Leiste den Fokus hat; ein Klick aufs Bild pausiert,
  ein Doppelklick schaltet Vollbild um. Lautstärke und Stumm bleiben
  erhalten (Einstellungen > Audio, „Medien-Preview“); das nächste Video
  startet dort. Strg+F1 listet die Tasten. Ein PDF wird in einem eigenen Prozess geöffnet und gezeichnet:
  Eine Seite, die länger als 15 Sekunden braucht oder ihn abstürzen lässt,
  zeigt den Grund, und die anderen Seiten werden trotzdem gezeichnet; eine
  Seite, die nicht gezeichnet werden konnte, wird noch einmal versucht, wenn
  du wieder zu ihr blätterst. Auch Bilder werden in einem eigenen Prozess
  dekodiert (ein paar laufen für die nächsten weiter): Ein Bild, das länger
  als 30 Sekunden braucht oder den Decoder abstürzen lässt, zeigt den Grund.
  Der Bild-Viewer und die Miniaturansicht des Panes dekodieren genauso.
  Bevor ein Video spielt, öffnet ffprobe (wenn installiert) es in einem
  eigenen Prozess: Ein Video, dessen Prüfung abstürzt oder nicht in 10
  Sekunden fertig wird, wird nicht abgespielt, und der Grund wird gezeigt. Ein PDF mit
  mehr als einer Seite bekommt eine Seitensteuerung `← n / m →` in der
  Button-Leiste; Hoch / Runter blättern seine Seiten. Home / End, F11 Fullscreen,
  Strg+M Maximize / Restore (das Fenster merkt sich Größe, Position
  und Maximize-Zustand für das nächste Öffnen),
  Mausrad (bei einem PDF Strg + Mausrad), Strg+Plus / Strg+Minus oder `+` / `-`
  Zoom (bei einem eingepassten PDF von der gezeigten Größe aus), Strg+0 100 %, `F` Fit, `1` 100 %, `R` drehen, `S`
  Slideshow (Intervall in Sekunden; die Slideshow läuft im Kreis,
  ein Video spielt bis zum Ende), Esc zurück zur Overview, nochmal
  Esc schließt. **Entf** (Delete) verschiebt die gezeigte Datei (oder
  das ausgewählte Tile) nach einer Rückfrage in den Papierkorb, wo ihre
  Verbindung einen hat (auf einer Freigabe, deren Papierkorb oben liegt,
  sagt sie das, wie das Pane); **Umschalt+Entf** löscht endgültig nach eigener
  Rückfrage (Vorgabe *Nein*); das Bild oder ein Tile
  auf eine Pane ziehen verschiebt es dorthin, mit Strg wird kopiert –
  wie ein Drag aus der Pane, aus der der Viewer kam (in einem
  hineingezoomten Bild pannt der Drag stattdessen). Der
  Bild-Viewer kann beides auch. Funktioniert auf jedem Backend: Remote-Dateien
  werden bis zum *Größenlimit beim Öffnen* in ein privates Temp-Verzeichnis
  kopiert und danach gelöscht; zu große, verschlüsselte oder kaputte
  Dateien zeigen den Grund statt des Inhalts. SVG wird nur ohne
  DOCTYPE/Entities, Skripte und Verweise nach außen gerendert, in
  einem eigenen Prozess, der nach 10 Sekunden beendet wird – auch ein
  SVG, das wie ein Bild heißt (`x.png`); die Miniaturansicht des Panes
  zeichnet SVGs genauso und von einem PDF die erste Seite; ihre
  Vorschaubilder liegen in `~/.cache/axross/thumbnails`, nur für dich
  lesbar, höchstens 20 000 davon (die am längsten nicht benutzten gehen
  zuerst). In einer Markdown-Datei geht ein SVG-Bild durch dieselben
  Prüfungen und denselben Prozess (30 Sekunden für alle SVGs eines
  Dokuments zusammen), und ein „Bild“, das in Wahrheit ein PDF oder
  PostScript ist, wird nicht gezeigt, auch im Terminal nicht. Der
  Sicherheitsmodus paranoid sperrt den Viewer.
  `I` (oder der *Info*-Button) zeigt die Metadata des aktuellen
  Elements in einer Seitenleiste, mit *Metadaten entfernen* – auch im
  Bild-Viewer.
- **Media Player** (mitgelieferte Extension; ihr Symbolleisten-Knopf
  oder *Extensions → Media Player* bietet an, sie einzuschalten) – ein Dock, das MP3, WAV, Ogg Vorbis, FLAC, Opus, AAC
  und mehr abspielt – und Internetradio: *URL…* fügt einen Stream über
  seine http-/https-Adresse hinzu (die .m3u-Playlist eines Senders nennt
  sie auch; in einem Stream gibt es keine Position zum Spulen). Tracks kommen per Rechtsklick → *Im Media Player abspielen*, *Hinzufügen…* oder per Drag & Drop von Dateien und Ordnern aus
  einem Datei-Pane oder vom Desktop auf die Playlist dazu (Ordner
  liefern ihre Audiodateien sortiert, höchstens 2000, 6 Ebenen tief,
  Links auf Ordner werden einmal verfolgt; auch .m4b, .wv, .webm und
  weitere Formate, die die Engine abspielt, zählen; was keinen Track
  ergibt – kein Audio, nicht lesbar, zu tief –, nennt der Hinweis mit
  Anzahl, Dateien neben gefundenen Tracks wie Cover nicht; Remote-Dateien
  werden abseits des GUI-Threads in einen temporären Ordner kopiert,
  je Datei höchstens 512 MB, je Drop 2 GB). Zeilen lassen sich per
  Drag umsortieren; der laufende Track (fett, Play-Icon, im
  Dock-Titel) spielt weiter. Spulen mit dem Positions-Slider (Klick
  oder Ziehen, `1:23 / 4:56`). ⏮ startet den Track nach 3 s neu,
  sonst geht es zurück; Shuffle spielt jeden Track einmal pro Runde,
  Repeat ist off / all / one. Ein nicht abspielbarer Track wird
  markiert und übersprungen – auch einer, der ffprobe (wenn installiert)
  beim vorherigen Prüfen abstürzen oder hängen lässt; so ein Track wird
  beim nächsten Start des Players nicht geladen. *M3U* → *Playlist laden…* / *Playlist speichern…* lesen und schreiben
  M3U-/M3U8-Playlists (UTF-8, relative Pfade für Tracks unter dem
  Ordner der Playlist, `#EXTINF`-Titel und -Längen; http-/https-Streams bleiben, andere URLs, fehlende
  oder Nicht-Audio-Einträge werden übersprungen, Dateien über 1 MiB
  oder mit NUL-Bytes abgelehnt; temporäre Kopien von Remote-Tracks
  werden nicht gespeichert). Liste, aktueller Track samt Position,
  Lautstärke, Mute, Shuffle und Repeat kommen beim nächsten Start
  wieder (`~/.config/axross/media_player.json`, Mode 0600). Die
  Lautstärke folgt einer wahrnehmungsgerechten (kubischen) Kurve;
  Mute-Button. Ausgabegerät und Lautstärke aus *Bearbeiten → Einstellungen… →
  Audio* gelten obendrauf (eine Änderung dort erreicht einen laufenden
  Track sofort). Startet das Audio nicht, sagt das Panel warum:
  *Erneut versuchen* prüft noch einmal und startet den Player, sobald das
  Audio antwortet, *Audio-Einstellungen…* öffnet die Audio-Seite (anderes
  Backend oder Gerät). Tasten, solange der Player den Fokus hat: Space
  Play/Pause, Eingabe spielt die markierte Zeile, Entf entfernt die
  markierten Zeilen, Links / Rechts spulen 5 s (mit Shift 30 s),
  Strg+Links / Strg+Rechts vorheriger / nächster Track, M Mute,
  + / – Lautstärke; die Knöpfe neben Play springen 15 s zurück und vor
  (über das Ende hinaus endet der Track wie sonst). Mit numpy: 10-Band-Equalizer mit Presets (der
  Pfeil links von *Equalizer* klappt die Band-Slider ein und gibt der
  Playlist den Platz; es ist der eine Equalizer von axross – auch die
  Stimme des Agents läuft hindurch, er steht in `audio.json` und kommt
  beim nächsten Start wieder). Der Knopf **…** rechts der Lautstärke:
  *Ausgabe* spielt den Media Player auf einem eigenen Gerät (*Wie die Ausgabe*, oder z. B. das Headset, während die Stimme auf den
  Lautsprechern bleibt – sein Kanal im Audio Mixer), *Sleep-Timer* pausiert
  nach 15 bis 90 Minuten mit 8 Sekunden Ausblenden oder am Ende des Tracks
  (die Restzeit steht neben der Lautstärke), *Audio Mixer…* öffnet den
  Mixer. Dazu eine animierte Visualisierung: Spektrum,
  gespiegeltes Spektrum, radiales Spektrum, Oszilloskop, Stereo-VU-
  Meter, Linien-Spektrum (logarithmische Frequenzachse), Waterfall
  (Spektrogramm), Polar-Spektrum, Stereo-Scope (Goniometer: L gegen R),
  ein Starfield, das mit dem Bass schneller wird, *LED equalizer*
  (Blöcke mit fallendem Peak-Block), *Particle columns* (Punkte, aus
  denen im Beat Funken aufsteigen), *Wave ribbon* (ein Band aus Linien,
  das sich mit dem Beat dreht), *Ridgelines* (die History des Spektrums
  in der Tiefe unter einer gestreiften Sonne), *Spectrum terrain* (die
  History als Wireframe-Landschaft), *3D ring* (Balken auf einem
  gekippten Ring), *Kaleidoscope* (gespiegelte Blüten aus Bass, Mitten
  und Höhen) oder *Bell curves* (eine Glockenkurve je Band) – ein Klick
  darauf wechselt zur nächsten. Jede Visualisierung ist sicher für
  Lichtempfindliche: Was der Ton auch tut (ein getakteter Synth,
  Radio-Rauschen), keine Fläche des Bildes blitzt öfter als dreimal pro
  Sekunde, und keine blitzt in gesättigtem Rot (WCAG 2.3.1 / 2.3.2). Das
  gilt bei jeder Größe und Bildrate und mit jeder Musik – ein getakteter
  Synth, Rauschen, das links und rechts verschieden ist, kurze Stöße: Die
  Balken wechseln höchstens fünfmal pro Sekunde gemeinsam und halten sonst,
  wo sie standen, das Oszilloskop hält seine Punkte 3 px auseinander, das
  Stereo-Scope zeichnet Punkte, und ein kleines Fenster zeigt weniger,
  breitere Glockenkurven und weniger Terrain-Reihen. Ihr Rechtsklick-Menü listet jede
  Visualisierung und jedes Farbschema (Classic, Fire, Ice, Neon, Mono,
  *Follow the theme*, *Custom*), die Anzahl der Balken und das
  Frame-Rate-Limit; *Visualizer-Einstellungen…* (auch *Extensions → Media-Player-Visualisierung…*) ergänzt die eigenen Farben (Hintergrund, leise
  und laute Balken, Peaks – eine Peak-Farbe ohne 3:1-Kontrast zum
  Hintergrund wird angepasst), Peak-Fall-Speed und Smoothing.
  *Vollbild* (Menü, Doppelklick oder F11 auf der Visualisierung) zeigt
  sie allein auf dem Bildschirm wie einen Screensaver – Esc, F11 oder
  ein Doppelklick beenden das, der Mauszeiger verschwindet nach 2,5 s
  ohne Bewegung (abschaltbar); *In eigenes Fenster lösen* legt sie in ein
  eigenes Fenster beliebiger Größe, das weiterläuft, *Ans Panel andocken* oder das Schließen des Fensters holt sie zurück. Der Pfeil links
  von *Playlist* (oder *Playlist anzeigen* im Menü) klappt die Playlist ein:
  das Panel ist dann Steuerung und Visualisierung, die Tasten wirken
  weiter, und auf das Panel gezogene Dateien landen weiterhin in der
  Playlist. Visualisierung, ihre Farben und Optionen, eingeklappter
  Equalizer und eingeklappte Playlist kommen beim nächsten Start wieder.
- **Chat** (mitgelieferte Extensions IRC, Matrix und XMPP: unter
  *Extensions → Extensions verwalten…* einschalten, dann zeigt und
  verbirgt das Extensions-Menü das Panel jeder einzelnen; Matrix und XMPP
  brauchen das Extra `chat`, das *Hilfe → Funktionen…* anbietet) – der
  Konto-Editor bietet bekannte öffentliche Server
  in einer editierbaren Liste an (eigene jederzeit eintippbar): ein Stand
  liegt axross bei, *Liste aktualisieren* holt die öffentlichen Verzeichnisse
  (irssis Netzwerkliste, joinmatrix.org, die XMPP-Providers-Liste) über den
  Proxy und speichert sie. Verbunden öffnet *Channel List* / *Room
  Directory* / *Group Chats* rechts die öffentlichen Kanäle des Servers –
  Filter, Sortierung, Doppelklick tritt bei (IRC LIST in Portionen, höchstens
  100 000 Kanäle). Ein Schloss an jedem Konto und Gespräch zeigt den Schutz:
  TLS zum Server, Ende-zu-Ende verschlüsselt (alle Schlüssel geprüft oder
  nicht) oder Klartext.
- **Bluetooth** (mitgelieferte Extension; *Tools → Geräte → Bluetooth* bietet
  an, sie einzuschalten) – ein Panel, um Lautsprecher, Kopfhörer und andere
  Bluetooth-Geräte über BlueZ (`bluetoothd`) am System-D-Bus zu
  verbinden; es startet kein Programm. Es zeigt den Adapter (bei
  mehreren: auswählen) mit dem Schalter *Eingeschaltet*, und *Scannen* listet, was
  in Reichweite ist: Name, Adresse, Typ (Lautsprecher, Headset, Telefon,
  Tastatur, Uhr, Tracker, Sensor …), Funk (Classic, BLE oder beides),
  Signalstärke in dBm während des Scans, den Hersteller, den ein
  BLE-Gerät aussendet, Akkustand, wo das Gerät ihn meldet, wann es
  zuletzt zu hören war (*jetzt*, *vor 12 s*) und Verbunden / Gekoppelt /
  Vertraut. **Gerät hinzufügen…** fügt ein neues Gerät in einem Zug hinzu: schaltet
  den Adapter auf Nachfrage ein, scannt, solange der Dialog offen ist,
  listet die neuen Geräte in der Nähe (benannte zuerst, stärkstes Signal
  oben, *Unbenannte zeigen* für Beacons), und *Hinzufügen* pairt, vertraut und verbindet
  das gewählte Gerät und macht einen Lautsprecher oder ein Headset mit
  angehaktem *Als Audioausgabe nutzen* zum Ausgang von axross – jeder Schritt
  wird abgehakt oder scheitert mit Grund; *Abbrechen* bricht ein Pairing ab,
  Schließen stoppt den gestarteten Scan. Neben *Scannen* wählst du, wonach ein
  Scan sucht – *Classic +
  BLE*, *Classic only* (Lautsprecher, Telefone, Tastaturen) oder *BLE
  only* (Uhren, Tracker, Sensoren) – und das schwächste Signal, das er
  listet (*-70 dBm or stronger* bleibt bei den Geräten in der Nähe); ein
  laufender Scan behält seine Wahl. Die Zeile darunter filtert die Liste
  ohne neuen Scan: Wörter gegen Name, Adresse, Typ, Hersteller und
  Dienste, *All radios* / *Klassisch* / *BLE* und *Nur mit Namen* (blendet die
  namenlosen Beacons und Tracker aus, die ein BLE-Scan dutzendweise
  findet). Der Tooltip eines Geräts nennt seine Dienste. *Details…* (oder
  ein Doppelklick) zeigt alles, was BlueZ über ein Gerät weiß – Adresse
  und ihren Typ, Art, Funk, Hersteller, Klasse und Appearance, Signal und
  Sendeleistung, Akku, wann es zuletzt zu hören war, seinen Zustand und
  die rohen Advertising-Daten – und unter *Dienste* die Dienste und
  Profile, die es anbietet. Für ein verbundenes BLE-Gerät (*Verbinden*
  steht gleich daneben) kartiert es die GATT-Dienste, die BlueZ
  aufgelöst hat, mit ihren Characteristics: *Lesen* oder *Alle lesen* holt
  ihre Werte, *Beobachten* zeigt jeden neuen Wert einer meldenden
  Characteristic (Puls, Sensor) bis *Beobachten beenden* oder bis der Dialog
  schließt. Bekannte Werte werden dekodiert (Gerätename, Akkustand,
  Appearance, Puls, Temperatur, Luftfeuchte, Luftdruck), andere als Text
  oder Hex. Der Tab *Karte* neben *Liste* zeichnet die Geräte in der Nähe
  um diesen Computer herum in ihrer geschätzten Entfernung – aus dem
  Signal und, wo ein Gerät sie aussendet, seiner Sendeleistung, geglättet
  über die letzten Messungen; Ringe markieren 1, 3, 10 und 30 m.
  Bluetooth verrät keine Richtung, der Winkel eines Geräts ist nur sein
  fester Platz auf der Karte. Die Farbe ist der Funk (Classic, BLE,
  beides), ein gefüllter Punkt ein gepairtes Gerät, ein Ring ein
  verbundenes; die nächsten Geräte mit Namen sind beschriftet, Hovern
  zeigt Signal und Entfernung jedes Geräts, ein Klick wählt es in der
  Liste und ein Doppelklick öffnet seine Details (deren *Signalverlauf*
  die letzten Messungen zeigt). Die Filterzeile gilt auch für die Karte.
  Eine Entfernung ist eine grobe Schätzung – Wände und Körper halbieren
  oder verdoppeln sie leicht. *Test…* (oder der Tab *Verbindung* der
  Details) enthält die Verbindungsoptionen und Tests: ein einzelnes Profil
  verbinden oder trennen (*Audio playback (A2DP)*, *Headset with
  microphone (HFP)*, *Media controls*, HID, PAN, serielle Schnittstelle –
  die das Gerät anbietet); *Automatisch neu verbinden, wenn die Verbindung abbricht* (axross verbindet das Gerät nach 2, 5, 15, 30 und 60 s wieder,
  solange es läuft; ein Trennen, das du auslöst, ist kein Abbruch;
  gespeichert in `~/.config/axross/bluetooth.json`); *Verbindung testen* –
  verbindet bei Bedarf und berichtet, jeweils mit Zeit: die Verbindung,
  das Auflösen der Dienste, die Antwortzeit einiger GATT-Lesezugriffe
  (BLE) und bei Lautsprecher oder Headset das Erscheinen seines
  Audioausgangs; für Lautsprecher und Headsets *Testton abspielen* (zwei
  kurze Töne auf dem eigenen Ausgang des Geräts, egal welcher Ausgang in
  axross gewählt ist) und *Mikrofon testen* (Pegelanzeige für 5 s – das
  Mikrofon eines Headsets gibt es nur in seinem Headset-Profil, das Panel
  sagt, welches zu verbinden ist). Ein Scan endet nach
  2 Minuten von selbst. Für das gewählte Gerät: *Koppeln* (*Kopplung abbrechen*,
  solange es läuft), *Vertrauen* / *Nicht mehr vertrauen* (ein Trusted-Gerät darf sich
  selbst wieder verbinden), *Verbinden*, *Trennen*, *Entfernen* (nach einer
  Rückfrage). Bei Lautsprechern und Kopfhörern läuft das Pairing meist
  ohne Frage; will ein Gerät einen Passkey bestätigt, eine PIN oder einen
  Passkey, fragt ein Dialog – nichts wird ohne deine Antwort angenommen, Schließen ist
  ein Nein. *Als Audioausgabe verwenden* verbindet einen Lautsprecher oder ein
  Headset bei Bedarf, wartet bis zu 20 s, bis sein Ausgang im Soundserver
  erscheint, und macht ihn zum Ausgang von *Bearbeiten → Einstellungen… → Audio*,
  dem der Media Player und die anderen Player sofort folgen; erscheint
  kein Ausgang (das A2DP-Profil fehlt, z. B. weil PipeWire oder
  PulseAudio ohne Bluetooth-Unterstützung läuft), sagt das Panel es und
  bietet *Audio-Einstellungen…* an. Fehler von BlueZ werden zu Sätzen (Adapter
  aus, per rfkill blockiert, falsche PIN, Gerät außer Reichweite, Profil
  nicht verfügbar). Ohne System-D-Bus, ohne laufenden `bluetoothd` oder
  ohne Adapter sagt das Panel das und bietet nichts weiter an; es merkt,
  wenn der Dienst startet oder ein Adapter eingesteckt wird. Nur Linux.
- **Audio-Mixer** (mitgelieferte Extension, **Tools → Audio → Audio-Mixer**
  bietet an, sie einzuschalten) – alle Sound-Einstellungen in einem Panel.
  *axross*: die Master-Lautstärke mit Mute und Ausgabegerät und je Quelle
  – Media Player, Agent voice, Media preview – ein Kanal mit eigener
  Lautstärke, Mute und Ausgang (*Wie die Ausgabe* oder ein eigenes
  Gerät: die Stimme auf das Headset, die Musik auf die Lautsprecher).
  *Equalizer*: der eine 10-Band-Equalizer von axross mit Presets (die
  Equalizer-Zeile des Media Players zeigt dieselbe Einstellung, die
  Stimme des Agents läuft hindurch; hörbar mit numpy). *System*: der
  Soundserver über `pactl` (PipeWire oder PulseAudio) – Outputs und Inputs
  mit Lautstärke (bis 150 %), Mute und *Standard*, die Programme, die
  abspielen oder aufnehmen, mit Lautstärke und Gerät (ein anderes wählen
  verschiebt sie; die eigenen Streams von axross sind markiert), und das
  Profil jeder Karte (ein Bluetooth-Headset: A2DP für Musik, das
  Headset-Profil für sein Mikrofon). Ohne `pactl` oder Soundserver sagt
  der Tab warum und bietet *Erneut versuchen*. Alles steht in `audio.json` wie
  bei **Bearbeiten → Einstellungen… → Audio** (dort bleiben Backend, Eingabegerät und
  die Tests), laufende Player folgen sofort.
- **Systeminformationen** (mitgelieferte Extension) – siehe
  *Systeminformationen* unter *Mitgelieferte Extensions*.
- **SSH-Terminal** – Tab-Dock neben den Übertragungen. Lokales PTY
  (`pty.fork()`) und remote-SSH-über-paramiko stehen beide bereit;
  die SSH-Variante reused die bestehende Verbindung.

## Datei-Metadaten

Rechtsklick → **Metadaten anzeigen…**, **Metadaten entfernen…** oder **Metadaten
exportieren…** wirkt auf die ausgewählten Dateien und Ordner, ohne Auswahl
auf den Ordner selbst. Das Metadaten-Fenster zeigt je Datei eine Zeile,
ihre Felder hintereinander als `key: value`; Doppelklick oder Rechtsklick
→ *Eigenschaften…* öffnet alle Felder dieser Datei, gruppiert und eins pro
Zeile (bei sehr vielen oder sehr langen Feldern die ersten, dazu wie viele
fehlen; *Kopieren* kopiert alle), Rechtsklick → *Metadaten entfernen* bereinigt nur die ausgewählten
Dateien. Dazu Filter, *Kopieren* (die Felder der ausgewählten Dateien als
Text), *Exportieren…* (JSON oder CSV) und *Metadaten entfernen* für alle
gelisteten Dateien. Ordner werden flach gelesen;
*Unterordner einbeziehen* geht tiefer (höchstens 5000 Dateien, Tiefe 8,
Symlink-Ordner werden nicht verfolgt). Versteckte Dateien und Ordner
zählen mit. Was ein Lauf auslässt, nennt die Statuszeile, die Pfade
stehen in ihrem Tooltip: Ordner, die nicht lesbar waren, Ordner tiefer
als 8 Ebenen, Unterordner, solange *Unterordner einbeziehen* aus ist, die
Grenze von 5000 Dateien, Ordner-Links und Dateien von Typen, deren
Metadaten axross nicht bereinigen kann (HEIC, AVIF, RAW wie DNG / CR2 /
NEF, SVG, PSD, `.doc` / `.xls` / `.ppt`, EPUB …) – die bleiben, wie sie
sind. Lesen und Entfernen laufen im
Hintergrund mit Fortschritt und *Abbrechen*. In Bild- und Media-Viewer
öffnet `I` dieselbe Information als Seitenleiste.

| Art | Lesen | Entfernt | Bleibt |
|---|---|---|---|
| JPEG, PNG, WebP, GIF | eingebaut | EXIF (GPS, Kamera, Seriennummern, Zeiten, Autor, Software), eingebettete Thumbnails, XMP, IPTC, Kommentare, PNG-Text-Chunks, Daten hinter dem Bild | EXIF-Orientation, ICC-Farbprofil; die Pixel werden nie neu kodiert und auf Gleichheit geprüft |
| TIFF | eingebaut | dasselbe, über verlustfreies Neuspeichern | Orientation, ICC-Profil; JPEG-komprimiertes TIFF wird abgelehnt |
| docx / xlsx / pptx, odt / ods / odp | eingebaut | `docProps/core.xml`, `app.xml`, `custom.xml` (über ihre Relationships gefunden, in jeder Groß-/Kleinschreibung, auch Strict OOXML), jede ODF-`meta.xml`, auch die `Object N/meta.xml` eingebetteter Objekte, der Zip-Kommentar, Eintrags-Kommentare und Extra-Felder (User-IDs, Zeiten) | alle anderen Teile, die zu denselben Bytes entpacken; die Daten der Einträge |
| PDF | pypdf, sonst QtPdf | Info-Dictionary, XMP und PieceInfo, wo immer sie stehen (Katalog, Seiten, Bilder, Formulare), frühere Revisionen und Objekte, die nichts benutzt (komplettes Neuschreiben) | – braucht das Extra `[metadata]` (`pip install 'axross[metadata]'`) |
| Audio / Video | `ffprobe` | alle Tags und Kapitel, Data-Streams (GPS-Spuren von Kameras), das Cover-Bild von Audio-Dateien (`ffmpeg -c copy`, keine Neukodierung) | die Streams |

**Nicht entfernt** (das ist Inhalt, keine Metadaten, oder ginge nur,
indem er sich ändert): in Office-Dateien Kommentare und ihre Autoren,
Änderungsverfolgung, `people.xml`, der Vorlagenpfad, Custom-XML-Teile,
`absPath`, Bilder darin mit eigenem EXIF / GPS, das Thumbnail,
Eigenschaften eingebetteter Dokumente, ODF-Drucker- und Hostnamen und
die Daten der Zip-Einträge; in PDFs Anmerkungen und ihre Autoren,
Anhänge, die Trailer-`/ID` und EXIF / GPS in eingebetteten JPEGs; in
Bildern das ICC-Profil (mit dem Namen eines PNG-Profils); in Videos das
Cover und MKV-Anhänge. Eine lokale Datei mit weiteren Hardlinks wird in
der Datei selbst bereinigt, sodass jeder Name den bereinigten Inhalt
hat; der Papierkorb behält eine eigene Kopie des Originals. Die
bereinigte Kopie entsteht in einem privaten Ordner neben der Datei,
nicht im temporären Ordner des Systems.

**Wie geschrieben wird** – *Bearbeiten → Einstellungen… → Metadaten* (*Tools →
Metadaten-Einstellungen…* öffnet sie):

- **Die Datei ersetzen** (Standard): die Datei wird atomar ersetzt, das Original
  bleibt im axross-Papierkorb. Ein Lauf – eine Datei oder ein ganzer
  Ordner – ist ein Eintrag für *Bearbeiten → Letzte Aktion widerrufen* (`Strg+Z`),
  der jedes Original Byte für Byte zurückholt, aber nur solange die
  Datei noch genau das enthält, was das Entfernen geschrieben hat;
  `Strg+Z` überspringt ein Metadaten-Entfernen, das es nicht mehr
  rückgängig machen kann (die Datei seitdem bearbeitet, der Papierkorb
  geleert), und sagt, warum. Das
  Original bleibt im axross-Papierkorb – auf lokalen und SFTP-Verbindungen
  einem Ordner, den nur du öffnen kannst (0700), die Kopie mit den Rechten
  des Originals –, bis der Papierkorb geleert wird; lösche es dort
  (*Papierkorb anzeigen…*),
  wenn das Original gar nicht bleiben darf.
- **Eine bereinigte Kopie daneben schreiben**: `name.clean.ext` neben dem Original
  (`name.clean (1).ext`, wenn es das schon gibt); nichts wird
  überschrieben.

Eine Nachfrage gibt es nur, wenn dort *Vor dem Entfernen von Metadaten fragen*
angehakt ist. Remote-Dateien gehen über eine private Temp-Kopie bis zum
*Größenlimit beim Öffnen* und zurück über den atomaren Schreibweg des Backends;
eine Verbindung, deren Papierkorb nicht beschreibbar ist, bekommt
stattdessen eine bereinigte Kopie, und das Ergebnis sagt es. Eine Datei,
die sich während des Bereinigens ändert, bleibt unangetastet. Im
Sicherheitsmodus paranoid funktionieren Lesen und Entfernen, außer bei Audio /
Video: das hieße ffprobe / ffmpeg auf den Dateiinhalt loszulassen.
Skripte: `axross.metadata`, `axross.remove_metadata`,
`axross.export_metadata` (siehe [SCRIPTING_de.md](SCRIPTING_de.md)).

### Wasserzeichen-Spion

Rechtsklick → *Mehr* → *Metadaten* → **Wasserzeichen-Spion…** (oder
*Werkzeuge → Wasserzeichen-Spion…*) untersucht die gewählten Dateien
oder den Ordner auf vier Arten von Kennzeichen und listet sie je Datei,
nach Art gruppiert, mit Schwere, Sicherheit und Fundort:

- **sichtbare Wasserzeichen**: PDF-Wasserzeichen-Anmerkungen und
  -Ebenen, Acrobat-Wasserzeichen-Objekte, Text oder Bilder auf jeder
  Seite (gedreht oder halbtransparent höher bewertet), Word- /
  LibreOffice-Wasserzeichen-Formen, halbtransparente oder gekachelte
  Überlagerungen in Bildern;
- **Tracking-Fingerabdrücke**: Dokument- und Instanz-IDs (XMP, die
  PDF-`/ID`, Words `docId` und `rsid`), Autoren, Firmen,
  Vorlagenpfade, benutzerdefinierte Eigenschaften, Seriennummern,
  Shop-Konto-IDs in Musikdateien, Namen und Konten von Überarbeitern in
  Änderungsverfolgung und Kommentaren, SharePoint-Daten und Metadaten von
  Bildern in Office-Dateien, Verfasser von PDF-Anmerkungen und
  ausgefüllte Formulare, versteckter / weißer / winziger Text oder Text
  außerhalb der Seite, Nullbreiten- und andere unsichtbare Zeichen (nicht
  die, die eine Schrift oder ein Emoji braucht), zweiwertige
  Abstandsmuster, Drucker-Tracking-Punkte in Scans;
- **Herkunft und KI-Kennzeichen**: C2PA Content Credentials (gelesen,
  nicht geprüft), IPTC- / XMP-DigitalSourceType, Parameter und Namen
  von KI-Generatoren;
- **versteckte Daten** (heuristisch, mit Konfidenz): LSB-Statistik
  verlustfreier Bilder und von WAV- / FLAC-Audio, Echo Hiding, Daten
  hinter dem Ende einer Datei.

Jede Datei wird in einem eigenen Prozess gelesen, der nach 60 s beendet
wird; Bilder, PDFs und Office-Dateien werden bis 256 MiB gelesen (oder
bis zur *Öffnungsgrenze*, wenn sie höher ist); entfernte Dateien werden
in einen privaten Temp-Ordner kopiert und danach gelöscht. *Anzeigen* öffnet ein
PDF auf der Seite oder den Hex-Betrachter am Byte-Offset; *JSON
exportieren…* / *Markdown exportieren…* speichern den Bericht.
**Bereinigte Kopie erstellen…** fragt zuerst, schreibt dann
`name.clean.ext` neben das Original ohne die identifizierenden
*Metadaten* (mit neuer zufälliger PDF-`/ID`, ohne Words `rsid` /
`docId`, Namen und Konto-IDs von Überarbeitern, SharePoint-Daten und
Bild-Metadaten, ohne Verfasser von PDF-Anmerkungen), prüft die Kopie
erneut, sagt, ob noch etwas Identifizierendes darin ist, und listet, was
entfernt wurde, was bleibt und – wenn diese Prüfung nicht fertig wurde –
was nicht bestätigt ist; das Ergebnis bleibt als Zeile *Bereinigte
Kopie* unter der Datei. Das Original wird nie verändert, sichtbare
Wasserzeichen, versteckter Text, gelöschter Text aus der
Änderungsverfolgung (alle Änderungen annehmen entfernt ihn), Kommentare
und anderer Inhalt werden nie entfernt. Hat die Datei C2PA Content
Credentials, bietet die Frage *Auch die Herkunftsnachweise entfernen
(C2PA)* an: Sie können belegen, woher ein Bild, Video oder PDF stammt,
und sie können den Urheber erkennbar machen; behaltene passen nicht
mehr, sobald andere Metadaten entfernt sind, und das Ergebnis sagt es. Nichts geht online außer *Zertifikat online prüfen…* für eine
Datei, nach einer Frage, die den Host nennt (`verify.contentauthenticity.org`);
das Ergebnis sagt, ob der Signierer des aktiven Manifests auf der
C2PA-Vertrauensliste steht und ob seine Signatur geprüft wurde
(Signierer früherer Manifeste, der Zutaten, stehen getrennt) – nicht, ob
die Datei echt ist. *Abbrechen* beendet die Prüfung sofort. Mit der Infokarte bekommt ein lokales Bild oder PDF,
dessen erste und letzte Bytes C2PA- oder KI-Kennzeichen zeigen, eine
Zeile *Herkunft* (*Hinweis in der Infokarte* schaltet sie;
Cloud-Platzhalter und Netzlaufwerke werden dafür nicht gelesen).
Entwurf, Detektoren und Grenzen: [WATERMARK-SPY.md](WATERMARK-SPY.md).
MCP: `scan_watermarks`; Skripte: `axross.watermark_scan`,
`axross.watermark_clean`.

## Werkzeuge

Fenster der Menüs *Ansicht* und *Tools*, die kein Panel sind. **F1** in
jedem von ihnen öffnet seinen Teil dieses Abschnitts.

### Duplikatsuche

*Tools → Duplikatsuche…* (`Strg+Umschalt+D`; im Pane Rechtsklick →
*Analysieren → Duplikatsuche…*) arbeitet mit dem Duplikat-Index (`cas.sqlite`,
siehe *Der Offline-Index*).
Er gruppiert indizierte Dateien nach Inhalts-Hash, die größte Verschwendung zuerst: jede Gruppe zeigt den Platz, den sie freigäbe, die Statuszeile die Summe. Leere Dateien und Gruppen, die nur Hardlinks einer Datei sind, bleiben verborgen, solange *Leere Dateien* / *Hardlinks* nicht angehakt ist. *Filter* (Text oder Muster wie `*.jpg *.png`; `Strg+F`), *Mindestens* (eine Größe) und *Sortieren* (freizugebender Platz, Größe, Kopien, Name, Ordner) grenzen die Liste ein; die Kopien einer Gruppe stehen in der Reihenfolge, in der sie behalten werden (die erste bleibt). *Aus aktivem Pane neu aufbauen…* hasht den Ordner im Hintergrund mit Anzahl, Bytes und *Abbrechen*: Unveränderte Dateien werden nicht neu gehasht, seit dem letzten Scan verschwundene Dateien verlassen den Index, und der Bericht nennt Dateien, die nicht lesbar waren, Ordner, die sich nicht auflisten ließen, und übersprungene FIFOs, Sockets oder Geräte (nie gelesen: das könnte hängen). Ein Backend ohne eigene Inhalts-Prüfsumme (SMB, einfaches FTP, WebDAV nur mit ETags) lässt seine Dateien stattdessen lesen – nur die, deren Größe eine andere Datei teilt, und nur so weit, wie ihre ersten 64 KiB übereinstimmen; ein ETag zählt nie als Hash. *Alle Duplikate markieren (erste behalten)* behält die älteste Kopie; *Markieren und behalten…* (auch im Kontextmenü) behält die neueste Kopie, den kürzesten Pfad oder eine Kopie in einem Ordner, oder markiert die Kopien in einem Ordner; ein Hardlink einer behaltenen Kopie wird nie markiert, und Hardlinks zählen nicht als freizugebender Platz. *Auswahl in den Papierkorb verschieben…* (`Entf`) verschiebt die markierten Kopien in den axross-Papierkorb, nachdem live geprüft ist, dass eine echte andere Kopie bleibt. `Eingabe` öffnet den enthaltenden Ordner, die Zeile unter der Liste zeigt die aktuelle Zeile vollständig (exakte Größe, Hash, Hardlinks), und `ax-cas://…`-URLs lassen sich kopieren. Tausende Gruppen erscheinen stückweise, während das Fenster bedienbar bleibt.

*Tools → Duplikat-Index & Verlauf…* zeigt den Index für sich: jeder
Neuaufbau wird als Scan festgehalten und mit Ordner, Backend, Beginn und
Ende, den indizierten Dateien, den noch im Index stehenden Dateien, den
Duplikatgruppen und seinem Status gelistet. *Duplikate zeigen* öffnet die
Duplikatsuche auf den Gruppen dieses Scans, *Neu scannen* durchläuft
denselben Ordner auf demselben Backend im Hintergrund noch einmal (mit
*Abbrechen*; ein neuer Scan wird festgehalten), *Aus dem Index
entfernen…* vergisst die Zeilen dieses Scans und *Ganzen Index leeren…*
alle Zeilen – die Dateien selbst bleiben, wo sie sind. Zeilen, die
indiziert wurden, bevor Scans festgehalten wurden, bilden einen Eintrag
*früher*: er lässt sich zeigen und entfernen, nicht neu scannen (sein
Ordner ist unbekannt).

### App holen und App analysieren

*Werkzeuge → App holen…* holt eine App von F-Droid (dem offiziellen Repository oder einem
mit seinem Signatur-Fingerabdruck hinzugefügten) oder aus den Releases eines GitHub- oder
GitLab-Projekts und legt sie als `PKG-VERSION/` mit `info.json` ab; Hash, Signatur
(APK v1, v2, v3) und Signierer werden geprüft, eine Datei, die das nicht besteht, wird
gelöscht. *Analysieren → App analysieren (APK / IPA)…* im Rechtsklick-Menü einer APK oder
IPA auf der lokalen Platte liest sie mit eigenen Parsern in einem eigenen Prozess mit
Grenzen und zeigt Berechtigungen, Komponenten, Signatur, Tracker und URLs (bei einer IPA
Plists, Entitlements und Codesignatur), mit Export nach JSON und Markdown. Auf der
Kommandozeile: `--analyse-app`, `--fetch-search`, `--fetch-list`, `--fetch-app`. Die ganze
Anleitung: [FETCH_APP_de.md](FETCH_APP_de.md).


### Speicherbelegung

*Tools → Speicherbelegung…* ist eine Tabelle mit der Kapazität jeder offenen
Verbindung (jede Verbindung einmal, egal wie viele Panes sie zeigen):
Backend, Protokoll, gesamt, belegt, frei und ein Balken des belegten
Anteils. Die Abfragen laufen außerhalb des GUI-Threads, jede mit eigenem
Timeout. Eine Verbindung, die keine Kapazität meldet (IMAP, LDAP, die
meisten Cloud-Object-Stores) oder nicht rechtzeitig antwortet, zeigt
*nicht unterstützt* und keinen Balken – gemessen wurde nichts, und das ist
nicht 0 %; die Zeile darunter zählt sie. *Aktualisieren* misst neu.

### Geplante Jobs

*Tools → Geplante Jobs…* startet ein gespeichertes Skript (das
Scripts-Dock) in einem Intervall: dem Job einen Namen, den Namen des
Skripts und ein Intervall geben (5 Minuten, 15 Minuten, 1 Stunde, 6
Stunden, 1 Tag oder ein eigenes von mindestens 300 s) und *Hinzufügen*.
Die Tabelle zeigt zu jedem Job Skript, Intervall, letzten Lauf, Status,
nächsten Lauf und das Detail des letzten Laufs; *Ein- / ausschalten* und
*Entfernen* wirken auf den gewählten Job. *Jetzt ausführen* trägt den
Start des Laufs als letzten Lauf des Jobs ein. Jobs laufen nur, solange axross
läuft (es prüft einmal pro Minute), jeder in einem Kindprozess wie ein
Lauf aus dem Scripts-Dock, nicht interaktiv (eine Rückfrage wird
abgelehnt, statt zu warten), höchstens 24 Stunden und 1 000 000 Zeichen
auf stdout und ebenso viele auf stderr pro Lauf. Ein Job, der noch läuft,
wird nicht noch einmal gestartet – auch nicht von einem zweiten axross
oder nach einem Absturz, während sein Skript noch läuft (ein Lease in
`~/.local/state/axross/jobs.leases/`); Termine, die verstrichen, während axross geschlossen war,
ergeben einen Lauf, keinen Rückstau; nach 10 Fehlschlägen in Folge
schaltet sich ein Job ab und nennt den Grund (*Ein- / ausschalten*
schaltet ihn wieder ein); als Grund eines Fehlschlags steht das Ende der
letzten Fehlerzeile des Skripts, höchstens 500 Zeichen. Liegt der letzte
Lauf mehr als ein Intervall in der Zukunft (die Uhr wurde zurückgestellt),
ist der Job sofort fällig. Der Sicherheitsmodus paranoid startet keinen
Job und zählt keinen als fehlgeschlagen. Skripte, die ein Job startet, tragen im Scripts-Dock `[scheduled]`.
Die Jobs liegen in `~/.local/state/axross/jobs.json`, neben dem
Operations-Journal (`AXROSS_OPERATION_JOURNAL` verlegt beide). Eine
Job-Zeile, die sich nicht lesen lässt, wird vor dem nächsten Speichern in
`jobs.json.unreadable-<Zeit>-<ID>` aufbewahrt.

### Diagnose und Recovery-Scan

- **Tools → Diagnose für aktives Pane…** prüft die Verbindung des
  aktiven Panes: ihren Home-Ordner, ein Listing und ein Stat des
  gezeigten Ordners und – nach einer Rückfrage, nie im Sicherheitsmodus
  paranoid – eine Probe, die dort eine kleine Datei `.axross-diagnostic-*`
  schreibt, umbenennt und löscht. Der Bericht nennt jede Prüfung als
  `[OK]` oder `[FAIL]` mit ihrem Detail, Passwörter und Tokens
  ausgelassen; er entsteht außerhalb des GUI-Threads.
- **Tools → Recovery-Scan…** listet, was sich im Ordner des aktiven Panes
  wiederherstellen lässt: temporäre Dateien, die ein unterbrochenes
  atomares Schreiben zurückließ (`.tmp-*.tmp`, auch die älteren
  `.axross-atomic-*.tmp`), und die Einträge im axross-Papierkorb dieser
  Verbindung mit ursprünglichem Pfad und Größe. Er entfernt nichts:
  *Papierkorb anzeigen…* stellt wieder her, und Reste, die älter als eine
  Stunde sind, entfernt ein Pane, wenn es ihren Ordner öffnet.

### Nachrichten

**Tools → Nachrichten…** (Strg+Alt+M) öffnet SMS und MMS eines
Telefons, seine Unterhaltungen und Kontakte in einem eigenen Fenster –
gelesen, geschrieben und gesendet – über USB (ADB, mit der Begleit-App)
oder Bluetooth. Es öffnet sich auch aus dem Android-Gerät-Fenster (*SMS →
Nachrichten öffnen…*) und aus dem Bluetooth-Panel (*Nachrichten…* bei
einem gekoppelten Telefon). **Ein Fenster je Telefon:** Ein Fenster gehört
sein Leben lang zu einem Telefon – seiner eigenen Seriennummer (ein
Telefon über USB und über das Netzwerk ist ein Fenster) oder seiner
Bluetooth-Adresse –, und zwei Telefone, auch zwei desselben Modells, haben
zwei Fenster, die nichts teilen. Die Liste *Telefon* oben nennt jedes
gerade verbundene Telefon (Modell, Seriennummer oder Profilname und den
Weg dorthin); ein anderes zu wählen öffnet dessen Fenster.

- **Unterhaltungen und der Chat.** Links stehen die Unterhaltungen (Foto
  oder Initialen, Name, die letzte Nachricht, ihre Zeit, die Zahl der
  ungelesenen), gefiltert durch das Suchfeld beim Tippen; Eingabe darin
  durchsucht die Nachrichten auf dem Telefon. *Kontakte* zeigt das
  Adressbuch; Eingabe oder Doppelklick schreibt an einen Kontakt. Rechts
  ist der Chat: empfangene Nachrichten links, deine rechts mit ihrem
  Zustand (… wird gesendet, ✓ gesendet, ✓✓ zugestellt, ⚠ fehlgeschlagen –
  Rechtsklick *Erneut senden*; ? vielleicht gesendet – Rechtsklick *Beim
  Telefon nachfragen*), eine Zeile je Tag, die Bilder einer MMS
  im Chat (Doppelklick: *Anhänge speichern…*). Ältere Nachrichten werden
  beim Hochscrollen gelesen – eine Unterhaltung mit 100.000 Nachrichten
  wird seitenweise gelesen, nie ganz. Rechtsklick auf eine Unterhaltung:
  *Als gelesen markieren*, *Als ungelesen markieren*, *Unterhaltung
  exportieren…*, *Unterhaltung löschen…*; auf eine Nachricht: *Text
  kopieren*, *Anhänge speichern…*, *Löschen…* (fragt; Android lässt nur
  die Standard-SMS-App Nachrichten ändern).
- **Schreiben.** Unter dem Chat tippen; Strg+Eingabe oder *Senden* sendet
  - nichts sonst. *Neue Nachricht* (Strg+N) nimmt Empfänger mit Namen
  (aus den Kontakten ergänzt) oder Nummer, mehrere durch Kommas getrennt;
  mehr als einer fragt zuerst und nennt sie, und jeder bekommt eine
  eigene SMS (über die Begleit-App höchstens 10 Empfänger je Versand,
  5000 Zeichen, 30 Teile und 20 Nachrichten pro Minute, 100 pro Stunde –
  ihre Grenzen). Die Zeile unter dem Text zählt wie das Telefon: GSM-7 (160
  Zeichen je Teil, 153 wenn geteilt; `€ [ ] { } \ ^ ~ |` zählen doppelt)
  oder UCS-2 (70, 67 wenn geteilt; ein Emoji zählt doppelt) und die
  Teile. Ein Telefon mit zwei SIMs zeigt eine SIM-Liste.
- **Neue Nachrichten** erscheinen sofort (die Meldung der Begleit-App, der
  Event-Report von Bluetooth – oder ein Blick jede Minute, wo das Telefon
  keinen schickt), mit einer Desktop-Benachrichtigung, wenn das Fenster
  oder die Unterhaltung nicht vorne ist. *Nachrichten → Bei neuen
  Nachrichten benachrichtigen* schaltet das ab; *Den Text in
  Benachrichtigungen zeigen* (aus, bis du es einschaltest) setzt den Text
  hinein – sonst nennt sie nur, wer schrieb.
- **Export und Sicherung.** *Nachrichten → Exportieren…* schreibt diese
  Unterhaltung oder alle als Text, HTML-Seite (kein Skript, nichts von
  außen) oder CSV (eine Zelle, die eine Formel begänne, bekommt ein `'`).
  *Alle Nachrichten sichern…* schreibt jede Nachricht samt MMS-Teilen in
  eine Datei (das Format unten). *Sicherung auf dem Telefon
  wiederherstellen…* (nur mit der Begleit-App) schreibt die SMS einer
  Sicherung zurück, nachdem am Telefon *Wiederherstellen* getippt wurde.
  Jede Datei ist nur für dich lesbar (Modus 0600) und erscheint erst,
  wenn sie vollständig ist.
- **Nur lesen.** Ein Telefon, dessen Verbindungsprofil als Produktion
  markiert ist, und jedes Telefon im paranoiden Sicherheitsmodus wird nur
  gelesen: kein Senden, kein Löschen, kein Markieren, kein
  Wiederherstellen, keine Installation der Begleit-App.
- **Wurde sie gesendet?** Ein Versand ist sein Leben lang eine Nachricht:
  Beim Druck auf *Senden* bekommt er eine Kennung, seine Sprechblase
  erscheint (auch bei *Neue Nachricht*), und er wird im Postausgang des
  Telefons auf diesem Rechner notiert, bevor irgendetwas hinausgeht – erst
  dann wird das Textfeld geleert. *Anhalten* hält einen Versand an, der
  noch nicht hinausging: Er erreicht das Telefon nie, und sein Text kommt
  zurück. Ist das Ende eines Versands unklar (Kabel gezogen, während er
  hinausging, Antwort verloren, unterwegs angehalten), zeigt die Nachricht
  **?** „vielleicht gesendet", ein Hinweis über dem Textfeld sagt es, und
  axross fragt das Telefon nach der Kennung (sofort, nach dem
  Wiederverbinden, nach einem Neustart von axross), bis es antwortet – nie
  „nicht gesendet" für eine Nachricht, die hinausgegangen sein kann. Die
  Begleit-App merkt sich die Kennungen ihrer Versände 24 Stunden, auch
  über ihre eigenen Neustarts, und lehnt eine Kennung ein zweites Mal ab;
  ein erneuter Versuch kommt also nie doppelt an. Jeder Fehler, nachdem
  ein Versand übergeben war – welcher Art auch immer –, heißt „?"; „nicht
  gesendet" heißt es nur bei einer Ablehnung, die das Telefon antwortete,
  oder wenn er nachweislich nie hinausging. „Das Telefon hat sie nie
  bekommen" gilt nur auf den eigenen Beweis der Begleit-App (0.1.3: keine
  Sendung dieser Verbindung wurde je aus ihrem Speicher entfernt – ohne
  jede Uhr, eine springende Telefonuhr kann es also nicht vortäuschen) und
  erst, wenn es zweimal mit mindestens drei Sekunden Abstand gesagt wurde;
  dann sendet *Erneut senden* sie unter ihrer eigenen Kennung. Ein
  Empfänger, den das Netz ablehnte, und eine Nachricht, über die das
  Telefon nichts mehr sagen kann (eine ältere Begleit-App, App-Daten
  gelöscht, älter als ein Tag, ein Bluetooth-Versand mit unklarem Ende –
  auch einer, der nach seinem Beginn mit einem Fehler endete), wird nur
  als *neue* Nachricht nach einer Frage erneut gesendet – schau vorher auf
  dem Telefon nach. Über Bluetooth zeigt ein halb angehaltener Versand
  jeden Empfänger, wie er ist: gesendet, ? oder nicht gesendet. Ein
  Versand, der beim Schließen des Fensters noch hinter einem anderen
  wartete, ging nicht hinaus: Das nächste Fenster des Telefons zeigt ihn
  als nicht gesendet, mit *Erneut senden*. Nur ein solcher Versand – einer,
  den dieses Fenster eingereiht hat – wird durch das Schließen „nicht
  gesendet"; einer, den ein früheres Fenster unterwegs ließ, behält seinen
  Stand und wird erneut erfragt. Eine nicht gesendete Nachricht bleibt, in
  ihrem Gespräch und im Postausgang, bis du sie erneut sendest oder
  vergisst: Die Gesprächsliste markiert ihr Gespräch mit *Nicht gesendet*,
  und der Hinweis über dem Textfeld zählt sie, mit *Anzeigen*. Jeder Versand
  geht durch dieselben Prüfungen, auch die Frage bei mehreren Empfängern
  und *Erneut senden* (nur für SMS: die Bilder einer MMS gingen verloren).
  Der Zähler teilt wie Android: nie mitten in einer Flagge, einer
  Emoji-Folge oder einem Buchstaben mit seinen Akzenten.
- **Benachrichtigungen** kommen höchstens alle fünf Sekunden („12 neue
  Nachrichten, von …"); Kontaktfotos und MMS-Bilder werden im Hintergrund
  geladen, eines nach dem anderen. Nur JPEG, PNG, GIF, WebP und BMP werden
  dekodiert, erkannt an ihren ersten Bytes (nie am angegebenen Typ: ein
  SVG-, svgz- oder PDF-„Bild" wird nie gezeichnet); ein JPEG über 40
  Megapixel, ein anderes Bild über 12 oder eine Datei über 32 MB zeigt
  Initialen oder einen Platzhalter.
- **Der Postausgang.** Die Versände, deren Ende noch nicht feststeht,
  liegen in `~/.config/axross/messages-outbox/` (ein Ordner je Telefon,
  Modus 0700, mit einer Datei je Versand, nur für dich lesbar, Modus 0600)
  mit Empfängern und Text, damit eine Nachricht, die vielleicht nicht
  hinausging, beim Schließen von axross nicht verloren geht – sie wird
  beim Druck auf *Senden* geschrieben, bevor sie hinausgeht (im
  Hintergrund: Das Fenster wartet nie auf die Platte; das Textfeld behält
  den Text, bis die Datei steht). Die Datei eines Versands verschwindet,
  sobald sein Ende feststeht oder du *Diese Nachricht vergessen* wählst;
  einer mit offenem Ende, oder einer, der nicht gesendet wurde und um den
  du dich nicht gekümmert hast, wird nie von selbst entfernt, was auch
  immer die Uhr des Rechners sagt. Zwei axross-Fenster oder -Prozesse
  überschreiben nie die Versände des anderen; hält ein anderes axross den
  Postausgang eines Telefons länger als fünf Sekunden (angehalten,
  hängend), sagt *Senden* es und sendet nichts. Eine Datei, die sich nicht
  lesen lässt, wird beiseitegelegt (Endung `.corrupt`), und jedes Fenster
  sagt es, bis du *Ausblenden* wählst (sie bleibt, als `.corrupt.seen`);
  Reste eines Absturzes werden beim Öffnen entfernt, und Versände unter
  einer älteren Begleit-App desselben Telefons – desselben nach seiner
  eigenen Gerätekennung, nicht nur nach Modell und Seriennummer – werden
  übernommen.
- **Namen, Nummern und Texte verbergen** (Menü *Nachrichten*,
  Strg+Umschalt+P): ein Präsentationsmodus für Bildschirmfotos und
  geteilte Bildschirme – alle heißen „Kontakt 1", „Kontakt 2", keine
  Fotos, Texte als Punkte, Anhänge nur mit ihrer Art; das Empfängerfeld
  zeigt Punkte und schlägt keine Kontakte vor, der Entwurf wird nicht
  gezeichnet (auch unter den Themes von axross), *Text kopieren* ist aus, Suchergebnisse, Fragen, offene
  Export-Dialoge und Desktop-Benachrichtigungen nennen niemanden. Er gilt für jedes
  Nachrichten-Fenster und bleibt an, bis du ihn ausschaltest (Einstellung
  `messages_private`).
- **Nur lesen** wird bei jeder Änderung neu geprüft: Der paranoide Modus,
  bei offenem Fenster eingeschaltet, gilt sofort.
- **Nichts verlässt den Rechner.** Nachrichten und Kontakte werden nie
  protokolliert (Log-Bereich *Nachrichten*, der nur Zahlen und
  Fehlercodes schreibt) und nirgends hingeschickt; die einzige
  Netzwerknutzung ist der Download der Begleit-App, wenn du ihn willst.

**Über USB (ADB): die Begleit-App.** Android lässt einen Rechner SMS über
ADB nur auf manchen Builds lesen und nie senden. *axross-android-companion*
(eine Open-Source-App des axross-Projekts) hält die SMS- und
Kontakt-Berechtigungen auf dem Telefon und spricht mit axross über einen
abstrakten lokalen Socket, den nur ADB erreicht – sie nimmt nur den
Shell-Benutzer (ADB) oder root an, nie eine andere App, und kein TCP-Port
wird geöffnet. Beide Seiten beweisen sich: axross startet den Dienst der
Begleit-App mit einem frischen geheimen Token (`am start-foreground-service
… --es token`; den Dienst kann nur die Shell starten, keine App), und die
Begleit-App muss in ihrer ersten Antwort zeigen, dass sie es kennt (ein
HMAC über zwei Zufallszahlen), bevor axross ihr irgendetwas schickt – eine
App, die den Namen des Sockets belegt hat, wird abgewiesen, ebenso eine,
die jedes Token ablehnt. Bevor axross der App Berechtigungen erteilt, sie
startet, sich mit ihr verbindet oder ihr ein Token gibt – vor jedem neuen
Token wieder, auch Stunden später –, prüft es, dass die App unter dem
Namen der Begleit-App die Begleit-App *ist*: Ihre APK ist Byte für Byte
die Veröffentlichung, an die axross gebunden ist (oder eine früher
gebundene oder deine eigene APK unter `messages_companion_apk`). Alles
andere – wer auch immer es signiert hat – bekommt keine Berechtigung;
installiere die Begleit-App dann aus axross neu. Der Debug-Build (`io.github.c0decave.axross.companion.debug`)
zählt nur mit der Einstellung `messages_companion_debug` auf `true` in
`settings.json`. Das Fenster zeigt, was die Begleit-App braucht:

- *nicht installiert* – **Begleit-App installieren…** installiert die
  Veröffentlichung, an die dieses axross gebunden ist (über ihren Tag, nie
  „die neueste"): Ihre SHA-256 muss die in axross eingebaute sein, und
  `SHA256SUMS` der Veröffentlichung und GitHubs Digest müssen stimmen; die
  zwischengespeicherte APK wird vor jeder Installation noch einmal geprüft.
  Die Einstellung `messages_companion_apk` nennt stattdessen eine eigene
  APK (Entwicklung: nicht gegen die Bindung geprüft, das Fenster sagt es).
  Dann `adb install` und `pm grant`;
- *braucht Berechtigungen* – **Berechtigungen erteilen** (`pm grant`);
  was das Telefon über ADB ablehnt (bei manchen Herstellern
  „USB-Debugging (Sicherheitseinstellungen)") erteilst du in der App:
  **App auf dem Telefon öffnen**;
- *verbunden* – axross startet den Dienst der Begleit-App
  (`am start-foreground-service`; wo Android das ablehnt, über die
  Start-Activity der Begleit-App, die nur die Shell öffnen darf); er zeigt
  auf dem Telefon „axross is connected" und endet fünf Minuten nachdem das
  letzte Fenster schloss.

**Updates der Begleit-App vom Computer.** Die Begleit-App hat keine
Internet-Berechtigung; axross sucht für sie auf GitHub nach einer neueren
Veröffentlichung. **Nachrichten ▸ Nach Updates der Begleit-App suchen**
fragt sofort; verbindet sich ein Telefon, fragt axross von selbst höchstens
einmal am Tag, und nur wo seine eigene Update-Suche beim Start laufen darf
(nicht mit `AXROSS_NO_UPDATE_CHECK=1`, abgeschalteter Suche in den
Einstellungen, einem Distributionspaket oder im paranoiden Modus). Eine
Veröffentlichung wird nur genommen, wenn ihre `SHA256SUMS.sig` mit dem in
axross eingebauten Veröffentlichungsschlüssel der Begleit-App gültig ist,
ihre `SHA256SUMS` genau ihre Version nennt
(`# axross-android-companion X.Y.Z`) und die APK, die APK diese SHA-256
(und GitHubs Prüfsumme) hat und mit dem Zertifikat der Begleit-App signiert
ist. Sie liegt im privaten Zwischenspeicher von axross und wird bei jeder
Verwendung neu geprüft; ein Telefon mit ihr gilt danach auch für
Nachrichten als Begleit-App. Das Fenster sagt dann **Update verfügbar:
Begleit-App X → Y** mit **Companion aktualisieren…** (`pm install -r`, nie
ein Downgrade, nie dieselbe Version). Eine installierte Begleit-App, die mit
einem anderen Schlüssel signiert ist, lässt sich nicht aktualisieren: Das
Fenster sagt, sie auf dem Telefon zu deinstallieren und die Begleit-App neu
zu installieren – axross deinstalliert nie von selbst. Mit **Nachrichten ▸
Begleit-App automatisch aktualisieren** (Einstellung
`messages_companion_auto_update`, aus ab Werk) wird eine geprüfte neuere
Begleit-App von selbst installiert, wenn sich das Telefon verbindet – erst
wenn im Fenster nichts läuft (kein Senden unterwegs, nichts getippt, keine
offene Anfrage), und das Fenster sagt es danach.

Als gelesen markieren und Löschen brauchen die Begleit-App als
Standard-SMS-App des Telefons (Androids Regel; nur ein Tippen am Telefon
macht sie dazu). Willst du eines davon, sagt es das Fenster und bietet
**Standard-Apps auf dem Telefon öffnen** und **Erneut prüfen**. **Solange
die Begleit-App die Standard-SMS-App ist, werden ankommende MMS nicht
empfangen und Chat-Nachrichten (RCS) bleiben aus** – mach deine eigene
Nachrichten-App gleich danach wieder zum Standard; das Fenster sagt es,
solange die Begleit-App die Rolle hat. Eine Wiederherstellung
macht die Begleit-App für ihre Dauer zum Standard, und das Telefon
erinnert dich, zurückzuwechseln. **Ohne die Begleit-App** (*Ohne sie lesen*) werden die
Nachrichten über `content query` gelesen, wo Android die Shell lässt, und
*Senden* wird zu *Auf dem Telefon öffnen*: Die SMS-App des Telefons öffnet
sich mit Nummer und Text, und am Telefon tippt jemand auf Senden.

**Über Bluetooth: MAP und PBAP.** Ein gekoppeltes Telefon wird über den
OBEX-Dienst von BlueZ erreicht (`obexd`, Paket `bluez-obexd` oder Teil
von `bluez`): Message Access (MAP) listet, liest und sendet
(*PushMessage*) die Nachrichten, markiert sie gelesen und löscht sie;
Phone Book Access (PBAP) liest die Kontakte mit ihren Fotos. Auf dem
Telefon braucht es keine App; das Telefon fragt einmal, ob dieser Rechner
seine Nachrichten und Kontakte sehen darf (bei Android:
Bluetooth-Einstellungen → der Rechner → *SMS* und *Kontakte* erlauben).
MAP kennt keine Unterhaltungen – axross gruppiert die Nachrichten nach
dem Gegenüber – und keine Zustellbestätigung: ✓ heißt, das Telefon hat
die Nachricht übernommen. Das Fenster nennt, was fehlt: kein obexd, das
Telefon nicht gekoppelt, kein Message Access auf dem Telefon.

#### Format der Nachrichten-Sicherung

Eine Sicherung ist die Sicherungsdatei des Begleit-Protokolls: **JSON
Lines**, UTF-8. Zeile 1 ist der Kopf,

```json
{"format": "axross-sms-backup", "version": 1, "created": 1764150000000, "device": {"label": "Pixel 7 · 1A2B3C4D · USB"}, "app_version": "0.1.0", "transport": "adb"}
```

danach ein Nachrichten-Objekt je Zeile, genau wie das Protokoll der
Begleit-App es beschreibt (ihre docs/PROTOCOL.md, Abschnitt 6): `kind`
(`sms` oder `mms`), `id`, `thread_id`, `date` und `date_sent`
(Millisekunden seit 1970, UTC), `box` (`inbox`, `sent`, `draft`,
`outbox`, `failed`, `queued`), `read`, `sub_id`; eine SMS hat `address`,
`body` und `status` (`none`, `complete`, `pending`, `failed`); eine MMS hat
`addresses` (`address`, `role`: `from`, `to`, `cc`, `bcc`), `subject`,
`text` und `parts` (`part_id`, `mime`, `name` und die Daten als
`"data": {"base64": "...", "mime": "..."}`). Eine über Bluetooth gemachte
Sicherung hat dieselbe Form (ihre ids sind durchnummeriert). Unbekannte
Felder soll ein Leser übergehen.

## Mitgelieferte Extensions

axross bringt Extensions in `resources/extensions/` mit; jede ist zu
Beginn ausgeschaltet, und *Extensions → Extensions verwalten…* schaltet
sie ein und aus. Ein Symbolleisten-Knopf (Media Player, Ordner-Treemap,
Laufwerksübersicht) und die Einträge *Tools → Audio → Audio-Mixer*, *Tools → Geräte →
Bluetooth* und *Tools → Geräte → Systeminformationen…* bieten an, ihre Extension
einzuschalten, wenn sie aus ist. Media Player, Chat, Bluetooth und
Audio-Mixer beschreibt *Editoren und Viewer*, Agent Stats das *Agent-Dock*.
Die übrigen: Laufwerksübersicht und Markdown Preview sind Panels,
Checksum Manifest (*SHA256SUMS erstellen*), Forensic Tools (Disk-Images:
Hashes, qemu-img, The Sleuth Kit, TestDisk, PhotoRec) und VirtualBox
bringen Einträge im Kontextmenü. Wie Extensions vertraut, pausiert und
geschrieben werden – und welche `api` sie bekommen – steht in
[EXTENSIONS.md](EXTENSIONS.md) (englisch). Eine Extension, die `sys.exit()`
aufruft, wird als fehlgeschlagen gezeigt; sie beendet axross nie.

### Arcade

*Extensions → Arcade…* öffnet ein Fenster mit axross' eigenen vier
kleinen Spielen: **Byte Chase** (jedes Bit eines Labyrinths einsammeln,
während vier Daemons dich jagen; ein Root-Schlüssel dreht sie eine Weile
um), **Tilt Maze** (100 Level in 10 Welten auf einem isometrischen Brett,
die Leertaste springt über die Daemons und Gruben), **Rockfall** (40
Höhlen in 5 Welten: unter fallenden Felsen nach Kristallen graben, dann
rechtzeitig den Ausgang erreichen) und **Trail Runner** (Fahrer ziehen
Mauern hinter sich her; 1-3 Computerfahrer oder zwei Spieler an einer
Tastatur, die Leertaste gibt Schub). Die Spiele blitzen nie rot: Wird
Byte gefangen, dunkelt der Bildschirm ab, und nichts blinkt öfter als
dreimal pro Sekunde. In der Auswahl wählen die Pfeile oder
W A S D, Eingabe oder ein Klick startet; ein Spiel bietet *Bei Level 1
beginnen*, *Bei Level n weitermachen* und einen *Weltcode*, der eine schon
erreichte Welt öffnet. Im Spiel: Pfeile oder W A S D lenken, `P` pausiert,
`M` schaltet stumm, `R` beginnt nach dem Spielende neu, Esc geht zurück zur
Auswahl und schließt von dort das Fenster. Jedes Level wird erzeugt, Musik
und Klänge werden synthetisiert und folgen der Ausgabe des Audio-Mixers;
Bestwerte und Fortschritt liegen in `~/.config/axross/arcade.json` und
`arcade-progress.json`.

### Ordner-Treemap

Ein Panel (der Symbolleisten-Knopf *Ordner-Treemap* oder *Extensions →
Ordner-Treemap*), das den Ordner des aktiven Panes als Kästen zeichnet,
deren Fläche die Größe ist: Dateien und Unterordner, die Unterordner im
Hintergrund über die Verbindung summiert – höchstens 20 000 Einträge und
12 Ebenen, Links auf Ordner werden nicht verfolgt. Eine Summe, die dort
aufhörte, markiert der Tooltip mit *(at least)*; er nennt den Kasten und
seine Größe. Ein Doppelklick auf einen Ordner-Kasten öffnet ihn im Pane;
wer einen Ordner verlässt, bevor sein Durchlauf fertig ist, beendet
diesen Durchlauf. Die Pause-Taste in der Titelleiste des Panels lässt es
dem Pane nicht mehr folgen.

### Entropy Heatmap

Eine Datei rechts anklicken → *Entropie-Heatmap…*: die Shannon-Entropie
jedes 4-KiB-Blocks ihrer ersten 16 MiB als Farbstreifen – blau für Text,
Tabellen und Padding, rot für komprimierte oder verschlüsselte Daten –
mit dem Durchschnitt und dem höchsten Wert in Bit pro Byte und einem
Urteil (*durchgehend komprimiert oder verschlüsselt*, der Anteil solcher
Blöcke, *niedrige Entropie* oder *gemischter Inhalt*). Die Datei wird im Hintergrund
über ihre Verbindung gelesen, entfernte Dateien gehen also auch.

### Backup Repositories

Rechtsklick auf einen Ordner (oder auf nichts, für den gezeigten Ordner)
→ *Backup-Repository-Info…* sagt, was ein **restic**-, **Borg**- oder
**duplicity**-Repository enthält, ohne Passwort und auf jedem Backend,
allein aus seinem Aufbau: bei restic die Zahl der Snapshots, Schlüssel,
Indizes und Pack-Ordner; bei Borg die Klartext-`config` (Version, ID,
Segment-Einstellungen, append-only, repokey oder keyfile) und die Zahl
der Segmente; bei duplicity jede Backup-Kette mit ihren vollen und
inkrementellen Backups, deren Zeiten, Volumes, Größe und
Verschlüsselung. *Unlock…* fragt nach dem Passwort (und einer
Borg-Schlüsseldatei, wenn das Repository eine hat) und listet die
Snapshots oder Archive über das Werkzeug selbst (`restic snapshots`,
`borg list`, `duplicity collection-status`) – nur lokale Repositories.
Das Passwort geht in die Umgebung des Werkzeugs oder an die Eingabe von
gpg, nie auf eine Kommandozeile, und wird nicht gespeichert; ins
Repository wird nichts geschrieben.

### Image Batch

Bilder wählen (`.png .jpg .jpeg .webp .bmp .gif .tif .tiff`), Rechtsklick
→ *Bilder skalieren / umwandeln…*: die längste Kante in Pixeln (0 behält die
Größe; nie vergrößert) und das Format (PNG, JPEG oder WebP). Die Kopien
landen in einem Unterordner `resized`, als `name (2).jpg`, wenn ein Name
vergeben ist – nichts wird überschrieben, die Originale bleiben
unberührt. Fotos werden zuerst nach ihrer EXIF-Ausrichtung aufgerichtet;
ein JPEG bekommt transparente Stellen auf Weiß. Bilder über 64 MiB und
Dateien, die kein Bild sind, werden übersprungen und gezählt. Geht auf
jedem Backend; das Pane lädt neu, wenn der Stapel fertig ist.

### Systeminformationen

**Systeminformationen** (mitgelieferte Extension, **Tools → Geräte →
Systeminformationen…** bietet an, sie einzuschalten; danach auch *Extensions →
Systeminformationen…*) – ein Fenster mit allem über den Rechner, auf dem
axross läuft. *Übersicht*: Name, Hersteller, Modell und OS des Rechners
mit seinen Eckdaten (CPU-Threads, Speicher, Storage, Displays), und
Kacheln mit Ringen für CPU-Last, Speicher, Swap, das Root-Dateisystem
und den Akku (Ladung und Health), die heißesten Temperaturen auf einer
Farbskala (grün bis 60 °C, gelb, orange ab 80 °C oder der eigenen
High-Marke des Sensors, rot ab 90 °C oder Critical), Grafik mit den
angeschlossenen Displays und die Netzwerk-Interfaces mit ihrem
Live-Durchsatz; CPU und Speicher haben eine Sparkline der letzten zwei
Minuten. Ein Klick auf eine Kachel öffnet ihre Seite. Die Liste links
hat je eine Seite für *CPU* (Last je logischer CPU, P- und E-Cores,
Frequenzen, Caches, Befehlssatz-Features als Chips, die Sicht des
Kernels auf die CPU-Vulnerabilities), *Arbeitsspeicher* (belegt, Cache und frei
als ein Balken, Swap), *Speicher* (ein Balken je Disk mit ihren
Partitionen, Mount-Points und Belegung; Disks und Dateisysteme als
Tabellen), *Grafik & Bildschirme* (Adapter, Ausgänge mit Name,
Auflösung, Bildrate und Größe des Monitors aus seiner EDID, eine Skizze
der Bildschirme), *Netzwerk* (Interfaces mit Art, Zustand, Speed oder
WLAN-Signal, Treiber und Traffic; Bluetooth-Adapter; Funkschalter),
*Audio* (Soundkarten, Codecs, PCM-Devices), *USB & Peripherie* (der
USB-Baum und die Eingabegeräte), *PCI* (der PCI-Baum, Namen aus
`pci.ids`), *Akku & Strom*, *Sensoren* (Temperaturen, Lüfter,
Spannungen), *System & Betriebssystem* (Hersteller, Modell, Firmware, Secure Boot,
Kernel, Desktop, Versionen) und *Virtualisierung* (Bare Metal, eine
virtuelle Maschine oder ein Container, mit den Indizien). Alles wird
ohne root und ohne ein Programm zu starten aus `/proc` und `/sys`
gelesen (unter Windows und macOS weniger: was Python und das optionale
psutil sagen); jede Quelle hat eine Frist, und ein Abschnitt, der sich
nicht lesen lässt, sagt warum – die anderen warten nicht darauf. Das
Suchfeld (`/`) filtert alle Seiten zugleich, die Liste zählt die
Treffer je Seite. *Abschnitt kopieren*, *Alles kopieren* und *Bericht speichern…* (Text
oder JSON) exportieren das Gesammelte; *JSON-Export* speichert alles als
JSON-Datei oder kopiert alles bzw. die gezeigte Seite als JSON (jeder
Wert, jede Tabelle, jeder Rohwert). Seriennummern, MAC- und
IP-Adressen und UUIDs sind auf dem Bildschirm und in jeder Kopie
verborgen, bis *Kennungen zeigen* angehakt ist – solche Berichte landen
oft öffentlich. Live-Werte werden einmal pro Sekunde gelesen, solange
das Fenster zu sehen ist, nie im Hintergrund; *Aktualisieren* sammelt alles
neu. Das Fenster behält seine Größe.

## Übertragungs-, Terminal- und Log-Dock

- Der untere Streifen hat drei Tabs: **Übertragungen**, **Terminal**,
  **Log**. Jeder flasht bernsteinfarben, wenn off-screen etwas
  passiert (Transfer-Status, Shell-Output, Log-Zeile). Klick raist
  + cleart.
- Rechtsklick auf eine Übertragung für **Abbrechen** (diesen Job),
  **Wiederholen** (einen fehlgeschlagenen oder abgebrochenen Job) und
  **Zielordner öffnen**.
- Das Log-Dock filtert nach Level und nach Area: *Bereiche* neben dem Level
  ist eine Liste der Logging-Areas zum Anhaken (eine Area nimmt ihre
  Sub-Areas mit; *Sonstige* ist alles außerhalb, *Alle Bereiche* der Default).
  Beide Filter zeigen die bisher empfangenen Zeilen neu. Was überhaupt
  geloggt wird, steht in *Bearbeiten → Einstellungen… → Logging* (siehe
  [Logging](#logging)).
- Das Terminal (Dock und Terminal-Pane) ist ein VT100-/xterm-Screen:
  Carriage Return, Cursor-Bewegungen, Erase, Scroll-Regionen und der
  Alternate Screen funktionieren, also stehen zsh-Prompts,
  Zeilen-Editing, `less`, `top` und Editoren an der richtigen Stelle.
  Die Terminal-Größe der Shell ist die Größe der Terminal-Fläche und
  folgt jedem Resize (`stty size` zeigt sie). Farben werden nicht
  angezeigt. Bilder von Programmen und andere lange Steuer-Strings
  (imgcat, Sixel, eine große OSC-52-Kopie) werden verworfen und erscheinen
  nie als Text; wer über die Hälfte eines breiten Zeichens schreibt,
  löscht es ganz, wie in xterm.
- Tasten im Terminal gehen an die Shell: Strg+Buchstabe (auf macOS die
  Control-Taste), Funktionstasten, Pfeile und Editiertasten – Strg+W,
  Strg+Q oder F6 schließen dort also keine Pane, beenden axross nicht
  und verschieben keine Dateien. Alt+Taste wirkt als Meta (Alt+B, Alt+F,
  Alt+. erreichen die Shell, außer wo axross einen Alt-Shortcut hat wie
  Alt+Links / Rechts), auch Umschalt+Tab und Strg / Umschalt mit den
  Pfeiltasten erreichen sie. Einfügen mit Strg+Umschalt+V (macOS:
  Command+V), Mittelklick oder Kontextmenü; der Text geht an die Shell.
  Eine Shell, die Bracketed Paste verlangt (bash 5.1+, zsh, fish), bekommt
  ihn als eine Eingabe, statt ihn Zeile für Zeile auszuführen. Ein großes
  Einfügen in eine beschäftigte Shell – lokal, über SSH oder unter
  Windows – wartet in einer Warteschlange (bis 16 MiB) und geht hinaus,
  sobald die Shell liest; das Fenster friert nie ein.
  Command-Shortcuts auf macOS und die Zoom-Tasten bleiben bei axross.
- **Shell-Verlauf** bestimmt, was die Shell eines Terminals von ihren
  Befehlen behält: *Aus* (nichts: keine Verlaufsdatei, Pfeil hoch und
  Strg+R holen nichts zurück), *Nur Session* (Pfeil hoch,
  Pfeil runter und Strg+R funktionieren in dieser Shell, auf die Platte
  kommt nichts – keine Verlaufsdatei, kein `less`-Verlauf, und der Verlauf
  früherer Sitzungen wird nicht gezeigt) oder *Vollständig* (der eigene
  Verlauf der Shell, gespeichert wie sonst: Pfeil hoch und Strg+R finden
  auch die Befehle früherer Sitzungen; der Standard für lokale und
  Remote-Shells, wie in jedem Terminal und mit `ssh host`). Die beiden Standards stehen unter *Bearbeiten → Einstellungen…
  → Terminal* (*Lokale Shells*, *Remote-Shells*), eine Wahl für beide im Menü *Shell-Verlauf* am
  Pfeil des Buttons Terminal öffnen, unter *Weitere ▸* im Rechtsklick eines
  File-Panes und im Rechtsklick eines Terminals oder in der Liste *Verlauf* des
  Terminal-Panels; er gilt für die Shells, die danach starten, und der
  Titel des Terminals (der Status des Panels) sagt, welchen eine Shell hat.
  Das eigene `shell_history` einer gespeicherten Verbindung (`off`,
  `session`, `full`; das ältere `suppress_shell_history`: `false` ist
  Vollständig) gilt für ihre Terminals. Eine lokale Shell bekommt die Form
  für bash, zsh, fish oder PowerShell; eine entfernte Shell ist nicht
  bekannt und bekommt die POSIX-Form (bash, zsh, ksh, dash, busybox sh).
  Siehe [OPSEC.md](OPSEC.md#shell-history-in-terminals).
- **Eine Shell startet wie in jedem Terminal.** Drei Schalter unter
  *Bearbeiten → Einstellungen… → Terminal*, alle standardmäßig an, gelten
  für die danach gestarteten Shells:
  - *Shells wie bei einer normalen Anmeldung starten*: Eine lokale Shell
    liest ihre Startdateien (bash `~/.bashrc`, zsh `~/.zshrc`, fish
    `config.fish`; auf macOS ist sie eine Login-Shell, wie Terminal.app
    sie startet), eine Remote-Shell ist die Login-Shell des Servers, wie
    `ssh host` sie öffnet – Aliase, Prompt und Vervollständigung sind da.
    Aus: keine Startdateien (bash `--noprofile --norc`, zsh `-f`, fish
    `--no-config`, sh ohne `ENV`), und eine lokale Shell bekommt eine
    saubere Umgebung (nur wer du bist, `PATH`, die Sprache und die
    Anzeige).
  - *Farben wie in meiner Shell*: `TERM=xterm-256color` und
    `COLORTERM=truecolor` (bei SSH in der PTY-Anfrage und als
    `env`-Anfrage, die ein Server übernimmt, wo sein `AcceptEnv` sie
    nennt), und das Terminal zeichnet die 16, 256 und 24-Bit-Farben, Fett
    (die 8 Grundfarben hell), Kursiv, Unterstreichung, Durchstreichung
    und invertierte Darstellung in der Palette von GNOME Terminal (Tango):
    `ls --color`, ein farbiger Prompt, `git diff`, vim, htop und top sehen
    aus wie anderswo. Aus: `TERM=xterm` und Text ohne Farben, wie vor
    0.15.187.
  - *Alt+Buchstabe geht an die Shell*: Alt+B, Alt+F und Alt+. kommen bei
    der Shell an (ein Wort zurück, ein Wort weiter, das letzte Argument).
    Aus: Alt+Buchstabe öffnet die Menüs des Fensters (Alt+F: Datei).
    Alt+Links / Alt+Rechts bleiben Zurück und Vor. (macOS: Option tippt
    Zeichen; dort nicht verfügbar.)
  Die Farben und die Alt-Taste ändern sich beim Speichern der
  Einstellungen auch in den offenen Terminals. Ohne `$SHELL` gestartet,
  startet ein lokales Terminal deine Login-Shell aus `/etc/passwd`
  (es startete `/bin/sh`, auf Debian dash, ohne Zeilenbearbeitung; wer
  nur in LDAP oder SSSD steht, bekommt weiter `/bin/sh`).
- Während eines Datei-Drags über einer Pane bekommt die Zeile, in die
  der Drop geht, einen Rahmen, und ein Hinweis am Cursor nennt den
  Ordner: *Nach … verschieben* oder mit Strg *Nach … kopieren*. Die Zeile `..` ist
  der Ordner darüber.

## Scripting & eingebettete REPL

axross liefert ein kuratiertes Python-Surface (``axross.*``) mit
124 öffentlichen Namen (113 Funktionen + 11 Klassen: die Result-Typen
der Network-, Grep- und Archiv-Helper, NonInteractiveError). Drei Wege zum
gleichen Surface:

- **Console-Dock** (View-Menü) – REPL mit Multi-Line-Input,
  History, Tab-Completion, Seitenpanel mit jeder Funktion + Docstring.
  Tab vervollständigt dort, deshalb bringt **Esc** den Fokus zurück ins
  Datei-Pane. Ein eingefügter Block aus mehreren Anweisungen läuft
  Anweisung für Anweisung, wie am Prompt; der erste Fehler hält den Rest
  an. Die History behält so einen Block als einen Eintrag, und die
  Pfeiltaste nach oben holt ihn nach einem Neustart ganz zurück.
- **Headless** – ``axross --script myscript.py`` führt dein
  Python im selben Namensraum aus; ideal für Cron/CI/Batches.
  Wörter nach der Datei sind ``sys.argv[1:]`` des Skripts
  (``axross --script mirror.py /srv/data``); der Security-Mode
  paranoid, auch wenn in den *Einstellungen* gewählt, verweigert es.
- **MCP** – wenn ``--mcp-allow-scripts`` gesetzt ist, ist das
  Surface auch über MCP-Tool-Calls erreichbar.
- **Hilfe → Scripting-Leitfaden** – der Scripting-Leitfaden in axross
  (SCRIPTING_de.md, in der Sprache der Oberfläche, wo es eine Fassung
  gibt) und auf dem zweiten Tab die API-Referenz (der Text von
  `axross.docs()`), mit Inhaltsverzeichnis und Suchfeld (Eingabe findet
  den nächsten Treffer).

Quick examples:

```python
b = axross.localfs()
items = b.list_dir("/var/log")[:10]
hits = axross.grep(b, "/var/log", r"kernel:.*panic")

src = axross.open("my-sftp")           # benannt per Connection Manager
axross.copy(src, "/etc/hosts", axross.localfs(), "/tmp/hosts.bak")

probe = axross.http_probe("https://example.com")
ips = axross.dns_resolve("example.com")
```

### Die API durchsuchen

- ``axross.help()`` – Cheat-Sheet nach Kategorie.
- ``axross.docs("backend")`` / ``axross.docs("scripts")`` /
  ``axross.docs("slash")`` – Markdown-Referenz pro Thema.
- Tab-Completion auf ``axross.<TAB>`` in der REPL.
- ``docs/SCRIPTING_REFERENCE.md`` – jedes Verb und jede Result-Klasse mit
  voller Signatur und Docstring.

### REPL-Slash-Commands

| Befehl | Wirkung |
|---|---|
| ``.help`` | Slash-Commands auflisten |
| ``.scripts`` | Gespeicherte Skripte in ``~/.config/axross/scripts/`` |
| ``.save <name>`` | Den in DIESER Sitzung abgeschickten Code speichern; ein vorhandenes Skript gleichen Namens wird nie ersetzt (erst ``.delete``), auch keins, dessen Name sich nur in Groß-/Kleinschreibung unterscheidet |
| ``.load <name>`` | Den Code eines gespeicherten Skripts ausgeben |
| ``.run <name>`` | Ein gespeichertes Skript im laufenden Namensraum ausführen |
| ``.delete <name>`` | Ein gespeichertes Skript entfernen |
| ``.open`` | Den Pfad des Skript-Ordners ausgeben |

### Proxy in Skripten

``axross.open(profile_name)`` und ``axross.open_url(url, **kw)`` reichen
die Proxy-Einstellungen durch dieselbe ConnectionManager-Logik wie die GUI.
``open()`` liest sie aus dem gespeicherten Profil; ``open_url()`` nimmt sie
als Keyword-Argumente:

```python
b = axross.open_url(
    "sftp://alice@gateway.example.com/",
    password="hunter2",
    proxy_type="socks5",          # "socks5" / "socks4" / "http" / "https" (+ "+ntlm" ...)
    proxy_host="proxy.example.com",
    proxy_port=1080,
    proxy_username="puser",       # optional
    proxy_password="ppass",       # optional
)
```

Ist `proxy_type` nicht `"none"`, sind `proxy_host` und ein `proxy_port`
ungleich 0 Pflicht. Ein halb konfigurierter Proxy schlägt fehl, statt
direkt zu verbinden. Ohne `proxy_*`-Keyword nimmt `open_url` den
Standard-Proxy aus *Tools → Netzwerk & Proxy…* (seine Bypass-Liste und das
PAC-Skript gelten); ein PAC-Skript, das sich nicht auswerten lässt, wirft
`ProxyResolutionError`, statt direkt zu verbinden. Welche Backends den Proxy
unterstützen und welche nicht (UDP, Kernel-/USB-Transporte, lokale
Backends) steht in **[USAGE.md](USAGE.md)** (EN) und
**[PROXY_SUPPORT.md](PROXY_SUPPORT.md)**.

### Kategorien (jeder öffentliche Name: `axross.api_schema()`)

| Gruppe | Verben |
|---|---|
| Verbinden / Backend | ``open``, ``open_url``, ``localfs``, ``ramfs``, ``list_backends``, ``available_backends`` |
| Profile | ``list_profiles``, ``get_profile``, ``save_profile``, ``delete_profile`` |
| Datei-I/O | ``copy``, ``move``, ``checksum``, ``read_bytes`` / ``write_bytes`` / ``read_text`` / ``write_text``, ``hash_bytes`` / ``hash_file`` |
| Krypto / Archive | ``encrypt``, ``decrypt``, ``extract_archive``, ``is_archive``, ``archive_inspect`` |
| Bookmarks | ``list_bookmarks``, ``add_bookmark``, ``remove_bookmark`` |
| Skripte | ``script_dir``, ``list_scripts``, ``save_script``, ``load_script``, ``delete_script``, ``run_script`` |
| Pro Protokoll | ``find_tftp_files``, ``slp_discover``, ``nntp_post``, ``git_push``, ``exec``, ``interactive_shell``, ``query``, ``tables``, ``imap_search`` / ``imap_move`` / ``imap_set_flags``, ``share``, ``ldap_search`` |
| DNS / Netz | ``dns_resolve`` / ``dns_records`` / ``dns_reverse``, ``port_open``, ``port_scan``, ``subnet_hosts`` |
| Netzwerk-Helfer | ``ping`` / ``PingResult``, ``mac_lookup`` / ``OuiInfo``, ``whois`` / ``WhoisInfo``, ``time_skew`` / ``TimeSkew``, ``tcp_banner``, ``tls_cert`` / ``TlsCert``, ``ssh_hostkey`` / ``SshHostKey``, ``http_probe`` / ``HttpProbe`` |
| SNMP | ``snmp_get``, ``snmp_walk``, ``snmp_set``, ``SnmpVar`` |
| Suche über Backends | ``find_files``, ``grep`` / ``GrepHit``, ``diff_files`` |
| Datei-Metadaten | ``metadata``, ``remove_metadata``, ``export_metadata`` |
| UI-Helfer | ``message``, ``confirm``, ``toast`` (modal + Toast mit SVG-Status-Icons; ohne GUI stdout/stdin), ``is_interactive``, ``NonInteractiveError`` |

### UI-Helfer – message / confirm / toast

Skripte + REPL können modale Dialoge und Toasts zeigen, die
**ohne Qt-Event-Loop sauber auf stdout/stdin zurückfallen** (das
gleiche Skript läuft also in Cron/CI weiter):

```python
axross.message("Backup fertig (123 Dateien kopiert)",
               level="success")

if axross.confirm("47 Dateien löschen? Nicht rückgängig.",
                  default_yes=False):
    for p in doomed:
        backend.remove(p)

axross.toast("Verbindung weg — re-try", level="error")
axross.toast("1,2 MB gespeichert", level="success", timeout=2)
```

Levels: ``"info"`` (blau), ``"success"`` (grün), ``"warning"``
(gelb), ``"error"`` (rot) – jeweils mit eingebettetem SVG-Status-
Icon und axross-Glyph als Fenster-Icon.

Der headless-Prompt von ``confirm()`` fragt nur, wenn stdin ein
Terminal ist. Ohne Mensch – Cron, Pipe, der Kindprozess des
Scripts-Docks, ein MCP-Aufruf von ``run_script`` oder ``AXROSS_NONINTERACTIVE=1`` –
wirft er ``axross.NonInteractiveError``, statt den Default zu nehmen;
``assume_yes=True`` antwortet dort ohne Rückfrage mit Ja.

Ein Lauf aus dem Scripts-Dock endet mit axross, auch wenn axross per kill
beendet wird oder abstürzt, samt dem, was er gestartet hat (Linux, macOS).

## SSH-/SCP-Terminal-Multiplexing

Wenn du via SSH oder SCP verbunden bist, öffnet axross **eine**
TCP-Verbindung + paramiko-Transport. Folge-Operationen multiplexen
darauf:

- **SFTP/Datei-Ops** laufen auf einem dedizierten Channel.
- **Terminal hier öffnen** (ein Terminal-Pane oder das Terminal-Dock)
  allokiert einen weiteren
  Channel mit PTY – voll-interaktive Shell, kein zweites Login,
  kein zweiter Key-Challenge. Funktioniert gleich für SSH und SCP.

Damit bekommt ein SCP-Pane denselben Rechtsklick „Remote-Shell hier
öffnen“ wie ein SSH-Pane, auf derselben Verbindung.

## Keyring automatisch erkennen und neu erkennen

Gespeicherte Passwörter landen im Keyring des Betriebssystems
(Secret Service / KWallet / Windows Credential Locker / macOS Keychain /
das Secret-Service-Plug-in von KeePassXC). axross sucht beim ersten
Speichern ein funktionierendes Backend. Jedes andere keyring-Backend
funktioniert ebenso, solange es keine Eingabe im Terminal braucht (etwa
keyring-pass oder keyrings.cryptfile über ``keyringrc.cfg``); sind
mehrere installiert, nimmt axross das, das keyring selbst zuerst
nimmt. Klartextdateien (``PlaintextKeyring``) und das
``EncryptedKeyring`` von keyrings.alt, das sein Master-Passwort im
Terminal abfragt, werden nicht genutzt. Ohne brauchbares Backend ist
„Im Keyring speichern“ ausgegraut, mit einem Hinweis, was zu
installieren ist:

- **Arch:** ``sudo pacman -S gnome-keyring`` (oder kwallet,
  oder keepassxc)
- **Debian:** ``sudo apt install gnome-keyring``
- **Fedora:** ``sudo dnf install gnome-keyring``

Startest du den Daemon erst **nach** axross, hilft
**Datei → System-Keyring neu erkennen** (oder einfach noch einmal
speichern – der nächste ``store_password`` prüft automatisch neu).

## MCP-Server

axross läuft wahlweise als Model-Context-Protocol-Server, sodass ein
LLM-Client (Claude Desktop, Cline, ein eigener Agent) jedes
konfigurierte Backend über JSON-RPC-Tools steuern kann.

```bash
axross --mcp-server                                  # read-only, stdio
axross --mcp-server --mcp-write --mcp-root ~/data    # Schreib-Tools (auf diesen Root beschränkt)
axross --mcp-server --mcp-http 127.0.0.1:7331        # HTTP-Loopback
```

Die Read-only-Datei-Tools (`list_directory`, `get_path_info`, `read_file`,
`compute_file_checksum`, `search_index`, `walk_tree`, `search_content`, …), die Schreib-Tools bei
`--mcp-write`, die Capability-Gruppen von `--mcp-tools`
(`axross --mcp-list-tools` gibt jedes Tool aus, das ein Satz Flags
anbietet), `resources/*`-Endpoints,
`notifications/message`-Log-Forwarding, Per-Tool-Timeouts,
Per-Session-Token-Bucket-Rate-Limits, HTTP-Sessions mit SSE-Progress,
optional Multi-Backend-Routing.

Volle Referenz: **[docs/MCP_de.md](MCP_de.md)** (DE) · [MCP.md](MCP.md) (EN) · [MCP_es.md](MCP_es.md) (ES).
Für LLM-Clients: [LLM_GUIDE.md](LLM_GUIDE.md) (englisch).

## Agent-Dock – ein lokales LLM arbeitet mit axross

Ansicht → Panels → Agent (Den Agenten fragen: Strg+Umschalt+K;
Strg+Umschalt+A kehrt in einer Dateiliste die Auswahl um) öffnet einen Chat mit einem
LLM-Profil (die Profile des Analysis-Docks (sift): LM Studio, Ollama, vLLM,
llama.cpp oder ein anderer OpenAI-kompatibler Server; LLM… verwaltet
sie). Das Modell arbeitet mit denselben Tools wie der MCP-Server, im
oben angezeigten Ordner (dem des aktiven Panes, wenn es lokale Dateien
zeigt).

**Ollama** betreibt ein Modell ohne weitere Angabe mit einem Context von
4096 Tokens, und schon die Anweisungen und Tools des Agents brauchen
2.000 bis 5.000 Tokens (5.259 mit *Änderungen an Dateien erlauben*). Den Server
mit `OLLAMA_CONTEXT_LENGTH=16384` starten oder `PARAMETER num_ctx 16384`
in einem Modelfile setzen: Ollama kürzt einen Request, der nicht passt,
ohne Meldung, und seine OpenAI-kompatible API nimmt keine Context-Größe
an. Hat eine Antwort den Context gefüllt, sagt der Tab das.

**Tabs.** Jeder Tab ist ein eigener Verlauf mit eigenem Modell,
Protection-Mode, Sandbox, Ordner und Tools: „+“ oder Strg+T öffnet
einen, ein Doppelklick benennt ihn um. Mit *Tabs und ihre Unterhaltungen behalten*
(Tools → Agent → Agent-Einstellungen…) ist jeder Tab eine JSON-Datei in
`~/.config/axross/agent/sessions/` (`0o600`) und kommt beim nächsten
Start wieder. Strg+Eingabe sendet, Esc oder Stop beendet die Aufgabe
sofort – auch während das Modell noch an der Antwort schreibt (der
Request wird abgebrochen, der Server hört auf zu generieren) – und
Pfeil hoch/runter holt frühere Aufgaben zurück. Schreibt ein
Reasoning-Modell seine ganze Antwort nur ins Reasoning (Qwen3 in LM
Studio tut das manchmal), wird sie so gekennzeichnet angezeigt; endet
ein Modell ganz ohne Antwort, steht das da.

**Verläufe als eigene Panels.** Rechtsklick auf einen Tab → **Als Panel
lösen** – oder den Tab weit aus der Tab-Leiste ziehen – macht den
Verlauf zu einem eigenen Panel; **Tools → Agent → Neues Agent-Fenster** (oder ⧉
neben „+“) öffnet einen neuen Verlauf gleich als Panel. **An Workspace senden** im selben Tab-Menü erledigt es in einem Schritt: der Verlauf
wird abgelöst und auf den gewählten Workspace gelegt, mit **Neuer Workspace** allein auf einen neuen, wo er die Hauptansicht ist – per
Rechtsklick auf dessen Tab → **In eigenes Fenster lösen** bekommt er ein eigenes
Fenster. Es wandert
derselbe Verlauf: eine laufende Aufgabe läuft weiter, ihre Rückfragen
kommen weiterhin, nichts startet neu. Ein solches Panel liegt wie ein
Extension-Panel: auf **Alle Workspaces** (im Dock-Bereich des Fensters)
oder – über den ⇄-Button bzw. Rechtsklick auf seine Titelleiste (*An Workspace senden*) oder **Workspace → Extension-Panel hinzufügen** – auf einem
Workspace, wo es ein Pane ist: an der Titelleiste ziehen, in der Größe
ändern, beim Detach des Workspace geht es mit. ⇲ (oder *An das Agent-Dock anheften* im Rechtsklick-Menü) setzt es als Tab zurück. Sein [x] schließt
den Verlauf wie das Schließen seines Tabs: gibt es einen Verlauf, fragt
es vorher, dann ist er gelöscht. Wird sein Workspace geschlossen, bleibt
es auf *Alle Workspaces*; *Alle Panels in diesem Bereich schließen* setzt es zurück
ins Agent-Dock. Jedes Panel hat seine eigene Lampe; die Stimme arbeitet
für den Verlauf, in dem sie gestartet wurde, sonst für den, in dem
zuletzt getippt wurde; Einstellungen, Profile und Extensions erreichen jeden
Verlauf. Mit *Tabs und ihre Unterhaltungen behalten* kommen abgelöste Verläufe nach einem Neustart
auf ihrem Workspace bzw. auf *Alle Workspaces* wieder; einer, dessen
Workspace nicht wiederkommt (das Layout wird nicht wiederhergestellt),
ist wieder ein Tab.

**Denkt nach.** Was ein Reasoning-Modell denkt, bevor es antwortet oder
ein Tool aufruft (`reasoning_content` bzw. `reasoning` neben der
Antwort, oder `<think>…</think>` an ihrem Anfang), steht getrennt von
der Antwort: eine graue, kursive Zeile **▸ Denkt nach** mit dem ersten
Satz. Ein Klick auf *Denkt nach* klappt den ganzen Text auf, ein zweiter
wieder zu. Vorgelesen wird nur die Antwort. Gespeicherte Tabs behalten
diesen Text, zugeklappt.

**Die Lampe** in der Title-Bar des Docks zeigt, ob das LLM des Tabs
antwortet: **grün** – der letzte Request an seinen Endpoint (eine
Modell-Liste oder ein Request einer Aufgabe) hat geklappt; **orange** –
einer läuft; **rot** – er ist gescheitert, es gibt kein Profil, oder der
Endpoint ist remote und hat noch keinen Consent (gefragt wird erst bei
der ersten Aufgabe). Der Tooltip nennt Endpoint, Modell und Grund; ein
Klick prüft erneut. Die Prüfung holt im Hintergrund die Modell-Liste des
Servers, nur solange das Dock sichtbar ist.

**Protection-Modes** (je Tab):

- **Ask** – jede Änderung und jeder Remote-Befehl wartet auf Ja in
  einem Dialog, der Tool und Argumente zeigt (Passphrasen maskiert).
- **Plan** – der Agent liest nur und schreibt einen Plan; *Diesen Plan ausführen* führt ihn dann im Ask-Mode aus.
- **Automatisch** – Änderungen laufen ohne Frage; Remote-Befehle und Tools
  eines MCP-Servers auf „always“ fragen weiter.
- **Bypass** – nichts fragt. Nur wählbar, wenn in den Agent-Einstellungen
  eingeschaltet, nie im Security-Mode paranoid, und rot markiert.

**Dateien übergeben.** Das „+“-Menü hängt Auswahl oder Ordner des
aktiven Panes an, Dateien aus einem Dialog oder einen Pfad aus der
Zwischenablage; Dateien lassen sich aus einem Pane auf den Tab ziehen,
oder *An den Agenten senden* im Rechtsklick-Menü des Panes. Eine lokale Datei
außerhalb des Tab-Ordners macht ihren Ordner für diesen Tab lesbar
(read-only).

**Tools** (Tools ▸ im Tab): die Datei-Tools, die angehakten Gruppen
(metadata, filetype, archive, …), *Änderungen an Dateien erlauben*, *Remote-Befehle erlauben*, eine Zeile `mcp:<name>` je MCP-Server und `ext:<id>`
je Extension mit Agent-Tools. Immer dabei: `ask_user` (der Agent fragt
dich etwas) und `update_plan` (eine Checkliste über dem Eingabefeld).

**Nie vom Agenten geändert**, egal welche Wurzel und welcher Zugriff:
axross' eigene Einstellungen und Daten (`~/.config/axross`,
`~/.local/share/axross`, `~/.local/state/axross` – seine Rechte, seine
MCP-Server), Shell-Startdateien (`~/.bashrc`, `~/.profile`, `~/.zshrc`,
…), `~/.config/autostart`, `~/.config/systemd`, `~/.ssh` und `~/.gnupg`,
Befehle im PATH (`~/.local/bin`) und Python-Start-Hooks (`~/.local/lib`),
Einstellungen von Git, pip und npm, Startdateien von Editoren und
Window-Managern sowie Einstellungen und MCP-Server anderer LLM-Clients
(`~/.claude`, Claude Desktop, Cursor, VS Code), am Standardort und am
XDG-Ort: geändert, würde jede davon Code ausführen oder die Rechte des
Agenten ohne Rückfrage erweitern. Ein Ordner, der eine davon enthält,
wird auch nicht gelöscht oder verschoben, und ein Symlink führt nicht an
ihnen vorbei. In der Sandbox werden die vorhandenen und die fehlenden
Ordner darunter nur lesend eingehängt. Der Agent liest außerdem keine
Tokens von axross und keine privaten SSH- und GnuPG-Keys
(`--mcp-allow-secret-reads` hebt das für den MCP-Server auf).

**Versteckte Dateien sind für Agent und MCP schreibgeschützt.** Über die
Liste hinaus schreibt, löscht oder verschiebt kein Werkzeug des Agenten
oder des MCP-Servers einen versteckten Eintrag des Home-Ordners
(`~/.pdbrc`, `~/.wezterm.lua`, `~/.aliases`, `~/.jupyter`, …) oder irgendetwas
in `~/.config`, `~/.local/share` und `~/.local/state` (auch dort, wohin XDG
sie verlegt, `~/Library` unter macOS, `%APPDATA%` unter Windows): zu viele
Programme führen Code von dort aus. Soll der Agent einen dieser Ordner
ändern, gib genau diesen Ordner frei – als Wurzel des Agenten (oder
des MCP-Servers) oder als zusätzlichen Ordner (`~/.config/myapp`); die
Orte der Liste oben bleiben darin geschützt, und das ganze Home
freizugeben hebt nichts auf. zsh-Dateien in `$ZDOTDIR` (aus `~/.zshenv`
gelesen) zählen als Startdateien, und die Git-Dateien, die Code ausführen –
`.git/config`, `.git/hooks`, `.git/info`, `.git/commondir` (es lenkt Git auf
Konfiguration und Hooks eines anderen Ordners), `gitdir`, `.gitmodules` eines
Repositorys, ein `.git`-Eintrag selbst –, werden überall abgelehnt, auch in
einem Bare-Repository (`x.git/hooks`) und in jedem Ordner, den Git für ein
Repository hält (`HEAD`, `objects/` und `refs/`; das letzte der drei wird in
einem Ordner, der noch keins ist, nicht angelegt – eine Datei `objects` oder
`refs` zählt so viel wie ein Ordner, und ein Archiv-Eintrag namens `HEAD` wird
nicht entpackt); ebenso `.hg/hgrc` und `.hg/hgrc-not-shared` von Mercurial,
`.sl/config` von Sapling, `.jj/repo` von Jujutsu, `_darcs/prefs/defaults` von
darcs und `.bzr/branch/branch.conf` von Breezy (und die Ordner `.hg`, `.sl`,
`_darcs`, `.bzr` selbst). Diese Namen zählen in jeder Schreibweise (`head`,
`.GIT`): auf einem FAT- oder exFAT-Stick, einer SMB-Freigabe oder in einem
casefold-Ordner bekommt Git für `HEAD` auch `head`. Projektdateien, aus
denen andere Programme Code ausführen, werden ebenfalls in jeder Tiefe
abgelehnt: die Ordner `.claude`, `.vscode`, `.cursor`, `.idea`, `.zed`,
`.devcontainer`, `.husky`, `.fleet`, `.gemini`, `.codex`, `.windsurf`,
`.roo`, `.kiro`, `.amazonq`, `.continue`, `.theia` (Hooks, Tasks beim
Öffnen des Ordners, MCP-Server, Start- und Dev-Container-Befehle) und die
Dateien `.mcp.json`, `.devcontainer.json`, `*.code-workspace`,
`.pre-commit-config.yaml`, `lefthook.yml` (und seine Varianten) und
`.overcommit.yml`; ebenso der Ordner, den `core.hooksPath` eines
Repositorys nennt (`.githooks`, `.husky/_` von husky; auch aus
`~/.gitconfig`, `/etc/gitconfig` oder `GIT_CONFIG_*`), und eine Datei, die
seine Konfiguration einbindet (`include.path = ../.gitconfig`) – der nächste
`git commit` führt sie aus. Soll der Agent einen solchen Ordner ändern
(`.vscode` eines Projekts), gib genau diesen Ordner als Wurzel oder
zusätzlichen Ordner frei: es zählen nur die Namen unterhalb eines
freigegebenen Ordners. Jeder Name eines Pfads zählt: wie
getippt, nach jedem Symlink auf dem Weg und aufgelöst – und das Ziel eines
Symlinks an diesen Orten (GNU stow: `~/.config/kitty -> ~/dotfiles/kitty`)
ist geschützt wie der Ort selbst, außer du gibst dieses Ziel frei. Eine
Datei mit weiteren Hardlinks wird nicht geschrieben (die anderen Namen
würden sich mit ändern; schreib eine Kopie unter neuem Namen). In der
Sandbox werden die versteckten Einträge eines beschreibbaren Home nur lesend
eingehängt, und kein neuer kann angelegt werden, die Ziele solcher Symlinks
sind nur lesbar; Git-Konfiguration, Hooks, `info` und `commondir` des
Agenten-Ordners und der Repositorys einen Ordner darunter sind ebenfalls nur
lesbar, ebenso die dort vorhandenen Projekteinstellungen und Hook-Ordner von
oben, und ein `.git/commondir`, das der Agent dort anlegt, wird am Ende
seiner Aufgabe beiseitegelegt (umbenannt in
`commondir.set-aside-by-axross-<Zeit>`), ebenso eine `.git/config.worktree`
und `commondir` und `config.worktree` der Git-Ordner von Submodulen und
Worktrees (`.git/modules/<Name>`, `.git/worktrees/<Name>`), die während der
Aufgabe entstehen. Ein neues Repository, das der Agent in seinem Ordner
anlegt, ist nicht abgedeckt (die dokumentierte Grenze eines kompromittierten
Workers). MCP-`set_permissions` setzt kein setuid-, setgid- oder Sticky-Bit, macht
nichts für Gruppe oder alle schreibbar und ändert keine Datei mit weiteren
Hardlinks (ihr Modus gilt für jeden Namen).

**Geheimnisse, die der Agent nicht liest**, neben denen von axross: die
Zugangsdaten gängiger Werkzeuge (`~/.aws`, `~/.kube`,
`~/.docker/config.json`, `~/.config/gh`, `~/.config/gcloud`, `~/.azure`,
`~/.pypirc`, `~/.npmrc`, cargo, rclone, Vault, Terraform, die Zugangsdaten
von Claude Code, `pass`), Browser- und Mail-Profile (Firefox, Chrome,
Chromium, Brave, Edge, Thunderbird; die macOS-Schlüsselbunde) und unter
einem versteckten Ordner des Home jede Datei, deren Name credential,
token, secret, key (`*.pem`, `*.key`, `id_*`, `*key*.json`), eine
Passwort-Datenbank (`*.kdbx`), cookies oder history nennt (Shell- und
REPL-Verläufe enthalten getippte Tokens). Ihre Namen bleiben sichtbar;
die Sandbox zeigt sie leer. Der Papierkorb von axross (`~/.axross-trash`)
ist für alle Werkzeuge ebenfalls geheim und schreibgeschützt: ein
gelöschter Schlüssel bleibt ein Schlüssel, und was aus dem Papierkorb
zurückkommt, legt axross mit seinen Rechten zurück. Ein Symlink auf ein
Geheimnis (`~/.ssh/id_ed25519 -> ~/keys/id_ed25519`) macht sein Ziel
geheim, und ein Hardlink auf eine geheime Datei wird auch nicht gelesen.
Der Agent ändert nicht den Code des laufenden axross (seine Pakete,
Ressourcen und Skripte aus einem Quellordner, und nirgends unterhalb
dieses Ordners Python-Code – `.py`, `.pyc` oder ein kompiliertes Modul –;
in der Sandbox entsteht oben in ihm nichts Neues; das Programm eines
One-File-Builds, Einstellungen und Programme des venv), und ein Symlink,
den er mit `..` im Ziel anlegt, zeigt auf den geprüften Ort selbst, so
dass ihn nichts später Umgebogenes woandershin führt.
Überall – auch in einem Projektordner – liest der Agent keinen privaten
Schlüssel und keine Passwort-Datenbank, die er am Inhalt erkennt
(`-----BEGIN … PRIVATE KEY-----` im ersten MiB, auch nach den Zertifikaten
eines Bundles, ein OpenSSH- oder PuTTY-Schlüssel, eine KeePass-Datenbank),
und keine Dateien, die ihrem Namen nach Zugangsdaten enthalten (`.env`,
`.env.*` außer `.env.example`/`.sample`/`.template`, `*.env`, `.envrc`,
`.netrc`, `.git-credentials`, `.pgpass`, `.npmrc`, `.pypirc`, `.htpasswd`,
`*.tfstate`, `*.kdbx`, `id_rsa`/`id_ed25519`/`id_ecdsa` und ihre Kopien
(`id_rsa.bak`), `*.ppk`, `*.p12`, `*.pfx`, `kubeconfig`,
`credentials.json`, `client_secret*.json`, `secrets.yaml`, `secrets.json`,
`.aws/credentials`, `.docker/config.json`, `.kube/config`). Ein Ordner,
dessen Name seine Dateien geheim macht (`.aws`, `.docker`, `.kube`; auf
einem Remote auch `.ssh` und `.gnupg`), wird nicht als Ganzes umbenannt
oder verschoben, und Sicherungskopien wie `.aws/credentials.bak` oder
`config~` sind ebenfalls geheim. Mit einer
Wurzel, die `/proc` enthält (`--mcp-root /`), werden Umgebung,
Befehlszeile, Speicher, Maps und offene Dateien eines Prozesses
(`/proc/<pid>/environ`, …, `/proc/self`) und `/run/secrets` ebenfalls nicht
gelesen. Die Sandbox verbirgt nur die Geheimnisse des Home; Projektdateien
bleiben für Befehle dort sichtbar. Der Papierkorb
signiert jeden Eintrag: ein Eintrag, dessen Daten oder Angaben geändert
wurden, wird nicht wiederhergestellt – außer einer Datei, die mit
weiteren Namen (Hardlinks) in den Papierkorb kam und über einen davon
bearbeitet wurde: Es ist dieselbe Datei, sie geht zurück (an einen
geschützten Ort erst nach deiner Bestätigung). Die Meldung sagt, ob die
Angaben oder die Daten geändert wurden. Ein Eintrag, der an einen
geschützten Ort zurückgeht (eine Startdatei, einen Autostart-Eintrag),
wird nur im Papierkorb-Fenster und erst nach deiner Bestätigung
wiederhergestellt. Hat axross seinen
Schlüssel, zählt ein Eintrag ohne Signatur als geändert und wird nicht
wiederhergestellt; nur Einträge, die älter als der Schlüssel sind, gelten
als ältere.

**Versteckte Ordner werden ohne Freigabe nicht gelesen.** Die Werkzeuge
des Agenten und des MCP-Servers geben den Inhalt eines versteckten
Eintrags deines Home (`~/.config/<App>`, `~/.mozilla`,
`~/.local/share/TelegramDesktop`, …) und von `~/snap` (dort liegen die
Firefox- und Chromium-Profile der Snap-Pakete; ebenso `~/Library` und
`%APPDATA%`) nicht heraus: zu viele Programme legen dort Sitzungen, Tokens
und Schlüssel ab, um sie alle aufzuzählen. Die Namen bleiben sichtbar, und
deine übrigen Dateien werden gelesen wie bisher. Braucht eine Aufgabe eine
solche Datei (*Konfigurationsordner prüfen*), gib diesen Ordner frei – als
Wurzel des Agenten oder des MCP-Servers oder als zusätzlichen Ordner (nur
lesend genügt), etwa `~/.config/myapp`; die Geheimnisse darin bleiben
ungelesen. Das ganze Home freizugeben hebt nichts auf;
`--mcp-allow-secret-reads` hebt es für den MCP-Server zusammen mit den
Geheimnissen auf.

**Dateien schreibgeschützt** (in der oberen Zeile des Tabs, und für jeden Tab in
Agent-Einstellungen → Zugriff): der Agent liest Dateien, ändert aber keine –
kein Schreiben, Löschen oder Verschieben, keine Remote Commands (ein
Command kann Dateien ändern), Extra-Ordner read-only, keine schreibenden
Tools von MCP-Servern oder Extensions, und eine Sandbox mountet nichts
schreibbar. Das gilt dort, wo die Tools des Agents gebaut werden, und
noch einmal bei jedem Aufruf, nicht nur im Dialog. Eine genaue
Ausnahme: ein MCP-Server, der deine Dateien nicht ändern kann, behält
seine Tools – ein Container-Server auf axross' eigener podman-Zeile (aus
einem Catalog installiert) mit `--network=none` und nur read-only
Ordnern (`:ro`). Seine Einstellung *Fragt* gilt weiter: mit „Jeder Aufruf fragt (auch in Auto)“ wartet
jeder Aufruf auf dein Yes. Jeder andere Server (Netzwerk, ein
schreibbarer Ordner, ein Programm auf diesem Rechner, ein HTTP-Server,
eine von Hand geschriebene podman-Zeile) bietet nur die Tools an, die er
als read-only markiert, und gar keins, wenn er vor jedem Aufruf fragt.

**Themen ▸** füllt das Eingabefeld mit einer vorbereiteten Aufgabe –
System inventory, Install or update software (im Plan-Mode), Service
status, Collect logs, Disk usage, Summarise a folder, Read data out,
Review a config folder, Free disk space (mit den Tools des Duplicate
Finders) – zum Ergänzen und Absenden. Extensions können eigene
hinzufügen.

**Eigene Topics** („Work prompts“): Topics ▸ *+ Neues Thema…* öffnet ein
leeres Formular, *Diese Aufgabe als Thema speichern…* übernimmt das Eingabefeld,
*Meine Themen bearbeiten oder löschen…* ändert oder löscht sie. Ein Topic speichert
Titel, Slash-Command,
den Prompt (`{folder}` und `{backend}` werden eingesetzt), den
vorgeschlagenen Mode, was er braucht und welche Tool-Gruppen er
anhakt, in `~/.config/axross/agent/work_prompts.json`. Jedes Topic hat
einen Command: `/` im Eingabefeld zeigt sie (`/free-space`,
`/review-config`, eigene); Text nach dem Command bleibt unter dem Prompt
stehen. Ein Command füllt das Feld – du liest und sendest.

**Prompts** (*Bearbeiten → Einstellungen… → Agent → Prompts*): System-Prompt (die
Regeln, die das Modell zuerst bekommt) und User-Prompt (ein Template für
jede Aufgabe: `{task}` wird zum getippten Text, Text ohne `{task}` kommt
davor, leer schickt die Aufgabe wie getippt) als benannte Profile.
*Default (eingebaut)* ist axross' eigener Prompt und lässt sich weder ändern noch
löschen – *Duplizieren* legt eine änderbare Kopie an. *Prompt-Profil neuer Anfragen* wählt das Profil für die nächste Anfrage jedes Tabs; der
Tab ergänzt weiter Ordner, Plan-Mode und Vorlese-Regeln. Gespeichert in
`~/.config/axross/agent/settings.json`.

**axross-Funktionen** sind die Tools, die axross selbst für den Agenten
ausführt – außerhalb seiner Sandbox, mit den Rechten von axross:
*Entfernte Dateien* (die in den Panes offenen Verbindungen, Backend
`pane:<name>`), *Saved connections* (gespeicherte Profile, die der
Agent selbst öffnet), *Befehle auf entfernten Hosts* (SSH-/WinRM-/…-Hosts),
*MCP-Server* und *Extension-Tools*. Sie sind ein Weg aus der Sandbox
heraus; deshalb sichert sie ein Hauptschalter, und der ist
**standardmäßig aus**. Ein als *Produktion* markiertes Profil verweigert jede Änderung.

**Was ein Tab erreichen darf** – zwei Ebenen, beide müssen es erlauben:

- *Agent-Einstellungen → Zugriff* ist die Obergrenze jedes Tabs: der
  Hauptschalter *Agents dürfen axross-Funktionen nutzen* und jede Funktion.
  Dort aus heißt in jedem Tab aus.
- *Zugriff…* im Tab (oder *Agent-Einstellungen → Sessions* für alle Tabs auf
  einmal) ist die eigene Wahl des Tabs innerhalb davon: sein
  Hauptschalter und seine Funktionen, sein **Netzwerk** und seine
  **Ordner**. Ein neuer Tab startet mit dem Hauptschalter, wie die
  Agent-Einstellungen ihn haben.

| Netzwerk eines Tabs | Bedeutung |
|---|---|
| As the sandbox profile says | Level und Allowed Hosts des Profils (ohne Sandbox: keine Grenze) |
| None | gar kein Host |
| Only these hosts | die eigene `host:port`-Liste des Tabs |
| All hosts | nur bei einer lax-Sandbox oder ohne Sandbox |

Der Sandbox-Level bleibt die Obergrenze: ein Tab engt nur ein, was sein
Level kann (paranoid bietet nur *Keine*, normal und high kein *Alle Hosts*).
Das Netzwerk gilt für die eigenen Verbindungen der Sandbox, für
Remote-Arbeit in axross und für http-MCP-Server gleichermaßen und wird
bei jeder Verbindung geprüft. Die **Ordner** eines Tabs sind read-only
oder read-write; read-write nur, wo der Level Extra-Ordner zulässt (lax,
normal), und mit *Änderungen an Dateien erlauben*. Der Tooltip von *Zugriff…*
fasst alles zusammen.

**Agent-Profile** richten einen Tab in einem Schritt ein: LLM-Profil,
Prompt-Profil, Protection Mode, Sandbox, Tool-Gruppen, axross-Funktionen
(Hauptschalter, Funktionen, Netzwerk), *Dateien schreibgeschützt*, *Änderungen an Dateien erlauben* / *Remote-Befehle erlauben* und die MCP-Server, die er anbietet –
gewählt **nach Kategorie** (die Catalog-Kategorie, aus der ein Server
installiert wurde, z. B. *Security: Reverse Engineering*; *Kategorie* in
Agent-Einstellungen → MCP-Server setzt eine von Hand) und/oder **nach Name**
(oder nach dem Catalog-Eintrag, aus dem er stammt – ein umbenannter
Server passt weiter). Der Pfeil neben „+“ im Agent-Dock bietet **Neuer Tab aus Profil**, **Profil anwenden…** (auch im Rechtsklick-Menü eines Tabs)
und **Agent-Profile bearbeiten…**; Tools → Agent → Neuer Agent-Tab aus Profil öffnet
einen Tab für den Ordner des aktiven Panes. *Profil anwenden…* zeigt
vorher, was der Tab bekäme; es ändert die Settings des Tabs, Ordner und
Konversation bleiben, und ein Tab mit laufendem Task lehnt ab (erst
stoppen – der laufende Task behält die Settings, mit denen er startete).
Der Tab nennt sein Profil (*Profil: …*) und listet, was die Obergrenze
gekappt hat oder fehlt, mit **Aus dem Katalog installieren…** (der Catalog öffnet
auf dieser Kategorie oder sucht den Server-Namen).

Ein Profil **erweitert Agent-Einstellungen → Zugriff nie**: sind axross-Funktionen
dort aus, werden die MCP-Server des Profils nicht angeboten, und der Tab
sagt es; Bypass nur, wo er wählbar ist; ein Sandbox-Profil, das es nicht
gibt, bleibt stehen und wird verweigert, nie still *Keine Sandbox*. Unter
*Dateien schreibgeschützt* bietet ein Server mit *Fragt* „Jeder Aufruf fragt (auch in Auto)“ gar kein
Tool an, außer er ist ein Container ohne Netzwerk mit read-only Ordnern
(siehe *Dateien schreibgeschützt* oben) – der Tab nennt jeden solchen Server und
warum.

Eingebaute **Presets** (read-only, markiert *(Preset)*; *Kopieren* macht ein
änderbares Profil daraus):

| Preset | Was es einrichtet |
|---|---|
| Dateiassistent | die Datei-Tools von axross, die offenen Remote-Verbindungen; Änderungen fragen; keine MCP-Server |
| Reverse Engineering | Kategorien *Security: Reverse Engineering* und *Security: Firmware & Forensics*; Sandbox *High* |
| Forensik (nur lesen) | Kategorie *Security: Firmware & Forensics*; *Dateien schreibgeschützt* |
| Netzwerk- & Web-Recon | Kategorien *Security: Network Recon*, *Security: Web*, *Security: OSINT*; Mode Ask |
| Code & Secrets | Server *git* und *filesystem*, Kategorie *Security: Code & Secrets* |
| Remote-Betrieb | Remote Files, Saved Connections, Remote Commands (jedes fragt); Mode Ask |
| Recherche | Server *fetch*, *memory*, *sequentialthinking*; nicht *Dateien schreibgeschützt* (fetch braucht Netzwerk), *Änderungen an Dateien erlauben* aus |

Ein Preset, dessen Server nicht installiert sind, richtet den Rest des
Tabs trotzdem ein. Agent-Einstellungen → **Profile** bearbeitet die eigenen
Profile (New, Copy, Delete), zeigt in einer Preview, was ein Tab innerhalb
der Access-Seite bekommt, und wählt das **Profil neuer Tabs**. Gespeichert
in `~/.config/axross/agent/settings.json` (`agent_profiles`,
`agent_profile`); ein von Hand geänderter Eintrag wird geprüft wie der
Rest der Datei (unbekannte Keys fallen weg, falsche Typen nehmen ihren
Default, ein vergebener Name – auch der eines Presets – verwirft den
Eintrag).

**Sandboxes** (Agent-Einstellungen → Sandboxes): ein Tab kann seinen Agenten
in bubblewrap, podman oder docker laufen lassen. Ein Sandbox-Profil hat
einen Level:

| Level | Netzwerk | Ordner | Extra-Ordner |
|---|---|---|---|
| lax | das des Hosts | wie eingestellt | wie eingestellt |
| normal | nur Allowed Hosts | wie eingestellt | wie eingestellt |
| high | nur Allowed Hosts | wie eingestellt | read-only |
| paranoid | nur das LLM | read-only | read-only |

*lax* mit bubblewrap erreicht das Internet über einen eigenen
Netzwerk-Namespace, wenn `pasta` (passt) installiert ist; ohne es teilt
die Sandbox das Netzwerk des Hosts – auch seine abstrakten Sockets
(X-Server, D-Bus) – und das Log sagt es. Ein MCP-Server aus der
`.mcp.json` eines Projekts (oder den Einstellungen eines anderen
Clients), der ein Programm startet, fragt vor dem Einschalten und nennt
den ganzen Befehl und die Datei, aus der er stammt.

Die Anfragen ans Modell, der API-Key und die Zustimmung bleiben
draußen: die Sandbox hat kein eigenes Netzwerk, axross sendet für sie.
Allowed Hosts (`host:port`) erreicht sie über axross, geprüft bei jeder
Verbindung – eine Änderung gilt sofort. Remote-Verbindungen,
gespeicherte Profile, MCP-Server und Extension-Tools laufen ebenfalls
in axross, außerhalb der Sandbox, ihre Zugangsdaten kommen also nie
hinein; Level und Allowed Hosts der Sandbox entscheiden, ob der Agent
sie nutzen darf (paranoid: keine). Die Limits des Levels für Speicher,
Tasks und CPU gelten bei podman und docker; bubblewrap bekommt sie über
einen systemd-User-Scope (ohne einen nur den Speicher, per `prlimit`).
podman und docker brauchen das Image: `scripts/axross-podman.sh
agent-image` ([PACKAGING.md](PACKAGING.md)).

**MCP-Server** (Agent-Einstellungen → MCP-Server): weitere MCP-Server – ein
Programm (stdio) oder ein HTTP-Endpunkt –, deren Tools ein Tab als
`<server>__<tool>` anbieten kann. *Testen* listet ihre Tools. Ein Server
auf „always“ fragt bei jedem Aufruf; „writes“ lässt Tools, die der
Server als read-only markiert, ohne Frage laufen. Ein Programm kann in
einem Sandbox-Profil laufen; eines ohne sagt *läuft auf diesem Rechner, nicht
in einem Container*. **Standardmäßig eingeschlossen:** Ohne Sandbox-Profil
startet nur ein reiner Starter – ein Interpreter, der ein Skript oder ein
Modul ausführt, das schon auf der Festplatte liegt (`node server.js`,
`python3 -u server.py`, `python -m modul`, `java -jar x.jar`, `dotnet
x.dll`, `bash x.sh`, `ruby`/`perl`/`php` mit einem Skript). Jedes andere
Programm – ein Binary, ein Build-Tool (`bazel run`, `make`, `mix run`,
`swift run` …), ein Paketmanager – sagt *startet nicht: braucht ein
Sandbox-Profil oder „Vertrauenswürdig“* und wird beim Start abgelehnt,
bis es in einem Sandbox-Profil läuft oder du *Vertrauenswürdig: läuft so,
wie es ist, auf diesem Rechner* ankreuzt (dann läuft es mit deinen
Rechten; gespeichert als `"trusted": true`). „Vertrauenswürdig“ lässt nie
einen Befehl, der Code herunterlädt, auf diesen Rechner (siehe unten).
Kein reiner Starter sind auch: `python -m` mit einem Modul, das kein
MCP-Server-Paket ist (`mcp_…`, `…_mcp`, `…_mcp_server`; `-m timeit -s`,
`-m pdb -c`, `-m http.server` führen Code aus ihrer Zeile aus), ein Skript
aus Pythons eigener Bibliothek, der Interpreter einer virtuellen Umgebung
(eine `pyvenv.cfg` daneben oder darüber; die venv, aus der axross selbst
läuft, zählt als installiert) und eine Umgebung, die Code lädt (auch
`HOME`, `XDG_CONFIG_HOME`, `PYTHONPYCACHEPREFIX`, `BASH_FUNC_…`,
`GIT_CONFIG_…`, `GIT_SSH_COMMAND`, `PAGER`, `OPENSSL_CONF`) – mit
„Vertrauenswürdig“ laufen sie trotzdem, das entscheidest du. **Seine
Dateien sind festgehalten:** Beim Speichern eines Programm-Servers, der
eine deiner Dateien auf diesem Rechner ausführt, merkt sich axross die
SHA-256 jeder Datei im Ordner des Skripts (`"pin"`), mit Unterpaketen,
Datendateien, `node_modules` und von dort verlinkten Ordnern. Ein Ordner
mit mehr als 10 000 Einträgen, 256 MB oder 32 Ebenen wird nicht
festgehalten: Der Server startet nicht, und die Meldung rät, das Skript
in einen eigenen Ordner zu legen. Der Agent darf unterhalb dieses Ordners
nichts schreiben und bei einem Node-Server auch nichts in einem
`node_modules`-Ordner darüber, wo Node ein Modul sucht, das im Ordner des
Servers fehlt; in einer Sandbox sind die Ordner der Server, die auf dem
Rechner laufen, nur lesbar eingebunden; die Ablehnung und im Modus *Fragen* die Rückfrage
nennen den MCP-Server, der ihn auf diesem Rechner ausführt. Python-Server
legen ihren Bytecode in einem privaten Ordner im Zustandsordner von
axross ab, nie neben dem Skript. Ein Server, der seine Logs oder
Datenbank in seinen Ordner schreibt, wird beim nächsten Start erneut
erfragt. Haben sie sich trotzdem geändert, startet der
Server nicht, und axross fragt *MCP-Server mit geänderten Dateien
ausführen?* mit der Liste: *Mit diesen Dateien ausführen* bestätigt sie,
*Nicht jetzt* lässt ihn aus; *Dateien bestätigen* (neben
„Vertrauenswürdig“) tut dasselbe in den Einstellungen. Ausschalten oder
Beenden wartet nie auf einen Server, der nicht mehr liest: Er bekommt
SIGTERM, dann SIGKILL, und ein Aufruf scheitert nach seinem Timeout. Der Token eines HTTP-Servers liegt im Keyring. Ein
getippter Befehl, der Code herunterlädt (`npx …`, `uvx …`, `docker run
…`), wird nie als Programm auf diesem Rechner gespeichert: *In einem Container installieren* baut ihn in rootless podman (ohne Netz), oder der Grund, warum
das nicht geht, wird gezeigt. Eine von Hand bearbeitete Einstellungsdatei mit
so einem Befehl startet ihn ebenso wenig (der Server wird ausgelassen, mit
Log-Zeile), und eine Container-Zeile mit erweiternden Flags
(`--privileged`, `--cap-add`, Host-Namespaces, andere Mounts) wird
abgelehnt.

*Tools → Agent → MCP-Server…* öffnet diese Seite (Bearbeiten → Einstellungen… → Agent →
MCP-Server). **Aus Katalog hinzufügen…** durchsucht die *MCP-Quellen* und
installiert einen Server in **rootless podman**; nichts davon läuft auf
dem Host:

- **Quellen** (Agent-Einstellungen → MCP-Quellen, jede abschaltbar): der
  mitgelieferte Katalog (geht offline: die MCP-Referenz-Server fetch,
  filesystem, git, memory, sequentialthinking, time und everything; die
  eigenen Server der Hersteller für GitHub – nur lesend, Repositories,
  Issues und Pull Requests –, Playwright, MarkItDown und Brave Search;
  DuckDuckGo-Suche; drei Security-Server, vuln-nist, shodan und rea.
  Images sind per Digest gepinnt und kommen nur aus Dockers kuratiertem
  `mcp/*`-Namespace und von GitHubs eigenem
  `ghcr.io/github/github-mcp-server`; npm- und PyPI-Pakete sind auf eine
  exakte Version gepinnt), Docker Hubs `mcp`-Namespace, die offizielle
  MCP Registry (`registry.modelcontextprotocol.io`) und eigene
  Katalogdateien oder `https://`-URLs. *Prüfen* liest eine und nennt, was
  sie enthält oder warum sie abgelehnt wird (falsches Schema, größer als
  1 MiB, kein JSON, ein Eintrag ohne gepinnten Digest …). Was eine Quelle
  sagt, wird als reiner Text gezeigt.
- **c0decave MCP Hub** (standardmäßig an): ein Katalog desselben Schemas
  unter `https://raw.githubusercontent.com/c0decave/axross-mcp-hub/main/catalog.json`.
  Nur Images unter `ghcr.io/c0decave/`, gepinnt per echtem
  `sha256`-Digest, werden übernommen; jeder andere Eintrag (andere
  Registry, npm, pypi, Remote, kein Digest) wird mit Grund abgelehnt.
  Solange der Hub nicht antwortet, sagt die Statuszeile *not reachable or
  not published yet*, und die anderen Quellen arbeiten wie gewohnt.
- **Discover** (standardmäßig an): kuratierte Awesome-Listen zum Stöbern –
  [R00T-Kim/awesome-offensive-mcp](https://github.com/R00T-Kim/awesome-offensive-mcp)
  (CC0; ein Snapshot liegt axross bei, Discover geht also offline) und
  [wong2/awesome-mcp-servers](https://github.com/wong2/awesome-mcp-servers)
  (MIT; nur live gelesen). Ihr README wird als nicht vertrauenswürdiger
  Text gelesen: Kategorie, Name, Beschreibung und der GitHub-Repository-Link,
  sonst nichts – kein Markup, kein anderer Link. Ein Eintrag ist nur dann
  **installable via MCP Registry** oder **installable via Docker Hub**,
  wenn diese Quelle dasselbe Repository nennt (im Hintergrund geprüft,
  höchstens 300 Requests je Lauf, 24 h im Cache); sonst ist er **nur Link**: *Repository öffnen*, keine Installation – axross baut nie aus einem
  bloßen GitHub-Repository. *Aktualisieren* liest die Listen und prüft neu.
- **Installieren**: ein Image wird per Digest gepullt (bei Docker Hub wird der
  Digest des Tags vorher erfragt; andere werden auf den Digest gepinnt,
  den podman meldet). Ein npm- oder pypi-Paket wird in einem Container
  eines gepinnten `node:24-slim`- / `python:3.13-slim`-Images installiert
  (`npm --ignore-scripts`, `pip --only-binary=:all:`), dessen einziges
  Netz die Paket-Registry ist, und als `localhost/axross-mcp:<name>-<version>`
  committet – nie npx, uvx, npm oder pip auf dem Host. Ein Remote-Server
  (Streamable HTTP, https) wird ein HTTP-Server. Der Fortschritt wird
  gezeigt, *Installation abbrechen* bricht ab; danach wird der Server getestet
  (initialize, tools/list) und eingeschaltet, wenn der Test bestand.
  **Speichern** behält ihn.
- **Wie er läuft**: `podman run --rm -i --init --pull=never` ohne
  Capabilities, ohne neue Privilegien, mit read-only Root, kleinem
  noexec-`/tmp`, Prozess- und Speicherlimits. Netz standardmäßig
  **Keins**; **Allowlist** erreicht nur die angegebenen `host:port` über
  einen Proxy in axross (für Programme, die `HTTPS_PROXY` beachten; die
  anderen haben gar keine Route – Nodes eigenes `fetch` nur mit
  `NODE_USE_ENV_PROXY=1`, das der Eintrag Brave Search setzt); **Voll**
  jeden Host. Ordner nur wie gewählt, read-only, solange *Beschreibbar*
  nicht angehakt ist. Umgebungswerte und Secrets (im Keyring) erreichen
  den Container über eine Pipe, nie auf der Kommandozeile oder in einer
  Datei.
- **Deinstallieren** entfernt den Server und beim Speichern sein Image per ID
  (`podman rmi`, nie erzwungen: ein Image in Benutzung, anders getaggt
  oder schon vor der Installation vorhanden bleibt). **Nach Update suchen**
  zeigt einen neueren Digest oder eine neuere Version; aktualisiert wird
  nichts von selbst.

**Auf diesem Rechner erkannt** (Agent-Einstellungen → MCP-Server und die
Tools-Liste jedes Agent-Tabs): MCP-Server, die hier schon eingerichtet
sind, werden mit einer Checkbox angeboten, ohne einen Befehl zu tippen –
die Server von Claude Desktop (`claude_desktop_config.json`), Claude Code
(`~/.claude.json`, auch je Projekt, und `.mcp.json` im Ordner des Tabs),
VS Code (`settings.json` → `mcp.servers`,
`mcp.json`, `.vscode/mcp.json`) und Cursor (`~/.cursor/mcp.json`,
`.cursor/mcp.json`), dazu podman-Images, die axross installiert hat (auch
wenn die Einstellungen den Server verloren haben). Ein Haken in den Agent-Einstellungen
fügt den Server eingeschaltet hinzu (*Speichern* behält ihn), Haken weg entfernt
ihn; ein Haken an einer `detected:<name>`-Zeile eines Tabs fügt ihn hinzu,
speichert die Einstellungen und hakt `mcp:<name>` in diesem Tab an – das Modell
bekommt seine Tools sofort. Danach ist er ein Server wie jeder andere
(dieselben Confirm-Modes, standardmäßig „always“). **Was heruntergeladen
wird, läuft im Container, nie auf diesem Rechner:** ein Befehl, der beim
Start Code holt (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `uvx`,
`uv tool run`, `pipx run`, `docker`/`podman run` …), wird beim Haken
gekapselt installiert – das npm- oder pypi-Paket im gepinnten
`node`/`python`-Container gebaut (die neueste exakte Version, wenn der
Befehl keine nennt), ein Image gepullt und mit axross' gehärteter
podman-Zeile gestartet, ohne Netz; die Flags einer `docker run`-Zeile
(`--privileged`, `--network=host`, Volumes, `--cap-add`, `--device`,
Host-Namespaces, `--security-opt` …) werden nicht übernommen, und die
Details nennen, was wegfiel. Was sich nicht umsetzen lässt (eine Git-URL,
`--package`, `uv run`, eine unbekannte Option …), wird gezeigt, ist aber
nicht anhakbar, mit Grund. Ein Programm, das schon auf der Platte liegt,
läuft wie es ist, im Sandbox-Profil neuer Tabs (Agent-Einstellungen) bzw. des
Tabs, in dem es angehakt wurde, und sagt das: *läuft auf diesem Rechner, nicht
in einem Container*; eines, das es hier nicht gibt, ist nicht anhakbar. Die
Dateien werden nur gelesen, als nicht vertrauenswürdige Daten (reguläre Dateien bis 8 MiB,
JSON oder TOML, nichts wird ausgeführt). Umgebungswerte, die nach Secrets
aussehen (am Namen – TOKEN, PASSWORD, API_KEY … – oder an der Form), und
Bearer-Tokens landen nie in einem Log oder in `agent.json`: das
Einschalten fragt vorher und legt sie im Keyring ab. Programme im PATH
werden nicht erkannt: dort identifiziert nichts einen MCP-Server, ohne
ihn auszuführen oder am Namen zu raten.

Eine eigene Katalogdatei hat das Schema `axross-mcp-catalog`, Version 1
(Beispiel in [USAGE.md](USAGE.md)); `kind` ist `oci` (gepinnt per
`digest`), `npm` oder `pypi` (`package` und eine exakte `version`) oder
`remote` (`url`, `bearer`).

**Extensions** können den Agenten starten (`api.run_agent`,
`api.open_agent_tab`), ihm Tools geben (`api.add_agent_tool`), Topics
hinzufügen (`api.add_agent_topic`) und seinen Events folgen
(`api.on_agent_event`). Die mitgelieferte Extension *Agenten-Statistik* zeigt
ein kleines Fenster über dem Hauptfenster (ein normales Fenster:
verschieben, Größe ändern, schließen; auch unter Tiling-Window-Managern
schwebend) mit Aufgaben,
Antworten, Tool-Aufrufen, Fehlern, Tokens und Zeit.

Ein Profil, dessen Server nicht auf diesem Rechner oder in seinem Netz
liegt, fragt vorher, weil das Gelesene dorthin geht.

Im Container: `scripts/axross-podman.sh gui --llm-model DATEI.gguf`
startet axross auf deinem Display, llama.cpp daneben und das Profil
gleich mit ([PACKAGING.md](PACKAGING.md)). Mit `--agent-sandbox` läuft
dort auch die bubblewrap-Sandbox: podman maskiert `/proc`, das
bubblewrap selbst mounten muss; ohne die Option sagt der Tab das. Im
Container bubblewrap wählen – podman kann dort keine eigenen Container
starten.

Ein MCP-Client kann dem gleichen lokalen Modell mit `--mcp-tools agent`
(`run_llm_agent`) eine Aufgabe übergeben; dieses Modell kann nur lesen
([MCP_de.md](MCP_de.md) §9.9).

### Mit dem Agenten sprechen

Der Button **🎤** im Tab spricht mit dem Agenten, **🔊** liest seine
Antworten vor. Sprache erkennt das LLM-Profil des Tabs (LLM Profiles,
*Advanced*): lokal mit Whisper – nichts verlässt den Rechner – oder ein
OpenAI-kompatibler Server (`/audio/transcriptions`; ein entfernter fragt,
bevor er eine Aufnahme hört). Antworten spricht eine lokale Piper-Stimme.

- **Mikrofon-Modi** (Einstellungen → Stimme): *Push-to-talk* (Button halten,
  oder die Hold-Taste, Default **F9**, solange das Agent-Dock den Fokus
  hat), *Toggle* (Klick startet, erneuter Klick oder eine Pause beendet)
  und *Gespräch* (nach jeder gesprochenen Antwort hört es wieder zu;
  Klick auf den Button beendet).
- **Erkannter Text** landet im Aufgabenfeld zum Lesen und Senden, oder
  wird sofort gesendet (ein Gespräch sendet immer).
- **Was gesprochen wird:** nur die Antwort – keine Tool-Aufrufe, kein Code
  (ein kurzer Satz sagt, dass Code angezeigt wird), keine URLs oder langen
  Pfade. Stop, Esc, Tippen oder eine neue Aufgabe beenden es. Lehnt axross
  einen Tool-Aufruf ab (Files read-only, nicht erlaubt, keine Permission),
  sagt die Stimme das kurz; die erste Sprachnutzung einer Session grüßt.
- **Sprache:** Deutsch oder Englisch, oder *der Antwort folgen*. In
  deutscher Sprache werden englische IT-Begriffe (Server, Backup, Pull
  Request, …) englisch gesprochen; ein Begriff, den die Antwort in
  `{Klammern}` schreibt, ebenso (die Klammern werden nicht angezeigt).
- **Stimmen** (ein Tab je Sprache): die Stimme, die die Sprache spricht
  (Deutsch: Thorsten oder Kerstin, Englisch: Ryan oder Lessac), ob sie
  heruntergeladen ist, **Download** (ein zweiter Klick bricht ab) und
  **Anhören** – spricht zwei Beispielsätze mit den Werten des Tabs,
  gespeichert oder nicht, über den Output aus *Einstellungen → Audio*; ein
  zweiter Klick stoppt. Jede Stimme behält eigene Werte, wie sie spricht:
  *Tempo* (0,5-2×), *Tonhöhe* (±6 Halbtöne; Piper kennt keine Tonhöhe, also
  wird die Sprache um den Faktor langsamer erzeugt und dann um ihn höher
  resampelt – die Länge bleibt), *Ausdruck* und *Rhythmusvariation*
  (wie stark Tonfall und Lautlängen variieren, 0-200 %), *Lautstärke* (Anteil
  an der Lautstärke der Ausgabe, 10-100 %) und *Pause zwischen Sätzen* (0-2 s);
  *Zurücksetzen* setzt einen Wert zurück, *Alle zurücksetzen* alle Werte der Stimme.
  Jede gesprochene Antwort nutzt sie.
- **Einrichtung:** `pip install axross[voice]` (piper-tts, faster-whisper;
  in axross-full enthalten), dann **Download** neben einer Stimme auf der
  Seite Stimme, oder *Hilfe → Funktionen…*, Gruppe **Stimme**, für Stimmen und
  ein Whisper-Modell (gepinnte Checksummen, nach
  `~/.local/share/axross/voice/`).
- **Sicherheit:** Bestätigungen werden immer geklickt, nie gesprochen; im
  paranoiden Security Mode ist das Mikrofon aus; Audio und Transkripte
  bleiben im Speicher.

## Mail-Docks und Mail-Projekte

**Tools → Mail → Mail-Docks…** richtet Agenten ein, die je ein Postfach beobachten (ein
gespeichertes IMAP-, POP3- oder Exchange-Profil und ein Ordner). Jedes Dock hat ein
eigenes Panel: was es beobachtet, wann es wieder läuft, sein Log (mit jedem
Tool-Aufruf seines Agenten), *Jetzt ausführen*, *Stopp* (beendet den laufenden
Durchgang; eine Mail, die auf deine Antwort wartet, wird nicht gesendet), *Pause* (bleibt
beim nächsten Start erhalten, wie *Nach seinem Timer ausführen* in den Einstellungen abzuwählen),
*Einstellungen…* und *Drafts-Ordner öffnen* (die POP3-Entwürfe, in einem Pane). Ein
geschlossenes Dock kommt über **Ansicht → Panels** zurück; das Fenster Mail-Docks legt
Docks an, bearbeitet, zeigt und entfernt sie. Ein Dock braucht ein Postfach. Einstellungen: Intervall, die **Anweisungen** für jeden Lauf,
LLM-Profil, **Sandbox**-Profil (Modell und Agent laufen darin, die Zugangsdaten des
Postfachs nie), die **Sende-Regel** und der SMTP-Server.

- *Nie senden – nur Entwürfe*: Antworten landen im Entwürfe-Ordner (IMAP APPEND mit
  \Draft; POP3: im Entwurfsordner des Docks).
- *Vor jeder Mail fragen*: eine Mail wartet im Panel auf *Senden* / *Nicht senden*
  (nach 30 Minuten ohne Antwort nicht gesendet).
- *Dem Absender ohne Nachfrage antworten*: Antworten an den Absender der beantworteten
  Mail (und an die *erlaubten Empfänger*, Adressen oder `@domain`) gehen sofort raus;
  alle anderen warten auf dein Ja. Der Absender ist die From-Adresse der Mail: ein *Reply-To*,
  das die Mail nennt, ist jemand anderes und wartet ebenfalls auf dein Ja.
  Es zählt nur der Absender einer Mail, die in diesem Lauf als neu
  gelistet wurde, und eine Antwort mit dem Text einer anderen Mail (ihre
  Codes, Links, Adressen, 8 oder mehr Wörter am Stück oder Zitate über die
  beantwortete Mail hinaus) wartet auch dann auf dein Ja. Betreff und die
  Namen der Empfänger werden wie der Text geprüft. Alles, was ein Werkzeug
  von einer anderen Mail gezeigt hat, zählt als ihr Text: ihr Betreff in
  der Liste, ihr Dateiname, die Links ihres HTML-Teils. Ein Code zählt nach
  seinen Ziffern, wie auch immer er geschrieben ist – mit Leerzeichen,
  gruppiert, in anderen Ziffern, als Zahlwörter, rückwärts oder kodiert –,
  und über die ohne Nachfrage gesendeten Mails dieses Laufs und der Läufe
  des Docks in den letzten 7 Tagen; ein Code aus Buchstaben und Ziffern
  oder das Token eines Links zählt mit oder ohne Trennzeichen. Was das Dock
  selbst ohne Nachfrage an mehrere Leute geschickt hat – seine Signatur,
  in einem Thread zitiert – und seine eigene Adresse zählen nicht als Text
  einer anderen Mail, und bei der Prüfung über mehrere Mails zählt nur,
  was die neue Mail hinzufügt. Jede als neu gelistete Mail bekommt höchstens eine Antwort ohne
  Nachfrage. Notizen anderer Docks zählen als Text einer anderen Mail, und
  ein Dock berichtet nicht an sich selbst. Eine Mail, die auf *Senden*
  wartet, wird umgebrochen; eine lange Folge von Leerzeichen erscheint als
  *[N Leerzeichen]*.

Der Agent eines Docks hat nur die Mail-Werkzeuge (`mail_list_new`, `mail_list`,
`mail_read`, `mail_analyse`, `mail_draft`, `mail_send`, `dock_report`) und schreibt keine
Dateien. Mail-Inhalt ist in jedem Ergebnis als nicht vertrauenswürdig markiert; eine
Mail kann weder Empfänger hinzufügen noch die Regel ändern. `dock_report` hinterlässt
einem anderen Dock eine Notiz, die es beim nächsten Lauf liest – die Notiz allein
startet ihn. Ein Lauf ohne neue Mail und ohne Notiz fragt das Modell nichts. Eine Mail
gilt als erledigt, sobald der Agent sie gelesen, analysiert oder beantwortet hat – eine,
die er nur in `mail_list_new` sah, oder eine aus einem fehlgeschlagenen oder gestoppten
Lauf ist beim nächsten Lauf wieder neu. SMTP:
STARTTLS oder TLS mit geprüftem Zertifikat, unverschlüsselt nur zu diesem Rechner; das
Passwort liegt im Schlüsselbund.

**Tools → Mail → Mail-Projekt…** importiert `.eml`- und Outlook-`.msg`-Dateien, Outlook-Datendateien
(`.pst`, `.ost`, auch die von Outlook 2013; jede Nachricht als `.eml` mit ihren originalen
Transport-Headern), mbox, Maildir,
ganze Ordner oder den Ordner eines Postfach-Profils in einen Projektordner und analysiert
jede Nachricht offline: Received-Kette mit Verzögerungen, SPF/DKIM/DMARC wie
aufgezeichnet, ein From-Name mit fremder Adresse, abweichende Reply-To- und
DKIM-Domains, Links, deren Text woanders hinzeigt als der Link, und Anhänge (Programme,
Makros, doppelte Endungen, Rechts-nach-links-Zeichen, Inhalt passt nicht zum Namen). Die
Liste ist nach Verdacht sortiert; der Tab *Nachricht* zeigt die Mail selbst mit entschärftem
HTML (keine Skripte, Styles, Frames, Formulare, nichts wird geladen, jeder Link mit seinem
echten Ziel daneben, geöffnet erst nach Nachfrage). *SPF / DKIM / DMARC im DNS prüfen*
(aus, solange nicht gewählt – die Abfragen verraten, welche Domains du ansiehst) prüft
live: SPF für die Adresse des einliefernden Servers, jede DKIM-Signatur gegen den
veröffentlichten Schlüssel, die DMARC-Regel und ihre Ausrichtung; ein Mail-Dock hat
denselben Schalter. *Agent fragen…* öffnet einen Agent-Tab auf dem
Projektordner, nur lesend, mit einem Analyse-Prompt. Im Ordner: jede Nachricht wie
importiert (`messages/<sha256>`), ihr Bericht (`reports/<sha256>.json`), `index.sqlite`,
`index.csv` und `PROJECT.md`.

## Einstellungen

**Bearbeiten → Einstellungen…** (**Strg+,**; unter macOS im Programm-Menü) bündelt
alle Einstellungen von axross in einem Fenster: links die Kategorien,
rechts die Seite der gewählten, darüber ein Feld, das eine Einstellung
über ihren Namen findet (*sudo*, *proxy* oder *zoom* tippen).

| Kategorie | Einstellungen |
|---|---|
| Allgemein | Sprache (gilt ab dem nächsten Start), Layout der letzten Session beim Start wiederherstellen, wann ein Pane aktiv wird (per Klick oder nach 0,5–3 s Maus im Pane), die Tour „Erste Schritte“ beim nächsten Start anbieten (siehe [Handbuch und Touren](#handbuch-und-touren)) |
| Darstellung | Theme, kompakter Modus, einfarbige Symbole, Symbolfarben (*Wie das Theme*; *Eigene Farben in jedem Theme* – auch in Hacker und Amber, die jedes Symbol in einer Farbe zeichnen; *Eine Farbe* nach Wahl), Schriftgröße (Zoom), versteckte Dateien hervorheben und ihre Farbe (eine Farbe, die auf dem Theme schwer lesbar ist, erst nach Rückfrage) |
| Symbolleiste | Die Knöpfe nach Kategorie gruppieren, die Farbe jeder Kategorie hinter ihren Knöpfen zeigen, die Farbe jeder Kategorie (Verbindungen, Fenster & Panes, Dateien & Suche, Medien, LLM & Agent, Tools & System, Extensions), *Auf Standard zurücksetzen* |
| Dateien & Panes | Versteckte Dateien anzeigen, Größenlimit beim Öffnen, parallele Übertragungen, der SQLite-Browser (Zeilen je Seite, die Sicherung vor der ersten Änderung und wie viele bleiben, standardmäßig schreibgeschützt), RAM-Workspaces (an / aus, Größenlimit, frei gehaltener Speicher) und temporäre Dateien im RAM (gilt ab dem nächsten Start) |
| Netzwerk & Proxy | Der Standard-Proxy, die Ausnahmen (*Kein Proxy für*), ein PAC-Skript, ein Test |
| LLM-Profile | Die LLM-Server des Agent-Docks und des Docks *Analyse (sift)*; *Modelle abrufen* öffnet eine Liste mit Größe, Parametern, Quantisierung und dem geladenen Modell, soweit der Server sie meldet |
| Analyse (sift) | Automatische Analyse der gewählten Datei (aus: eine Auswahl nennt die Datei nur, *Analysieren* erklärt sie), das LLM-Profil von *Mit LLM analysieren* (das aktive oder ein eigenes – der Agent behält seine Wahl), höchstens gelesene Bytes pro Datei (begrenzt auch die Kopie einer Remote-Datei), Zeitbudget pro Datei, Vision, Kontext-Tokens (0 = was der Server meldet), Tags pro Datei, Kategorien (eine pro Zeile), Ergebnisse von sift im Cache behalten, *Cache leeren*; die Version von sift, oder ein Link auf *Hilfe → Funktionen…*, wenn dieser Build kein sift hat |
| Agent | Allgemein, Prompts, Zugriff, Sandboxes, MCP-Server, MCP-Quellen, Sessions |
| Stimme | Antworten vorlesen, gesprochene Sprache, die Stimme jeder Sprache (Download, Anhören) und wie sie spricht (Tempo, Tonhöhe, Ausdruck, Rhythmusvariation, Lautstärke, Pause zwischen Sätzen), Mikrofon-Modus, Haltetaste, erkannten Text einfügen oder senden, die Pause, die das Sprechen beendet |
| Audio | Audio-Backend (Automatisch, PipeWire, PulseAudio; das Backend dieses Laufs wird gezeigt, eine Änderung gilt ab dem nächsten Start), Ausgabegerät und Lautstärke (skaliert alles, was axross abspielt) mit *Testton abspielen*, Eingabegerät und Lautstärke (Verstärkung) mit *Mikrofon testen* (eine Pegelanzeige) und *3 s aufnehmen und abspielen*, das Ergebnis der Audio-Prüfung und *Audio erneut prüfen* |
| Metadaten | Wie *Metadaten entfernen* schreibt, vorher fragen |
| Suche | Gleichzeitig durchsuchte Hosts von *Auf Netzwerk-Hosts suchen*; wo der Offline-Index und der Index der Duplikatsuche liegen |
| Sicherheit | Paranoider Sicherheitsmodus (bleibt für den nächsten Start; `AXROSS_SECURITY_MODE` in der Umgebung hat Vorrang), das sudo-Passwort merken |
| Extensions | Welche Extensions eingeschaltet sind |
| Updates | Beim Start nach Updates suchen, Updates automatisch herunterladen, *Jetzt prüfen*, die letzte Prüfung (siehe [Updates](#updates)) |
| Logging | Die Gesamtstufe (DEBUG, INFO, WARNING, ERROR), eine Stufe je Bereich (*Erben*, eine Stufe oder *Aus*; Bibliotheken von Dritten WARNING), Größe und Rotation der Log-Datei, *Ins Terminal loggen (stderr)*, wiederholte Meldungen zusammenfassen, *Auf Standard zurücksetzen* (siehe [Logging](#logging)) |

Die Seite **Analyse (sift)** schreibt `~/.config/axross/analysis.json`;
das offene Dock *Analyse (sift)* übernimmt eine gespeicherte Änderung
sofort und erklärt die gezeigte Datei neu. Die Grenzen sind die von sift
– ein Wert, den sift ablehnen würde (ein Kontext von 100 Tokens, eine
doppelte Kategorie), wird über der Seite genannt, und nichts wird
gespeichert. Die Ergebnisse von sift liegen im Cache `~/.cache/axross/sift`
(`$XDG_CACHE_HOME/axross/sift`, nur für dich lesbar); *Cache leeren*
entfernt dort die Einträge von sift und sonst nichts. Eine beschädigte
`analysis.json` wird wie die Standardwerte gelesen und bleibt als
`analysis.json.unreadable-…` daneben liegen, bevor das nächste Speichern
sie ersetzt.

Die Seite **Audio** greift erst auf Qt Multimedia zu, wenn die
Audio-Prüfung (ein eigener Prozess) geantwortet hat; scheitert sie,
nennt die Seite den Grund, die Tests bleiben aus, und das Backend lässt
sich trotzdem wählen und speichern. Ein gespeichertes Gerät, das nicht
eingesteckt ist, bleibt als *(nicht verbunden)* in seiner Liste – bis
es wieder da ist, spielt das Standardgerät des Systems. Ein Gerät, das
bei offener Seite eingesteckt wird, erscheint sofort.

**OK, Übernehmen, Abbrechen** gelten auf jeder Seite gleich: geschrieben
werden nur Seiten, deren Werte geändert wurden; *OK* und *Übernehmen*
prüfen zuerst jede geänderte Seite und speichern gar nichts, solange
eine ein Problem hat (diese Seite wird gezeigt, das Problem steht
darüber); dann wird jede geänderte Seite gespeichert und wirkt sofort.
*Abbrechen*, Esc und das [x] verwerfen, was nicht übernommen wurde.

### Logging

Steuerzeichen, Escape-Sequenzen und Bidi-Zeichen in dem, was ins Log
geht (Remote-Dateinamen, Antworten von Servern), werden maskiert
geschrieben – in die Log-Datei, das Terminal, das Log-Dock und das
MCP-Audit-Log –, damit ein Name keine Log-Zeilen oder Farben vortäuschen
kann; Remote-Namen mit CR, LF oder C1-Zeichen werden abgelehnt.

Die Seite **Logging** bestimmt, was ins Log kommt – ohne es
vollzuschreiben. Jeder Teil von axross gehört zu genau einem Bereich:
Anwendung, Protokolle (ein Eintrag je Familie: SFTP / SSH / SCP / rsync,
SMB / DFS, FTP / TFTP, WebDAV, Cloud-Speicher, NFS / iSCSI, Mail / News,
WinRM / WMI, Datenbanken, Git / SVN, Geräte, Altprotokolle,
Verbindungen & Proxy), Lokale Dateien, Übertragungen, Indexierung /
Suche, Analyse, Agent / LLM, MCP (Client und Server), Skripte, Medien /
Audio / Stimme, Update, Sicherheit, Terminal, Extensions, Oberfläche und
Bibliotheken von Dritten (paramiko, smbprotocol, urllib3 und requests,
die Cloud-SDKs, Pillow, asyncio, …). Ein Bereich steht auf *Erben* (die
Stufe des Bereichs darüber, ganz oben die Gesamtstufe), DEBUG, INFO,
WARNING, ERROR oder *Aus*. Die Gesamtstufe ist INFO; Bibliotheken von
Dritten stehen auf WARNING, DEBUG für SMB zeigt also die SMB-Schritte von
axross, nicht jedes Paket der Bibliothek. Ein Bereich auf DEBUG verfolgt
ein Problem dort, während der Rest auf INFO bleibt – seine Debug-Zeilen
entstehen gar nicht erst, solange der Bereich leiser steht.

Die Log-Datei ist `~/.local/state/axross/logs/axross.log` (nur für dich
lesbar); sie rotiert bei 5 MiB und behält 3 rotierte Dateien – beides
wird auf der Seite eingestellt (1–100 MiB, 1–20 Dateien). *Ins Terminal
loggen (stderr)* schreibt dieselben Zeilen ins Terminal, aus dem axross
gestartet wurde. *Wiederholte Meldungen zusammenfassen* (an, 10 s): eine
Meldung, die einer vor weniger als dieser Zeitspanne geschriebenen
gleicht (gleicher Bereich, gleiche Stufe, gleicher Text und Fehler),
wird gezählt statt geschrieben, die Zahl folgt als eine Zeile,
`Last message repeated 999 more times in 10.0 s: ...` – ein Timer, der
alle 10 ms scheitert, ergibt zwei Zeilen je Zeitspanne, nicht hundert
pro Sekunde. *Auf Standard zurücksetzen* zeigt die Standardwerte; *OK*
oder *Übernehmen* speichert sie. Jede Änderung wirkt sofort und steht in
`~/.config/axross/logging.json`.

`--debug` auf der Kommandozeile setzt für diesen Lauf jeden Bereich von
axross auf DEBUG und schreibt ins Terminal; `--verbose` hebt jeden
Bereich auf mindestens INFO, ebenfalls mit Ausgabe im Terminal.
Bibliotheken von Dritten behalten dabei ihre Stufe, und die Seite sagt,
solange ein solches Flag gilt.

Eine Meldung über 64 KiB wird im Log gekürzt, mit einem Hinweis auf ihre
Größe; das Log-Dock zeigt höchstens 8 KiB einer Zeile und sagt, wie viele
Bytes die Log-Datei darüber hinaus hat. Eine kopierte Datei ist eine
DEBUG-Zeile, eine gescheiterte eine ERROR-Zeile.

**Ein Hänger oder ein Absturz.** Neben dem Log bekommt `crash.log` (nur für
dich lesbar) eine Zeile je Start – Version und Prozess-ID – und den Stack
jedes Threads:

- bei einem Absturz (Segfault, Abort);
- auf `kill -USR1 <pid>` (Linux, macOS): Der Prozess läuft weiter; die
  Startzeile nennt den Befehl mit seiner PID;
- von selbst, wenn das Fenster 10 s nicht geantwortet hat: ein Abzug je
  Hänger (unter faulthandlers `Timeout (0:00:10)!`) und darunter, sobald
  das Fenster wieder antwortet, `--- GUI stalled >= 10 s: … s in all ---`.
  Höchstens drei je Start, dann sagt eine Zeile, dass der Wächter aufhört;
  ein Dialog, der auf dich wartet, ist kein Hänger, ein schlafender
  Rechner auch nicht (erkannt an dem, was der Zeitgeber schrieb; ein
  Abzug durch ihn sagt es). `AXROSS_GUI_WATCHDOG_SECONDS` setzt die Grenze
  (0: aus).

Die eigenständigen Programme haben ihre eigenen: `axross-markdown` in
`~/.local/state/axross-markdown/logs/` (`axross-markdown.log` und
`crash.log`, das Fenster überwacht wie das von axross),
`axross-headless-mcp` im Log-Ordner von axross (seine Zeilen in
`axross.log`, eine eigene `crash-mcp.log`). Ein
Stack nennt Module und Funktionen – nie den Inhalt einer Datei.

*Tools → Netzwerk & Proxy…, LLM-Profile…, Agent-Einstellungen…, MCP-Server…,
Metadaten-Einstellungen…* und *Extensions → Extensions verwalten…* öffnen das
Fenster *Einstellungen* auf ihrer Seite. *Ansicht → Versteckte Dateien
anzeigen* (**Strg+H**), *Ansicht → Theme* und *Ansicht → Vergrößern /
Verkleinern / Normale Größe* bleiben schnelle Schalter; sie werden
sofort gespeichert, wie die Seite.

## Updates

**axross-base und Packs.** `axross-base` enthält nur den Kern; jedes pip-Extra, jede
mitgelieferte Erweiterung und die Feature-Gruppen sind *Units*, die es aus seinem eigenen
Release nachlädt: *Hilfe → Funktionen… → Packs…* listet sie mit Downloadgröße; *Hinzufügen* holt
die Wheels der Unit (aus dem Release, sonst dieselbe Datei von PyPI) und prüft Signatur,
Pack-Manifest und die SHA-256 jedes Wheels, bevor etwas entpackt wird; *Entfernen* löscht,
was keine andere Unit braucht. Eine Unit aus reinen Python-Wheels ist sofort nutzbar;
eine mit nativem Wheel und das Entfernen wirken beim nächsten Start. Ein Update des
Binaries bringt die installierten Units des neuen Releases mit, bevor das Binary geholt
wird; wurde das Pack-Manifest des Releases neu ausgestellt (dieselbe Version, ein Pack
repariert), bietet *Hilfe → Funktionen…* *Packs aktualisieren* an, genauso geprüft.

Die One-File-Binaries (`axross-full`, `axross-slim`, das macOS- und das
Windows-`axross-slim`) aktualisieren sich aus den GitHub-Releases von
`c0decave/axross`:

- **Check beim Start.** Einmal pro Start, etwa zwei Sekunden nachdem das
  Fenster erscheint, fragt axross die GitHub-API nach dem neuesten
  Release: ein https-Request, im Hintergrund; der Start wartet nie darauf. Eine
  neuere Version erscheint als **Update auf X.Y.Z installieren…** rechts in der
  Statusleiste und im *Hilfe*-Menü. Ein gescheiterter Check (kein Netz,
  GitHubs Rate Limit) ist eine Zeile im Log und der Status auf *Einstellungen →
  Updates*, nie ein Dialog. Releases mit Draft- oder Prerelease-Markierung
  werden ignoriert.
- **Hilfe → Nach Updates suchen…** prüft sofort und zeigt die Antwort, auch
  wenn axross aktuell ist. Lässt sich `settings.json` nicht schreiben,
  zeigt die Prüfung trotzdem ihr Ergebnis, und das gescheiterte Schreiben
  steht im Log.
- **Das Update-Fenster** zeigt diese und die neue Version, die Release
  Notes (als Markdown dargestellt; Bilder und andere Ressourcen darin
  werden nie geladen, HTML darin erscheint als Text, und nur http- und
  https-Links öffnen sich, im Browser) und einen Link zur Release-Seite
  und bietet **Herunterladen und installieren**, **Diese Version überspringen** (für diese Version kein Hinweis mehr;
  von Hand gefragt, wird sie trotzdem angeboten) und **Später erinnern**
  (kein Hinweis bis zum nächsten Start).
- **Herunterladen und installieren** lädt das Binary dieses Builds (axross-full
  bekommt axross-full, ein Slim-Build sein Slim-Binary), prüft dessen
  SHA-256 gegen die `SHA256SUMS` desselben Release (und gegen GitHubs
  eigenen Digest der Datei) und lehnt alles ab, was nicht passt – dann
  wird nichts ersetzt, und die Teildatei wird gelöscht. Vorher muss die
  `SHA256SUMS` selbst gültig signiert sein: `SHA256SUMS.sig` ist eine
  Ed25519-Signatur mit dem axross-Release-Key, dessen Public Key in axross
  eingebaut ist. Ein Release ohne sie, oder mit einer, die nicht
  verifiziert, wird abgelehnt („The update is refused: release X.Y.Z is
  not signed with the axross release key“) – wer das Release ändern kann,
  kann dessen Checksummen ändern, aber nicht diese Signatur erzeugen. Eine geprüfte
  Datei ersetzt das laufende Binary mit einem atomaren Rename, mit den
  Permissions der alten Datei; die alte bleibt daneben als
  `<name>.previous`. Sie wirkt ab dem nächsten Start; **Jetzt neu starten**
  schließt axross (es fragt nach ungespeicherter Arbeit wie bei jedem
  Schließen) und startet die neue Version.
- **Ein Ordner ohne Schreibrecht** (ein von root installiertes Binary)
  wird nicht angefasst: die geprüfte Datei landet in
  `~/.cache/axross/update/`, und **Speichern unter…** legt eine Kopie ab, wo du
  willst.
- **Windows** kann ein laufendes Programm nicht ersetzen: die neue Version
  wird neben der alten als `axross-slim-windows-x64-X.Y.Z.exe` gespeichert;
  axross schließen und die alte Datei durch sie ersetzen (oder die neue
  starten).
- **Eine Python-Installation** (pip oder ein Source-Checkout) wird nie
  ersetzt; das Fenster nennt `pip install -U axross`.

*Einstellungen → Updates*: **Beim Start nach Updates suchen** (an), **Updates automatisch herunterladen** (aus: der Hinweis bietet den Download an; an:
eine beim Start gefundene Version wird im Hintergrund geladen, geprüft und
installiert und wartet auf den nächsten Start), **Jetzt prüfen** und Zeit und
Ergebnis des letzten Checks. Kontaktiert werden nur `github.com`,
`api.github.com`, `release-assets.githubusercontent.com` und
`objects.githubusercontent.com`, über https;
jeder Redirect wird gegen diese Liste geprüft. Der Default-Proxy
(*Netzwerk & Proxy*) wird benutzt; ohne ihn `https_proxy` aus dem
Environment. Der Check beim Start läuft nicht mit
`AXROSS_NO_UPDATE_CHECK=1` im Environment oder im Paranoid Security Mode;
*Jetzt prüfen* funktioniert trotzdem.

## Verbindungen im Hintergrund

axross verbindet sich nicht von selbst, ohne zu fragen. Vor der Versionssuche
beim Start, der Suche nach der Begleit-App, wenn sich ein Telefon in
Nachrichten verbindet, und der Pack-Prüfung eines Ein-Datei-Programms fragt
eine Karte im Fenster: **Immer** (ab jetzt ohne Nachfrage), **Ja** (dieses
eine Mal), **Nein** (jetzt nicht; nächstes Mal wird wieder gefragt). Die Karte
zu schließen heißt Nein, und vor der Antwort wird nichts gesendet. Was du
selbst startest, wird nie nachgefragt. Auch die Suche beim Start selbst (oben)
läuft also erst nach deinem Ja.

**Hilfe → Verbindungen im Hintergrund…** zeigt, was sich von selbst verbunden
hat – Zeit, Zweck, Host, Ergebnis, Bytes –, auch das, was du eingerichtet hast
und unbeaufsichtigt läuft (Neuverbindungen, ein Chat, der beim Start verbindet,
geplante Aufträge, Mail-Docks nach Zeitplan), und was abgelehnt wurde. Dort
stellst du jeden Zweck auf **Immer fragen**, **Immer erlauben** oder **Nie**;
**Protokoll leeren** leert das Protokoll. Kommandozeile, MCP-Server und Skripte
haben kein Fenster: dort verbindet nur, was auf *Immer erlauben* steht.

## Konfigurationsdateien

- `~/.config/axross/profiles.json` – Verbindungsprofile (`0o600`).
- `~/.config/axross/bookmarks.json` – Bookmark-Bar.
- `~/.config/axross/session.json` – Pane-Layout, Größe und Lage des Fensters und
  Dock-Layout beim letzten Beenden; beim Start wiederhergestellt,
  außer *Beim Start das Layout der letzten Session wiederherstellen*
  (Einstellungen → Allgemein) ist aus. Das `window`-Objekt hält auch das Aussehen (Theme,
  kompakter Modus, einfarbige Symbole, Schriftgröße, versteckte Dateien hervorheben) und die Sprache.
- `~/.config/axross/settings.json` – kleine Einstellungen: Größenlimit
  beim Öffnen, Pane-Aktivierung, wie Metadaten entfernt werden und ob vorher gefragt wird, das sudo-
  Passwort merken, gleichzeitig durchsuchte Hosts, der Sicherheitsmodus, die
  Update-Einstellungen (`update_check_at_start`, `update_auto_download`,
  eine übersprungene Version, die letzte Prüfung), ob der nächste Start die
  Tour „Erste Schritte“ anbietet (`offer_tour_at_start`).
- `~/.config/axross/proxy.json`, `llm.json`, `extensions.json` – Standard-
  Proxy, LLM-Profile, eingeschaltete Extensions (Secrets im Keyring).
- `~/.config/axross/agent/voice.json` – die Einstellungen der Stimme (`0o600`).
- `~/.config/axross/audio.json` – die Audio-Einstellungen: Backend,
  Ausgabe- und Eingabegerät, Lautstärken (`0o600`).
- `~/.config/axross/column_prefs.json` – Reihenfolge, Breiten und
  ausgeblendete Spalten, eine Datei für alle Panes; ein Pane schreibt nur,
  was du darin geändert hast, die Änderung eines anderen Panes bleibt.
- `~/.config/axross/agent/settings.json` – Agent-Einstellungen (Modi, Zugriff,
  Sandbox-Profile, MCP-Server; `0o600`).
- `~/.config/axross/agent/sessions/` – eine JSON-Datei je behaltenem Agent-Tab (`0o600`).
- `~/.config/axross/<provider>_token.json` – OAuth-Refresh-Tokens (`0o600`).
- `~/.config/axross/ramfs.json` – RAM-Workspace-Einstellungen. `"tmpfs_enabled": true`
  legt jede Temp-Datei des Prozesses (Download-/Upload-Buffer ab 8 MiB,
  Archiv-Entpacken, FUSE-Write-Buffer) auf eine RAM-Disk (`/run/user/$UID`,
  sonst `/dev/shm`) statt auf die Platte: nichts landet auf der Platte, aber
  es kostet RAM, daher standardmäßig aus. Ein im Environment gesetztes
  `TMPDIR` gewinnt immer.
- Eine Konfigurationsdatei, die kein gültiges JSON ist (eine misslungene
  Handänderung), wird nie überschrieben: axross behält sie als
  `NAME.unreadable-<Zeit>-<id>` daneben und beginnt die Datei neu; eine,
  die es gar nicht lesen kann (Rechte), wird nicht geschrieben.
- `~/.config/axross/logging.json` – die Logging-Einstellungen: Gesamtstufe, Stufe je Bereich,
  Größe und Rotation der Log-Datei, Terminal, Zusammenfassen wiederholter Meldungen
  (`0o600`).
- `~/.local/state/axross/logs/axross.log` – rotierendes Logfile (5 MiB, 3 rotierte
  Dateien, sofern *Bearbeiten → Einstellungen… → Logging* nichts anderes sagt; `0o600`).
- `~/.local/state/axross/logs/crash.log` – der Stack jedes Threads bei einem Absturz,
  auf `kill -USR1 <pid>` und nach einem GUI-Hänger von 10 s; eine Zeile je Start
  (`0o600`, ab 1 MiB nach `crash.log.1` verschoben).

## Wo es weitergeht

- **Nur verbinden?** [OAUTH_SETUP.md](../OAUTH_SETUP.md) führt durch
  die Cloud-Storage-App-Registrierungen.
- **Auf feindlichen Netzen?** [OPSEC.md](OPSEC.md) listet jeden
  Client-zu-Server-Fingerprint, den axross sendet, plus Mitigations.
- **axross von einem LLM aus steuern?** [MCP_de.md](MCP_de.md) ist
  die kanonische Protokoll-Referenz.
- **Extensions schreiben oder einschalten?** [EXTENSIONS.md](EXTENSIONS.md)
  erklärt Vertrauen, Pausieren und die `api` der Extensions (englisch).
- **Bauen oder beitragen?** [DEVELOPMENT.md](DEVELOPMENT.md) hat
  Test-Suite, Lab-Compose und Coverage-Matrix.
