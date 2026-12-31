# App holen und App analysieren

*Werkzeuge > App holen…* holt eine Android-App von **F-Droid** oder aus den **Releases
eines GitHub- oder GitLab-Projekts**, prüft sie und legt sie in einem Ordner ab.
*App analysieren (APK / IPA)…* im Rechtsklick-Menü einer `.apk`- oder `.ipa`-Datei auf der
lokalen Platte zeigt, was darin steckt. Beides braucht kein Konto. Google Play und der
App Store sind weitere Quellen, die ein Konto von Ihnen brauchen; sie sind standardmäßig aus
(siehe die letzten Kapitel).

English: [FETCH_APP.md](FETCH_APP.md)

## App holen…

1. **Quelle** wählen.
   - *F-Droid*: App- oder Paketname (`org.fdroid.fdroid`) eingeben, *Suchen*; App und
     Version wählen. Das offizielle Repository ist eingebaut; *Repository hinzufügen…*
     fügt ein weiteres hinzu - nötig sind eine `https://`-Adresse und der
     SHA-256-Fingerabdruck seines Signaturzertifikats; nur ein Index, der mit genau
     diesem Zertifikat signiert ist, wird angenommen.
   - *GitHub-/GitLab-Releases*: Adresse des Projekts (`https://github.com/besitzer/repo`,
     `https://gitlab.com/gruppe/projekt`) eingeben, *Releases auflisten*; jede APK der
     letzten Releases wird gelistet (Debug- und unsignierte Builds fehlen, der beste
     Treffer für die ABI steht oben).
2. **Zielordner** wählen und *Herunterladen*. *Die App nach dem Download analysieren*
   schreibt `analysis.json` und `analysis.md` neben die App und zeigt den Bericht.
3. Das Fenster bleibt die ganze Zeit bedienbar; *Abbrechen* stoppt die Arbeit sofort.

### Was geprüft wird

- **F-Droid**: JAR-Signatur von `entry.jar` gegen den festen Fingerabdruck; Index nicht
  älter als `maxAge` und nicht älter als der zuletzt gesehene (Rollback); Index (oder
  Diff) gegen SHA-256 und Größe aus `entry.json`; APK gegen SHA-256 und Größe des Index;
  dann die eigene Signatur der APK (v1, v2, v3), deren Zertifikat der Index nennen muss.
- **GitHub / GitLab**: nur https und die Hosts des Projekts; SHA-256 aus dem `digest` des
  Assets oder einer Prüfsummendatei des Releases (gibt es keine, steht das in
  `info.json`); Signatur v1/v2/v3; der Signierer wird beim ersten Mal gemerkt - ein
  anderes Zertifikat bei einem späteren Release wird abgelehnt, bis Sie die Änderung
  annehmen.

Eine Datei, die einen Schritt nicht besteht, wird gelöscht, nie behalten.

### Ergebnis

`<Ziel>/<Quelle>/PKG-VERSION/` mit `base.apk`, `info.json` (Quelle, URLs, Hashes,
Fingerabdrücke der Signierzertifikate, Signaturverfahren, Version, ABIs, was geprüft
wurde, Zeit) und optional `analysis.json` / `analysis.md`. Namen erzeugt axross selbst;
ein vorhandener Ordner wird nie überschrieben.

## App analysieren

Die Datei liest **unser eigener Parser in einem eigenen Prozess** mit Speicher-, CPU- und
Zeitgrenze; Abbrechen (oder das Fenster schließen) beendet ihn, eine Zip-Bombe, eine
beschädigte Struktur oder eine absurde Anzahl enden mit einem Satz. Nichts wird
ausgeführt oder installiert.

**APK**: Paket, Versionen, SDK-Stufen; Debug-, Backup- und Klartext-Flags;
Netzwerk-Sicherheitskonfiguration; Berechtigungen; Activities, Services, Receiver und
Provider mit „exported“ und Intent-Filtern; Deep Links; Signaturverfahren und
Signierzertifikat; native Bibliotheken; DEX-Klassen, URLs, Hosts, IP-Adressen und
maskierte geheimnisartige Zeichenfolgen; bekannte Tracker.

**IPA**: Info.plist, jedes Mach-O (Architekturen, `cryptid`, Bibliotheken, Codesignatur
mit Kennung, Team-ID, CodeDirectory-Hash, Entitlements, Zertifikaten), Frameworks und
Erweiterungen, Privacy-Manifeste, das eingebettete Provisioning-Profil. Eine
App-Store-Programmdatei ist FairPlay-verschlüsselt: sie wird **nicht entschlüsselt**, ihr
Code wird nicht analysiert - der Bericht sagt das.

Die Trackerliste ist eine kleine eigene; ein Treffer heißt „das SDK ist enthalten“, nicht
„es ist aktiv“. *JSON exportieren…* und *Markdown exportieren…* speichern den Bericht.

## Auf der Kommandozeile

```
axross --analyse-app app.apk [--app-format json|markdown]
axross --fetch-search "Fennec"
axross --fetch-list fdroid:org.fdroid.fdroid
axross --fetch-app fdroid:org.fdroid.fdroid[@VERSIONSCODE] [--fetch-abi arm64-v8a] [--fetch-output ORDNER] [--fetch-analyse]
axross --fetch-app github:besitzer/repo[@TAG]
```

Rückgabe 0 bei Erfolg, 1 wenn eine Prüfung oder das Netz scheiterte (der Satz steht auf
stderr), 2 bei falscher Bedienung.

## Sicherheit

Der Sicherheitsmodus „paranoid“ sperrt das Holen (Netz), das Analysieren einer lokalen
Datei geht weiter. Die Einstellungen (`~/.config/axross/fetch_app.json`, Modus 0600)
enthalten Zielordner, eigene Repositories und Signierer-Merker - kein Token, kein Passwort.

## Google Play und App Store (Konten, standardmäßig aus)

Zwei weitere Quellen brauchen ein Konto von Ihnen und sind **aus, bis Sie sie einschalten**.
Beide verstoßen gegen die Nutzungsbedingungen des Stores (Text unten); beide benutzen ein
Programm, das axross nicht mitliefert und erst nach Ihrem Ja herunterlädt. Geholt werden
nur **kostenlose Apps oder Apps, die das Konto schon besitzt**; es wird nichts gekauft
(einzige Ausnahme: die kostenlose Lizenz einer kostenlosen App-Store-App, nach einer Frage
für genau diese App), und kein Kopierschutz wird entfernt.

> Apps auf diesem Weg zu laden verstößt gegen die Nutzungsbedingungen von Google Play bzw.
> des Apple App Store. Google und Apple können das verwendete Konto sperren, samt allem, was
> damit gekauft oder gespeichert ist (Mail, Fotos, Käufe). Nehmen Sie ein eigenes Konto nur
> dafür, ohne Zahlungsmittel und ohne wichtige Daten, nie Ihr Hauptkonto. axross speichert
> Ihr Passwort nie; ein Google-Token liegt im Schlüsselbund des Systems (Apple: nichts, nur
> für diese Sitzung). Geladen werden nur kostenlose Apps oder Apps, die das Konto schon
> besitzt; axross entfernt nie einen Kopierschutz. Sie verantworten, was Sie laden und wie
> Sie es verwenden.

Der Text samt Kästchen *Ich habe verstanden und nutze ein eigenes Konto* erscheint bei der
ersten Nutzung eines Stores und erneut, wenn sich die Version des Programms ändert; eine
Zeile als Erinnerung bleibt über den Bedienelementen.

### Die Programme (Lieferkette)

| Store | Programm | Version | Lizenz | Plattformen |
|---|---|---|---|---|
| Google Play | [apkeep](https://github.com/EFForg/apkeep) | 1.1.0 | MIT | Linux x86_64 / aarch64 (glibc 2.38+), Windows x86_64 (kein macOS-Build upstream) |
| App Store | [ipatool](https://github.com/majd/ipatool) | 2.8.1 | MIT | Linux, macOS (nicht Windows) |

*Programm installieren…* lädt nach Ihrer Bestätigung (Name, Version, Lizenz, Größe, URL und
SHA-256 werden gezeigt) die eine festgelegte Release-Datei aus dem GitHub-Release des
Projekts, prüft ihren SHA-256 gegen den in axross festgelegten Wert
(`core/fetch_app/tool_pins.py`) und legt sie in `~/.local/share/axross/tools/` ab (0700). Vor
jedem Start wird sie erneut geprüft; eine veränderte Datei läuft nie. Es gibt kein
automatisches Update: eine neue Version ist ein neuer Eintrag, der das Supply-Chain-Gate
besteht (Alter mindestens 14 Tage, Release vorhanden, GitHub-Digests gleich den Einträgen -
`python3 -I security/supply_chain_tools.py check`). ipatool 2.8.3 ist dafür heute zu jung;
darum 2.8.1.

Die Programme laufen mit Argumentliste (keine Shell), minimaler Umgebung (eigenes HOME,
nichts von Ihrer Umgebung außer Proxy- und Zertifikatsvariablen), eigener Prozessgruppe und
Zeitlimit; Abbrechen beendet die ganze Gruppe.

### Google Play

1. *Google Play* wählen, *Einschalten…*, Text lesen, Kästchen setzen.
2. *Anmelden…*: im gewöhnlichen Browser mit dem **eigenen** Konto auf
   `https://accounts.google.com/EmbeddedSetup` anmelden (Bedingungen annehmen, falls
   gezeigt), Entwicklerwerkzeuge öffnen, Reiter *Netzwerk*, die letzte Anfrage an
   `accounts.google.com` wählen, Reiter *Cookies*, den Wert des Cookies **`oauth_token`**
   kopieren (beginnt mit `oauth2_4/`). Mit der Adresse des Kontos einfügen. axross übergibt
   ihn einmal an apkeep, das daraus den langlebigen **AAS-Token** (`aas_et/...`) macht; nur
   dieser (und die Adresse, die apkeep braucht) bleibt im **Schlüsselbund des Systems**. Der
   Cookie gilt nur einmal und kurz. Einen vorhandenen AAS-Token können Sie stattdessen
   einfügen. Nach dem Passwort wird nie gefragt; Token von „Token-Dispensern“ (`ya29...`)
   werden abgelehnt. Ohne nutzbaren Schlüsselbund bleibt der Token bis zum Ende von axross
   im Speicher, und das Fenster sagt es. *Abmelden* löscht ihn.
3. Paketnamen eingeben (`com.example.app`), *Paket nehmen*, dann *Herunterladen*. Google Play
   bietet nur die neueste Version an.

Der Weg des Tokens: apkeep liest Adresse und AAS-Token von der **Standardeingabe**, wenn sie
nicht auf der Kommandozeile stehen; bei jedem Download gehen sie durch diese Pipe - nie auf
die Kommandozeile (für andere Prozesse sichtbar), nie in die Umgebung, nie in eine Datei
(`apkeep.ini` wird nicht benutzt: HOME ist ein leerer privater Ordner). Ausnahme ist der
einmalige Tausch des Cookies: apkeep nimmt `--oauth-token` nur auf der Kommandozeile; der
Cookie ist einmalig und nach Sekunden verbraucht.

Der Cookie-Tausch ist nicht vermeidbar auf der Kommandozeile (apkeep 1.1.0 liest `--oauth-token`
nur von dort; keine Umgebungsvariable, keine ini-Datei): axross installiert und prüft das Programm
*vor* der Cookie-Abfrage, tauscht sofort, beendet den Prozess, sobald das AAS-Token ausgegeben
ist, und erlaubt höchstens 30 s. **Restrisiko**: in dieser Zeit können lokale Benutzer, die
Prozesse auflisten dürfen (ohne `hidepid=2`), Cookie und Adresse lesen. Auf einem gemeinsam
genutzten Rechner stattdessen ein vorhandenes AAS-Token einfügen.

**Was „nur kostenlos“ wirklich heißt**: apkeep fragt die App über den *Kauf*-Endpunkt von Google
Play an (Angebotstyp `ot=1`) - für kostenlose und kostenpflichtige gleich; kein Preis wird
geprüft. Eine kostenpflichtige App scheitert nur, weil Google Play ohne Zahlungsbestätigung keine
Auslieferung liefert; ein Fehlschlag der nicht verfügbaren App sieht gleich aus („Invalid app
response“). Eine **kostenlose** App wird dabei **der Google-Bibliothek des Kontos hinzugefügt**.
Darum fragt axross vor dem ersten Holen jeder App („fügt APP deiner Google-Bibliothek hinzu“).
apkeep zeigt keinen Preis an; eine Preisvorprüfung gibt es nicht. Konto ohne Zahlungsmittel
verwenden.

Optionen (Geräteprofil `px_9a` für arm64-v8a oder `google_kiwi_x86_64`, Sprache, Zeitzone,
Split-APKs, OBB, `.dm`, eine selbst exportierte Geräteeigenschaften-Datei, mindestens 3 s
Abstand, Nutzungsbedingungen von Google annehmen) werden geprüft, bevor sie das Programm
erreichen; Profildaten GPL-lizenzierter Projekte sind nicht in axross.

Ergebnis: `<Ziel>/google-play/PKG-VERSION/` mit `base.apk`, `split_*.apk`, ggf. OBB und
`info.json` (Store `google-play`, Programmname, Version und SHA-256, Kontoart
`google-account-aas-token` - nie die Adresse). Jede APK wird mit demselben Prüfer wie bei den
anderen Quellen geprüft (v1/v2/v3), alle APKs müssen einen Signierer haben, der Paketname
muss stimmen. Google Play veröffentlicht keinen Hash; `info.json` sagt das.

### App Store

1. *App Store* wählen, *Einschalten…*, dann *Anmelden…* (bietet bei Bedarf zuerst den
   Programm-Download an). Unter Windows nicht verfügbar - der Login braucht ein
   Pseudo-Terminal; das Fenster sagt es.
2. Apple-ID und Passwort des **eigenen** Kontos eingeben; danach die Frage nach dem 2FA-Code
   (auch bei falschem Code). Die erste Anmeldung kann einige Minuten dauern.
3. Nach Name oder Bundle-ID suchen, App wählen, *Herunterladen*. Eine kostenpflichtige App
   lässt sich nicht wählen. Für eine kostenlose App ohne Lizenz fragt axross einmal, für
   genau diese App, ob die kostenlose Lizenz geholt werden soll.

**Nichts bleibt gespeichert.** Apple-ID und Passwort werden einmal über ein Pseudo-Terminal an
die Eingabeaufforderungen von ipatool getippt: nicht auf der Kommandozeile, nicht in der
Umgebung, nicht im Log. ipatool legt das Passwort für Neuanmeldungen in *seinem* Schlüsselbund
ab - das ist eine Datei in einem privaten (0700) Ordner dieser Sitzung, geschützt durch eine
zufällige Passphrase, die ebenfalls durchs Pseudo-Terminal geht. Beim *Abmelden* und am Ende
von axross wird die Sitzung widerrufen, die Dateien werden überschrieben und der Ordner
entfernt. Die nächste Sitzung fragt erneut. Unter Linux ist der Secret Service für das Programm
unerreichbar; unter macOS nimmt ipatool immer den Login-Schlüsselbund, sein Eintrag wird beim
Abmelden per Revoke entfernt (offener Punkt, siehe unten).

Die IPA bleibt **FairPlay-verschlüsselt**: nichts entschlüsselt sie. Sie wird analysiert
(`analysis.json`, `analysis.md`, mit `cryptid`) und unter
`<Ziel>/app-store/BUNDLE-VERSION/` mit `app.ipa` und `info.json` abgelegt (Store `app-store`,
Programm, `fairplay_encrypted`, Kontoart `apple-id-session` - nie die Apple-ID; die Apple-ID,
die ipatool in `iTunesMetadata.plist` der IPA schreibt, kommt nicht in den Bericht).

### Datenschutz

Keine Adresse, kein Token, Passwort, Code oder Cookie steht in einem Log, Absturzbericht,
`info.json`, Bericht, einer Einstellung, einem Fehlertext oder den MCP-/Headless-Oberflächen:
jeder Text wird vor Log und Anzeige von Token-Formen (`aas_et/`, `oauth2_4/`, `ya29.`) und den
gerade benutzten Werten befreit; Die Bereinigung umfasst auch Ausnahmeketten, unbehandelte Ausnahmen, Warnungen, stderr und
das Absturzlog. **MCP und Skripte**: alle Konto-Geheimnisse liegen im Schlüsselbund-Dienst
`axross-fetch-app`, den nur `core/fetch_app/account.py` für den Fetch-App-Kontocode liest; ein
Laufzeit-Zaun (`core/import_guard.py`), vor jedem Benutzercode im Skript-Kindprozess und in den
MCP-Prozessen installiert, verweigert den Import der Kontomodule, von `keyring` und
`core.credentials` für fremden Code (Tests: AST-Durchlauf plus echte Skript- und MCP-Prozesse).
Er ist **keine Sandbox**: ein Skript läuft als derselbe Benutzer. Einstellungen sind durch einen
HMAC mit Schlüssel im Schlüsselbund gegen Fälschung durch Schreiben der Datei geschützt;
`--fetch-yes` beantwortet nie den Risikotext. Die Tests
pflanzen Geheimnisse und durchsuchen jedes Log und jede Datei danach.

### Kommandozeile

```
axross --fetch-status
axross --fetch-enable google|apple            # zeigt den Risikotext, fragt
axross --fetch-tool-install apkeep|ipatool    # zeigt URL und SHA-256, fragt
axross --fetch-login google                   # fragt Adresse und Token am Terminal
axross --fetch-list google-play:com.example.app
axross --fetch-app google-play:com.example.app [--fetch-no-splits] [--fetch-obb] [--fetch-locale de_DE]
        [--fetch-timezone UTC] [--fetch-abi arm64-v8a|x86_64] [--fetch-accept-tos] [--fetch-output ORDNER]
axross --fetch-app app-store:com.example.app [--fetch-platform iphone|ipad]   # fragt Apple-ID, Passwort, 2FA
axross --fetch-search "Name" --fetch-store app-store
axross --fetch-logout google
```

Passwörter und Token werden nur am Terminal gelesen (keine Option nimmt sie); `--fetch-yes`
beantwortet die Rückfragen. Ein App-Store-Befehl meldet sich für seinen Lauf an und am Ende ab.

### Signierer-Merker und Läufe

Signierer-Merker (GitHub, GitLab und Google Play, Schlüssel `google-play:PAKET`): der erste
Abruf zeigt den SHA-256-Fingerabdruck des Signierers und merkt ihn erst, wenn Sie genau diesen
Fingerabdruck annehmen (`--fetch-trust-signer FP`, ein Ja im Terminal oder der Dialog). Ein
anderer Signierer später wird abgelehnt, bis Sie die Änderung annehmen. Strg-D an einer Frage
ist ein Abbruch. `axross --fetch-forget-pin QUELLE` (`github:o/r`, eine Adresse oder
`google-play:PKG`) oder *Pin vergessen* im Dialog (angeboten, wenn sich die numerische ID eines
Repositorys ändert: umbenanntes oder neu angelegtes Projekt) macht den nächsten Abruf wieder zu
einem ersten. Die Merker tragen die Zeit der Entscheidung: ein älteres Fenster überschreibt nie
einen neueren Merker, ein vergessener Merker bleibt vergessen. Das Programm läuft aus dem, was
gehasht wurde (versiegelte Datei im Speicher, unter macOS eine private 0700-Kopie). Eine Frage
(2FA, Lizenz, Bibliothek) schließt sich nach 3 Minuten selbst (Antwort: nein). Die Datei
`seen.json` hält den letzten gesehenen Stand je Repository gegen Zurückdrehen.

### Offene Punkte

- **Der App-Store-Login ist EXPERIMENTELL**: noch nicht live gegen Apple geprüft.
- **macOS und der Schlüsselbund**: ipatool nimmt dort immer den Login-Schlüsselbund (kein Schalter
  für etwas anderes). Der Eintrag `ipatool-auth.service` liegt vom Login bis zum Abmelden / Ende
  von axross (Revoke plus `security delete-generic-password`), nach einem Absturz bis zum nächsten
  Start des App-Store-Codes (Markierungsdatei) oder `--fetch-logout apple`. Ein vorhandener
  ipatool-Login des Benutzers wird nicht überschrieben (Login verweigert). ipatools Apple-Cache
  (`tools/ipatool-cache`, großer Download beim ersten Login) wird beim Abmelden gelöscht.
- Ein Google-Play-Cookie steht für die Dauer des Tauschs auf der Kommandozeile (siehe oben).
- Abhängigkeitsprüfung (OSV) von apkeep und ipatool: `security/osv/`; offen sind nur TLS-
  Vertrauensmeldungen, relevant für Angreifer im Netz mit Zertifikat für Google/Apple.
- **Nicht live geprüft** (kein Konto benutzt): dass ipatool den privaten Statusordner auf jedem
  System beachtet und welche Dateien die Sitzung halten; der Ordner wird ganz gelöscht.
- apkeep hat keinen macOS-Build; die Linux-Builds brauchen glibc 2.38 oder neuer.
- Die OpenPGP-`.sig`-Dateien neben den apkeep-Dateien sind festgehalten, nicht geprüft: der
  festgelegte SHA-256 ist der Vertrauensanker.
