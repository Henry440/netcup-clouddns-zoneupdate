# DNS-Tools

Version: `1.0.0-dev` (zentral in `netcup_tool/version.py`, Schema `x.y.z` optional mit `-dev`)

Start: `python start.py [port]` (Standard 8080) – öffnet http://127.0.0.1:8080
Dauerbetrieb für geplante Aufgaben ohne Browser: `python start.py 8080 --no-browser`
Nur Python-Standardbibliothek; für Zertifikate/DKIM wird `openssl` benötigt, für SSH/SCP-Ziele zusätzlich ein OpenSSH-Client (`scp`).

Daten in `.netcuptool/`: `.env` (Einstellungen), `domains.json` (Domains, DNS-Anbieter und Zugangsdaten; Geheimnisse nur mit Haken „Keys speichern“),
`certs/`, `acme/`, `dkim/`, `targets.json` (Bereitstellungsziele inklusive Schlüssel/Zugangsdaten, Rechte 0600), `deploy_known_hosts` (bekannte SSH-Hostschlüssel, Trust on First Use), `users.json` (optionale Benutzerkonten, nur Passwort-Hashes, Rechte 0600), `sessions/` (aktive Anmeldesitzungen, nur Laufzeit), `backups/<domain>/` (Zonen-Backups), `instance-backups/` (verschlüsselte automatische Instanz-Backups), `import-backups/` (automatische Sicherungskopie vor einem Import), `tasks.json` (Aufgaben), `state/` (Schnappschüsse, Ereignisse, Läufe).

Tabs: Settings · Zonendatei · DKIM/SPF/BIMI · CAA · Zertifikate · Bereitstellung · Records · Zonendatei-Export · Mailserver · Sicherheit · Aufgaben · Logs · Wiki · Backup

DNS-Anbieter (pro Domain wählbar):
- **netcup CloudDNS** (atomare Changesets, TTL pro Eintrag)
- **netcup Legacy** (CCP-API; TTL gilt nur für die Zone)
- **IPv64.net** (API v2 mit API-Key; TTL fest 60 s; Record-Typen A, AAAA, CNAME, MX, TXT, NS, SRV, TLSA, CAA; NS/SOA bleiben schreibgeschützt; Änderungen werden einzeln übertragen, danach automatisch mit der Zone abgeglichen und offene Differenzen einmal nachgezogen)
- **Technitium DNS-Server** (lokale Instanz per Server-URL `http://…`/`https://…` und API-Token; genau eine Zone je Domain-Eintrag – es werden keine weiteren Zonen des Servers importiert oder verändert; TTL pro Eintrag; Record-Typen A, AAAA, CNAME, MX, TXT, NS, SRV, TLSA, DS, SSHFP, CAA; SOA/NS, deaktivierte und DNSSEC-Systemeinträge bleiben schreibgeschützt; Änderungen werden einzeln übertragen, danach mit der Zone abgeglichen und fehlgeschlagene Schritte einmal nachgezogen)

Bestehende `domains.json`-Profile mit `api: cloud|legacy` werden beim Laden automatisch auf das neue Provider-Schema abgebildet.
Jede Domain hat eigene allgemeine Einstellungen (Timeout, Standard-TTL, TLS-Prüfung) und eigene ACME-Daten (E-Mail, CA, Schlüsselart, DNS-Wartezeit) in `domains.json`; ältere Profile ohne diese Felder übernehmen die globalen Werte aus `.env` als Fallback.

Neu:
- **Bereitstellung** (globaler Tab „Bereitstellung“): Ziele frei konfigurierbar, pro Domain mehrere Ziele möglich; nur das jeweils neueste Zertifikat einer Domain ist übertragbar. Übertragung manuell und automatisch nach jeder Ausstellung/Erneuerung. Unterstützte Ziele:
  - **SSH/SCP**: kopiert `fullchain.pem` und `privkey.pem` (optional `cert.pem`/`chain.pem`, Dateinamen konfigurierbar) mit einem vom Anwender bereitgestellten privaten Schlüssel in einen vorhandenen Zielordner (keine Schlüsselgenerierung, unverschlüsselter Schlüssel ohne Passphrase-Abfrage). Der Hostschlüssel wird beim ersten Kontakt gelernt (Trust on First Use) und in `deploy_known_hosts` festgehalten. Es werden ausschließlich Dateien kopiert – keine Befehle, kein Reload/Neustart auf dem Zielsystem.
  - **Stalwart Mailserver 2**: speichert das Zertifikat über die JMAP-Verwaltungs-API (`POST /jmap/`, `x:Certificate/set` mit vollständiger PEM-Kette und unverschlüsseltem privaten Schlüssel) als `Certificate`-Objekt und aktualisiert es bei Erneuerungen. Optional (Standard) wird danach die Stalwart-Action `ReloadTlsCertificates` ausgelöst, damit das neue Zertifikat ohne Neustart ausgeliefert wird; bestehende Verbindungen bleiben erhalten. Anmeldung per Benutzer/Passwort oder Bearer-Token. Nginx Proxy Manager wird nicht unterstützt.
  - Ziele und Domain-Zuordnungen stehen in `.netcuptool/targets.json` (Rechte 0600) und sind im verschlüsselten Instanz-Backup enthalten. Fehler werden pro Ziel in der Übertragungsliste, als Ereignis und im Log deutlich angezeigt; die Zertifikatsausstellung selbst wird durch Bereitstellungsfehler nicht abgebrochen.
- **Instanz-Backup** (Tab 14 „Backup“ sowie Aufgaben „Instanz-Backup erstellen“ und „Alte Instanz-Backups löschen“): verschlüsselter Export/Import der kompletten Instanz als `.nctbackup` (AES-256 + HMAC, PBKDF2) inklusive `.env`, `domains.json`, Bereitstellungszielen (`targets.json`, `deploy_known_hosts`), optionalen Benutzerkonten (`users.json`, nur Passwort-Hashes; aktive Sitzungen werden nie exportiert), ACME-Konten, Zertifikaten, privaten Schlüsseln und Notizen; Import ersetzt die Instanz und legt vorher automatisch eine unverschlüsselte Sicherungskopie in `import-backups/` an. Automatische Backups landen in `instance-backups/` und können per Aufgabe nach Anzahl und/oder Alter bereinigt werden (das neueste bleibt erhalten).
- **Sicherheit** (Tab 10): Best-Practice-Prüfung der Records (SPF, DMARC, DKIM, MX, CAA, CNAME/Hygiene, optional DNSSEC/hängende CNAMEs live) mit Schweregrad schwerwiegend/mittel/leicht und Note A–E.
- **API-TLS prüfen** (Einstellungen) und als Aufgabe „API-TLS-Zertifikat prüfen“: meldet, ob das API-Zertifikat jetzt gültig ist.
- **Cron-Zeitplan** für Aufgaben (5 Felder, Kürzel wie @daily, mindestens alle 5 Minuten).
- Mailserver-Prüfung läuft jetzt auch mit LibreSSL (macOS).

## Sicherheit & Betrieb
- **Zugriff**: Standardmäßig lauscht das Tool nur auf `127.0.0.1`. Ein Betrieb im LAN oder hinter einem Reverse-Proxy sollte immer über HTTPS und mit Anmeldung erfolgen; zusätzlich `NETCUPTOOL_ALLOWED_HOSTS` auf die tatsächlich genutzten Hostnamen/IPs setzen. Der Server sendet keine Versionssignatur, setzt Schutz-Header (u. a. CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`) und akzeptiert nur JSON-POSTs von erlaubten Hosts/Origins.
- **Benutzerlogin (optional, Opt-in)**: In den Einstellungen kann ein Benutzerlogin aktiviert werden (standardmäßig aus; bestehende Installationen bleiben ohne Anmeldung nutzbar). Beim Aktivieren wird ein Benutzerkonto angelegt; weitere Benutzer lassen sich anlegen und löschen. Passwörter werden nur als Hash mit Salt gespeichert (`hashlib.scrypt`, ersatzweise PBKDF2-HMAC-SHA256, mindestens 12 Zeichen) in `users.json` (Rechte `0600`). Danach sind Oberfläche und alle `/api/*`-Routen bis auf Login-Seite, Login-Status und Login-API geschützt. Sitzungen nutzen ein zufälliges `HttpOnly`-/`SameSite`-Cookie (bei HTTPS bzw. `X-Forwarded-Proto: https` zusätzlich `Secure`), laufen nach 60 Minuten Inaktivität bzw. spätestens nach 12 Stunden ab und werden bei Abmeldung, Passwortwechsel, Benutzerlöschung und Deaktivierung widerrufen. Zustandsändernde POSTs benötigen ein CSRF-Token; Fehlversuche beim Login werden temporär begrenzt (Rate-Limit, HTTP 429). Bei HTTP erscheint ein Warnhinweis – das Login ist nur über HTTPS bzw. im vertrauenswürdigen lokalen Netz sinnvoll. Zugangsdaten landen nicht in Logs oder URLs. Der bisherige HTTP-Basic-Login per `NETCUPTOOL_USER`/`NETCUPTOOL_PASSWORD` bleibt kompatibel und kann parallel verwendet werden.
- **Geheimnisse**: API-Keys, Passwörter, Tokens und private SSH-Schlüssel werden nur gespeichert, wenn „Keys speichern“ aktiv ist, und liegen dann in Dateien mit Rechten `0600` (Verzeichnisse `0700`). Die Oberfläche erhält gespeicherte Geheimnisse **nie** zurück, sondern nur `has_…`-Merker und den Platzhalter „gespeichert – leer lassen zum Beibehalten“. Leer gelassene Felder behalten beim Speichern denselben Anbieter das gespeicherte Geheimnis; beim Anbieterwechsel werden sie nicht mitübernommen. In Logs, Aufgabenmeldungen und Fehlertexten werden bekannte Geheimnisse redigiert; unerwartete interne Fehler zeigen nur „Interner Fehler – bitte Protokoll prüfen.“.
- **Backups**: `.nctbackup` nutzt AES-256-CBC mit PBKDF2-HMAC-SHA256 (600.000 Runden) und Encrypt-then-MAC (HMAC-SHA256 mit eigenem Schlüssel). Neue Backups benötigen ein Passwort mit **mindestens 12 Zeichen** (keine Zeilenumbrüche); ältere Backups im Format v1 (ab 8 Zeichen) bleiben importierbar. Das Passwort wird OpenSSL über eine private temporäre Datei (Rechte `0600`) übergeben, nie über Argumente oder Umgebung. Vor einem Import legt das Tool eine **unverschlüsselte** Sicherungskopie in `import-backups/` an – diese nach erfolgreichem Import löschen, wenn sie nicht mehr benötigt wird.
- **Transport**: TLS-Zertifikate werden standardmäßig geprüft. „Zertifikatsfehler ignorieren“ (`insecure`) bzw. `NETCUP_CA_BUNDLE` nur bewusst und möglichst nur im vertrauenswürdigen Netz nutzen; Stalwart-Ziele mit `http://` werden beim Speichern ausdrücklich gewarnt. Eigene ACME-URLs müssen `https://` verwenden (Ausnahme Loopback), eigene DynDNS-URLs immer `https://`. SSH/SCP nutzt `StrictHostKeyChecking=accept-new` (Hostschlüssel beim ersten Kontakt in `deploy_known_hosts`, Rechte `0600`) und führt keine Remote-Befehle aus.
- **Dateien**: `.netcuptool/` bzw. das Docker-Volume `./data` enthält private Schlüssel, Zertifikate und ggf. Zugangsdaten. Ordner nicht weitergeben, nicht einchecken und nur mit passenden Rechten sichern. Der Container läuft als Nicht-root (`uid 10001`), mit schreibgeschütztem Root-Dateisystem, `cap_drop: ALL`, `no-new-privileges` und einem tmpfs unter `/tmp`.

## Docker
```
cp .env.example .env      # Passwort und ggf. erlaubte Hostnamen eintragen
docker compose up -d --build
```
Aufruf: http://127.0.0.1:8080 (Port in der `.env`). Persistente Daten liegen in `./data` (= `.netcuptool`: Einstellungen, Zertifikate, Bereitstellungsziele, Backups, Aufgaben, Zustand) – diesen Ordner sichern; er enthält private Schlüssel und ggf. API-Keys.
- Standardmäßig ist der Port nur auf dem Docker-Host erreichbar (`127.0.0.1:…`). Fürs LAN `ports` auf `"8080:8080"` ändern, eine Anmeldung einrichten (Benutzerlogin in den Einstellungen aktivieren oder `NETCUPTOOL_PASSWORD` für HTTP Basic setzen) und die genutzte IP/den Hostnamen in `NETCUPTOOL_ALLOWED_HOSTS` eintragen. Beides nur über HTTPS/Reverse-Proxy oder im vertrauenswürdigen Netz verwenden.
- Geplante Aufgaben laufen im Container dauerhaft; dafür in den Einstellungen „Keys speichern“ aktivieren. Cron-Zeiten gelten in der Zeitzone `TZ`.
- Das Image enthält `openssh-client` für SSH/SCP-Bereitstellungsziele und basiert auf `python:3.12.10-slim-bookworm` (feste Version).
- Ohne Docker unverändert: `python start.py [Port] [--no-browser]` (optional `--bind=0.0.0.0`).

## Forgejo: automatischer Container-Build
Der Workflow `.forgejo/workflows/build-container.yml` baut bei jedem Push auf `main`, bei Tags `v*` (und manuell) das Image und pusht es in die Container Registry der Forgejo-Instanz:
`<forgejo-host>/<owner>/netcup-clouddns-zoneupdate`. Tags: `latest` (nur `main`), `sha-<kurzsha>` und bei Git-Tags der Tag-Name.

Voraussetzungen:
- Forgejo Runner mit Label `docker` und Docker-Zugriff (Docker-in-Docker oder `container.docker_host: automount`).
- Repo-Secret `REGISTRY_TOKEN`: Forgejo Access Token des pushenden Benutzers mit Package-Schreibrecht (`write:package`).
- Optional die Repository-Variable `DOCKER_HOST` auf den Docker-Endpunkt des Runners setzen (z. B. `tcp://172.19.0.3:2375` bei `container.docker_host: automount`). Ohne Variable nutzt die Docker-CLI den Standard-Socket (`unix:///var/run/docker.sock`).
- Ältere Forgejo-Versionen lesen Workflows nur aus `.gitea/workflows/` – Datei dorthin kopieren.

Image-Name z. B. in `docker-compose.yml` statt `build: .`:
```yaml
image: git.example.com/<owner>/netcup-clouddns-zoneupdate:latest
```

**DynDNS** (Aufgabenart „DynDNS“): hält A- (optional AAAA-)Records für `@` und weitere Hostnamen mit der öffentlichen IP synchron – bei jedem Lauf oder nur bei IP-Änderung. Die IP wird per HTTPS bei ipify/icanhazip/ident.me (oder eigener URL) ermittelt.
