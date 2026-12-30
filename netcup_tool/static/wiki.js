'use strict';
/* Mini-Wiki: kurze Erklärungen als Tooltip (title), per ?-Button als Fenster und als durchsuchbarer Tab. */
(function () {
  const el = NT.el;
  // key: [Kategorie, Titel, Kurztext (Tooltip), Langtext]
  const W = {
    // --- Record-Typen
    rtypes: ['Record-Typen', 'Record-Typen (Überblick)', 'A/AAAA = Adresse, CNAME = Alias, MX = Mail, TXT = Text, NS/SOA = Zonenverwaltung, CAA = Zertifikatsregeln.',
      'Ein DNS-Record verknüpft einen Namen mit einem Wert. Der Typ legt fest, was der Wert bedeutet. Die häufigsten: A (IPv4), AAAA (IPv6), CNAME (Alias auf anderen Namen), MX (Mailserver), TXT (freier Text, z. B. SPF/DKIM/DMARC), CAA (wer Zertifikate ausstellen darf). NS und SOA verwaltet netcup selbst.'],
    A: ['Record-Typen', 'A', 'Name → IPv4-Adresse (z. B. 192.0.2.10).', 'Ordnet einem Namen eine IPv4-Adresse zu. Mehrere A-Records für denselben Namen sind möglich (Round-Robin). Beispiel: www  A  192.0.2.10'],
    AAAA: ['Record-Typen', 'AAAA', 'Name → IPv6-Adresse.', 'Wie A, aber für IPv6-Adressen, z. B. 2001:db8::10.'],
    CNAME: ['Record-Typen', 'CNAME', 'Alias: Name zeigt auf einen anderen Namen. Nicht am Zonenapex (@), nicht neben anderen Typen.',
      'Ein CNAME macht einen Namen zum Alias eines anderen. Regeln: Unter demselben Namen darf kein anderer Record stehen (auch kein TXT) und am Zonenapex (@) ist er nicht erlaubt. Deshalb funktioniert für ein _acme-challenge-TXT kein CNAME am selben Namen.'],
    MX: ['Record-Typen', 'MX', 'Mailserver der Domain mit Priorität (kleiner = bevorzugt).', 'Format: Priorität Zielname, z. B. „10 mail.beispiel.de.“ Das Ziel muss ein Hostname mit A/AAAA-Record sein, kein CNAME und keine IP.'],
    TXT: ['Record-Typen', 'TXT', 'Freier Text – genutzt für SPF, DKIM, DMARC, BIMI und Verifizierungen.', 'Werte über 255 Zeichen werden in mehrere Zeichenketten geteilt (macht das Tool automatisch). Typische Einsatzzwecke: SPF (v=spf1 …), DKIM (selector._domainkey), DMARC (_dmarc), BIMI (default._bimi), ACME-Challenge (_acme-challenge).'],
    NS: ['Record-Typen', 'NS', 'Zuständige Nameserver. Wird von netcup verwaltet – hier nicht bearbeitbar.', 'Nameserver-Records legen fest, welche Server für die Zone antworten. Bei netcup sind sie fest vorgegeben und deshalb schreibgeschützt (standardmäßig ausgeblendet).'],
    SOA: ['Record-Typen', 'SOA', 'Zonenverwaltung (Serial, Refresh …). Wird von netcup verwaltet.', 'Start of Authority: Hauptnameserver, Verantwortlicher, Seriennummer und Zeiten. Die API gibt ihn nicht zum Bearbeiten frei; in exportierten Zonendateien steht nur ein Platzhalter.'],
    SRV: ['Record-Typen', 'SRV', 'Dienst-Adresse mit Port: Priorität Gewicht Port Ziel.', 'Name wie _sip._tcp. Wert: „Priorität Gewicht Port Ziel“, z. B. 10 5 5060 sip.beispiel.de.'],
    TLSA: ['Record-Typen', 'TLSA (DANE)', 'Hinterlegt Zertifikats-Fingerabdruck für einen Dienst (DANE). Erfordert DNSSEC.', 'Name wie _25._tcp.mail.beispiel.de. Wert: Usage Selector Matching-Type Daten. Wichtig: Nach Zertifikatserneuerung muss der Eintrag zum neuen Zertifikat bzw. Schlüssel passen.'],
    DS: ['Record-Typen', 'DS', 'DNSSEC-Delegation (Fingerabdruck des Schlüssels der Subzone).', 'Wird für DNSSEC bei delegierten Subzonen genutzt.'],
    SSHFP: ['Record-Typen', 'SSHFP', 'Fingerabdruck eines SSH-Hostschlüssels.', 'Lässt SSH-Clients den Hostschlüssel per DNS prüfen (VerifyHostKeyDNS).'],
    OPENPGPKEY: ['Record-Typen', 'OPENPGPKEY', 'Veröffentlicht einen OpenPGP-Schlüssel per DNS.', 'Der Name besteht aus einem Hash des lokalen Teils der E-Mail-Adresse.'],
    SMIMEA: ['Record-Typen', 'SMIMEA', 'S/MIME-Zertifikat für eine Adresse per DNS.', 'Ähnlich TLSA, aber für S/MIME-Zertifikate.'],
    ttl: ['Allgemein', 'TTL', 'Zeit in Sekunden, wie lange andere Server den Eintrag zwischenspeichern.', 'Kleine TTL (300) = Änderungen wirken schnell, mehr Abfragen. Große TTL (86400 = 24 h) = weniger Last, Änderungen brauchen länger. Vor Umzügen die TTL vorher senken. Die Legacy-API kennt keine TTL pro Eintrag.'],
    search: ['Allgemein', 'Suche & Platzhalter', '* = beliebig viele Zeichen, ? = ein Zeichen. Mehrere Begriffe = UND.', 'Ohne Platzhalter wird nach Teilstrings in Host, Typ, Wert und TTL gesucht („mail.“). Mit * oder ? muss der Begriff ein ganzes Feld treffen: „mail*“ = Felder, die mit mail beginnen; „*.beispiel.de“ = alle Namen unter der Domain; „192.0.2.*“ = IPs im Bereich. Leerzeichen trennen Begriffe (alle müssen passen). Zusätzlich lässt sich nach Typ filtern.'],
    multidomain: ['Allgemein', 'Mehrere Domains', 'Jede Domain hat eigene API-Art (neu/Legacy) und eigenen Zugang.', 'Domains werden in .netcuptool/domains.json abgelegt. API-Keys nur, wenn „Keys speichern“ aktiv ist; sonst gelten sie bis zum Beenden des Tools. Beim Domainwechsel wird das Record-Set geleert, damit nie Änderungen einer Domain auf eine andere angewendet werden.'],
    // --- CAA
    caa: ['CAA', 'CAA (Certification Authority Authorization)', 'Legt fest, welche Zertifizierungsstellen Zertifikate für die Domain ausstellen dürfen.', 'CAs müssen vor der Ausstellung CAA prüfen (RFC 8659). Ohne CAA darf jede CA ausstellen. Gibt es CAA-Einträge, dürfen nur die genannten CAs. Es sind beliebig viele Einträge möglich – auch je Subdomain; der nächstgelegene Name mit CAA gewinnt.'],
    caa_flag: ['CAA', 'CAA-Flag', '0 = normal, 128 = kritisch (CA muss das Tag verstehen, sonst keine Ausstellung).', 'Im Normalfall 0. Mit 128 (Critical) darf eine CA nicht ausstellen, wenn sie das Tag nicht kennt. Nur für bewusst strenge Setups.'],
    caa_issue: ['CAA', 'Tag issue', 'Erlaubt der genannten CA die Ausstellung (Domain, optional auch Wildcard).', 'Wert: CA-Domain, z. B. letsencrypt.org. Optional mit Parametern: „letsencrypt.org; accounturi=…; validationmethods=dns-01“. „;“ allein (leerer Wert) verbietet allen die Ausstellung.'],
    caa_issuewild: ['CAA', 'Tag issuewild', 'Regelt nur Wildcard-Zertifikate (*.domain). Hat Vorrang vor issue für Wildcards.', 'Fehlt issuewild, gelten die issue-Einträge auch für Wildcards. Mit issuewild „;“ sind Wildcards für alle verboten, normale Zertifikate bleiben erlaubt.'],
    caa_iodef: ['CAA', 'Tag iodef', 'Meldeadresse: CA informiert über abgelehnte Ausstellungsversuche.', 'Wert: mailto:admin@beispiel.de oder eine https-URL. Nicht jede CA wertet das aus.'],
    caa_issuemail: ['CAA', 'Tag issuemail', 'Erlaubt einer CA S/MIME-Zertifikate für E-Mail-Adressen der Domain.', 'Wert wie bei issue. Betrifft nur S/MIME, nicht TLS-Serverzertifikate.'],
    caa_issuevmc: ['CAA', 'Tag issuevmc', 'Erlaubt einer CA Verified-Mark-Zertifikate (BIMI-Logo).', 'Relevant, wenn du BIMI mit Markenzertifikat (VMC) nutzt.'],
    caa_contactemail: ['CAA', 'Tag contactemail', 'Kontakt-E-Mail für Rückfragen der CA (CAA-Kontaktinfo).', 'Reine Kontaktangabe, keine Berechtigung.'],
    caa_contactphone: ['CAA', 'Tag contactphone', 'Kontakt-Telefonnummer für Rückfragen der CA.', 'Reine Kontaktangabe im internationalen Format (+49 …).'],
    caa_accounturi: ['CAA', 'Parameter accounturi', 'Beschränkt „issue“ auf ein bestimmtes ACME-Konto der CA.', 'Beispiel: letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123. Dann kann nur dein ACME-Konto (aus diesem Tool) ausstellen – Schutz gegen Missbrauch durch Dritte.'],
    caa_validationmethods: ['CAA', 'Parameter validationmethods', 'Beschränkt die erlaubten Validierungsarten (z. B. nur dns-01).', 'Beispiel: letsencrypt.org; validationmethods=dns-01. Passt zu diesem Tool, das ausschließlich DNS-01 nutzt.'],
    // --- Mail
    spf: ['E-Mail', 'SPF', 'TXT-Eintrag am Apex: welche Server für die Domain Mail senden dürfen.', 'Beginnt mit v=spf1, dann Mechanismen (mx, a, ip4:, include:) und Abschluss: -all (Reject), ~all (Softfail), ?all (neutral). Es darf nur EIN SPF-Eintrag je Name existieren und maximal 10 DNS-Abfragen auslösen.'],
    spf_all: ['E-Mail', 'SPF: all-Abschluss', '-all = hart ablehnen, ~all = verdächtig markieren, ?all = neutral.', 'Empfohlen ist -all, sobald alle legitimen Absender eingetragen sind. ~all ist die vorsichtige Zwischenstufe.'],
    dkim: ['E-Mail', 'DKIM', 'Signatur der Mails; der öffentliche Schlüssel steht als TXT unter selector._domainkey.', 'Der Mailserver signiert mit dem privaten Schlüssel, Empfänger prüfen mit dem öffentlichen aus dem DNS. Den privaten Schlüssel im Mailserver hinterlegen, nicht im DNS. RSA 2048 ist Standard; Ed25519 wird nicht von allen Empfängern unterstützt (am besten zusätzlich RSA).'],
    dmarc: ['E-Mail', 'DMARC', 'TXT unter _dmarc: Richtlinie, wenn SPF/DKIM nicht zur Absenderdomain passen, plus Berichte.', 'Stufenweise einführen: p=none (beobachten) → quarantine → reject. rua = Adresse für Aggregate-Berichte. DMARC wirkt nur, wenn SPF oder DKIM mit der From-Domain übereinstimmen (Alignment).'],
    dmarc_p: ['E-Mail', 'DMARC p / sp / np', 'p = Richtlinie der Domain, sp = Subdomains, np = nicht existierende Subdomains.', 'Werte: none (nur melden), quarantine (Spam-Ordner), reject (abweisen).'],
    dmarc_rua: ['E-Mail', 'DMARC rua / ruf', 'rua = Adresse für tägliche Sammelberichte, ruf = Einzelberichte (selten geliefert).', 'Format mailto:dmarc@beispiel.de. Liegt die Adresse bei einer anderen Domain, braucht diese einen Freigabe-Eintrag.'],
    bimi: ['E-Mail', 'BIMI', 'Zeigt dein Logo im Postfach – braucht DMARC mit quarantine/reject, SPF und DKIM.', 'TXT unter default._bimi: v=BIMI1; l=https://…/logo.svg; a=… (a = VMC-Zertifikat, optional; Gmail/Apple verlangen es meist). Das Logo muss ein SVG Tiny PS sein.'],
    // --- Zertifikate
    dns01: ['Zertifikate', 'ACME DNS-01', 'Domain-Nachweis über ein TXT unter _acme-challenge – auch für Wildcards möglich.', 'Das Tool legt das TXT über die netcup-API an, wartet bis die Nameserver es ausliefern, lässt die CA validieren und löscht es wieder. Vorteil gegenüber HTTP-01: kein Webserver nötig, Wildcards gehen.'],
    wildcard: ['Zertifikate', 'Wildcard-Zertifikat', '*.domain gilt für genau eine Ebene (www, mail …), nicht für die Domain selbst und nicht für a.b.domain.', 'Darum werden Domain und *.domain meist zusammen angefordert. Tiefere Ebenen (z. B. *.sub.domain) brauchen einen eigenen Namen.'],
    san: ['Zertifikate', 'Namen im Zertifikat (SAN)', 'Ein Zertifikat kann mehrere Namen enthalten (Subject Alternative Names).', 'Wähle einzelne Hosts aus deinen A/AAAA/CNAME-Records oder nutze die Wildcard. Mehr Namen = größeres Zertifikat; bei Kompromittierung des Schlüssels sind alle betroffen.'],
    keytype: ['Zertifikate', 'Schlüsselart', 'ECDSA P-256 ist schnell und modern; RSA 2048+ für sehr alte Clients.', 'ECDSA wird von allen aktuellen Systemen unterstützt. RSA nur, wenn alte Software es verlangt.'],
    ca_acct: ['Zertifikate', 'ACME-Konto', 'Das Konto bei der CA (Schlüssel in .netcuptool/acme). Hängt an der E-Mail für Ablaufwarnungen.', 'Der Kontoschlüssel ist geheim. Wird er gelöscht, entsteht beim nächsten Mal ein neues Konto (accounturi in CAA ändert sich dann).'],
    // --- Aufgaben
    security: ['Sicherheit', 'Sicherheits-Best-Practice-Prüfung', 'Bewertet die Zone nach typischen Best Practices und stuft Abweichungen ein.', 'schwerwiegend: aktiv ausnutzbar oder Mail-/Zertifikats-Sicherheit ausgehebelt (z. B. SPF +all, doppelte SPF, CNAME-Konflikt, Geheimnis im TXT). mittel: deutliche Schwäche (z. B. DMARC p=none, kein CAA, 1024-Bit-DKIM, private IP im öffentlichen DNS). leicht: Härtung/Hygiene (z. B. kein MTA-STS, DMARC ohne rua, kurze TTL). Die Note A–E ergibt sich aus 100 Punkten minus 20/8/3 je Befund. Die Prüfung sieht nur die Zone, nicht die Server dahinter.'],
    apitls: ['Sicherheit', 'TLS-Zertifikat der API prüfen', 'Prüft, ob die netcup-API ein gültiges Zertifikat ausliefert.', 'Verbindet sich mit den API-Hosts, prüft Vertrauenskette, Hostname und Ablauf und zeigt bei Fehlern das tatsächlich ausgelieferte Zertifikat. Ist es wieder gültig, kann „Zertifikatsfehler ignorieren“ ausgeschaltet werden. Hinter einem Proxy/TLS-Inspektion prüft das Tool direkt (nicht über den Proxy) – ggf. NETCUP_CA_BUNDLE setzen.'],
    cron: ['Aufgaben', 'Cron-Syntax', 'Fünf Felder: Minute Stunde Tag-im-Monat Monat Wochentag.', 'Felder: 0-59, 0-23, 1-31, 1-12 (oder jan-dec), 0-7 (0 und 7 = Sonntag, oder sun-sat). Zeichen: * (alle), a,b (Liste), a-b (Bereich), */n bzw. a-b/n (Schritt). Kürzel: @hourly, @daily, @weekly, @monthly. Beispiele: */15 * * * * = alle 15 Min; 0 3 * * * = täglich 03:00; 30 6 * * 1-5 = Mo–Fr 06:30. Sind Tag und Wochentag beide gesetzt, genügt eines (klassisches Cron). Kleinstes Intervall: 5 Minuten; Zeit = lokale Zeit dieses Rechners.'],
    mx: ['Mail', 'MX-Eintrag', 'Legt fest, welcher Server Mails für die Domain annimmt.', 'MX muss auf einen Hostnamen mit A/AAAA zeigen – nicht auf eine IP und nicht auf einen CNAME. Mehrere MX mit unterschiedlicher Priorität sorgen für Ausfallschutz. Für Domains ohne Mail: Null-MX „0 .“.'],
    cname: ['DNS', 'CNAME', 'Alias auf einen anderen Namen.', 'Ein CNAME darf nicht mit anderen Typen am selben Namen stehen und nicht auf @ liegen. Zeigt er auf einen externen Dienst, der nicht mehr existiert, kann jemand das Ziel übernehmen (Subdomain-Takeover) – ungenutzte CNAMEs löschen.'],
    mtasts: ['Mail', 'MTA-STS und TLS-RPT', 'Erzwingt verschlüsselte Zustellung zum eigenen Mailserver und liefert Fehlerberichte.', 'MTA-STS: TXT _mta-sts („v=STSv1; id=…“) plus Policy-Datei unter https://mta-sts.<domain>/.well-known/mta-sts.txt. TLS-RPT: TXT _smtp._tls („v=TLSRPTv1; rua=mailto:…“).'],
    dnssec: ['DNS', 'DNSSEC', 'Signiert DNS-Antworten kryptografisch.', 'Aktiv, wenn beim Registry ein DS-Eintrag hinterlegt ist. Schützt vor manipulierten DNS-Antworten. Bei netcup im Kundenkontrolle-Panel (CCP) je Domain aktivierbar, sofern angeboten.'],
    dyndns: ['Aufgaben', 'DynDNS', 'Hält A/AAAA-Records mit der wechselnden öffentlichen IP synchron.', 'Das Tool erfragt die öffentliche IP standardmäßig bei ipify.org (kostenlos, ohne Konto; Alternativen: icanhazip.com, ident.me oder „Automatisch“ mit Fallback) und setzt den A-Record (@ oder weitere Hostnamen, optional AAAA). Modus „nur bei Änderung“ merkt sich die letzte IP und fragt die netcup-API nur bei einem Wechsel an; „bei jedem Lauf“ lädt die Zone und korrigiert Abweichungen. Pro Hostname darf nur ein A-Record existieren und kein CNAME. Die TTL sollte klein sein (z. B. 300). Wichtig: Das Tool muss dauerhaft im Netz laufen, in dem die IP wechselt (z. B. Docker-Container zu Hause), sonst setzt es die falsche IP. Kleinstes Intervall: 5 Minuten.'],
    instbackup: ['Sicherheit', 'Instanz-Backup', 'Verschlüsselter Export und Import der kompletten Instanz als .nctbackup.', 'Enthält Einstellungen, Domains/Zugangsdaten, ACME-Konten und Zertifikate inklusive privater Schlüssel und Notizen; optional Aufgaben, Zustand, Zonen-Backups und DKIM-Schlüssel. Verschlüsselung: AES-256-CBC mit HMAC-SHA256 (Encrypt-then-MAC), Schlüssel per PBKDF2-HMAC-SHA256. Das Passwort wird nicht gespeichert. Beim Import wird die aktuelle Instanz vollständig ersetzt; vorher sichert das Tool sie unverschlüsselt in import-backups/ (nach dem Import löschen, wenn nicht mehr benötigt). Automatische Backups erstellt die Aufgabe „Instanz-Backup erstellen“ in instance-backups/; „Alte Instanz-Backups löschen“ bereinigt sie nach Anzahl und/oder Alter, das neueste bleibt immer erhalten. Das Backup-Passwort der Aufgabe steht in tasks.json (Dateirechte nur für den Benutzer).'],
    sched: ['Aufgaben', 'Geplante Aufgaben', 'Zeitgesteuerte Läufe im Hintergrund – solange das Tool läuft.', 'Intervall, täglich oder wöchentlich. Zugangsdaten kommen aus den gespeicherten Domains, daher muss „Keys speichern“ aktiv sein. Ist das Tool zum Zeitpunkt aus, läuft die Aufgabe beim nächsten Start einmal nach. Für Dauerbetrieb: python start.py 8080 --no-browser (z. B. als Dienst/Systemd/Aufgabenplanung).'],
    changedetect: ['Aufgaben', 'Änderungserkennung', 'Vergleicht jede geladene Zone mit dem letzten bekannten Stand und meldet Unterschiede.', 'Gemeldet werden neue, entfernte und geänderte Records (Wert/TTL). Eigene Änderungen über dieses Tool und kurzlebige _acme-challenge-Einträge werden nicht als Fremdänderung gemeldet. Ergebnis: Log, Ereignisliste im Tab Aufgaben – Benachrichtigungen (Mail u. a.) folgen später.'],
    retention: ['Aufgaben', 'Aufbewahrung von Backups', 'Anzahl und/oder Höchstalter begrenzen; das neueste Backup bleibt immer.', 'Beispiel: 30 Backups und 90 Tage – gelöscht wird, was eine der beiden Grenzen überschreitet. 0 bedeutet „unbegrenzt“. Gespeichert wird als BIND-Zonendatei unter .netcuptool/backups/<domain>/. Wiederherstellen: Backup im Tab Zonendatei öffnen und mit Modus „Zone komplett neu anlegen“ einspielen.'],
    healthcheck: ['Aufgaben', 'Healthcheck', 'Prüft Zugang, Nameserver, Zertifikat, Challenge-Reste, Backups und andere Aufgaben.', 'Ergebnis „in Ordnung“, „Warnung“ oder „Fehler“ mit Einzelprüfungen. Auffälligkeiten werden als Ereignis protokolliert. Optional prüft er auch das TLS-Zertifikat der Mailserver.'],
    lifetime: ['Aufgaben', 'Record-Lebensdauer', 'Entfernt oder ändert Records, die länger als X Tage bestehen.', 'netcup speichert kein Erstellungsdatum – das Tool zählt ab dem Moment, an dem es den Record zum ersten Mal gesehen hat. Regeln: Name (mit *), Typ, Wert, Tage, Aktion (entfernen / TTL setzen / Wert setzen). Sicherheit: Trockenlauf als Standard, Höchstzahl pro Lauf, NS/Systemeinträge sind tabu.'],
    mailtls: ['Zertifikate', 'Mailserver-Zertifikat prüfen', 'Vergleicht das ausgelieferte TLS-Zertifikat mit dem hier erzeugten.', 'Nach einer Erneuerung muss das Zertifikat im Mailserver (SMTP/IMAP) neu eingebunden und der Dienst neu geladen werden – sonst liefert er das alte aus.'],
  };
  NT.wikiData = W;
  NT.wikiShort = k => (W[k] ? W[k][2] : '');
  const dlg = $('wikiDlg');
  function open(key) {
    const w = W[key]; if (!w) return;
    $('wikiTitle').textContent = w[1]; $('wikiCat').textContent = w[0]; $('wikiText').textContent = w[2] + '\n\n' + w[3];
    $('wikiAll').onclick = () => { dlg.close(); NT.showTab('wiki'); $('wikiSearch').value = w[1]; render(); };
    dlg.showModal();
  }
  NT.wiki = open;
  NT.help = key => el('button', {class: 'help', type: 'button', title: NT.wikiShort(key), 'aria-label': 'Hilfe: ' + (W[key] ? W[key][1] : key), onclick: e => { e.preventDefault(); e.stopPropagation(); open(key); }}, '?');
  function inject(root) {
    (root || document).querySelectorAll('[data-wiki]:not([data-wiki-done])').forEach(n => { n.dataset.wikiDone = '1'; n.append(NT.help(n.dataset.wiki)); });
  }
  NT.injectHelp = inject;
  $('wikiClose').addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', e => { if (e.target === dlg) dlg.close(); });

  function render() {
    const q = $('wikiSearch').value.trim().toLowerCase();
    const cats = {};
    Object.entries(W).forEach(([k, w]) => { if (!q || (w.join(' ').toLowerCase().includes(q))) (cats[w[0]] = cats[w[0]] || []).push(w); });
    const names = Object.keys(cats);
    $('wikiList').replaceChildren(...(names.length ? names.map(c => el('div', {}, el('h3', {}, c),
      ...cats[c].map(w => el('details', {open: !!q && names.length === 1 && cats[c].length <= 3}, el('summary', {}, el('b', {}, w[1]), ' – ', w[2]), el('p', {class: 'small', style: 'white-space:pre-wrap'}, w[3]))))) : [el('p', {class: 'small'}, 'Nichts gefunden.')]));
  }
  $('wikiSearch').addEventListener('input', render);
  NT.on('init', () => { render(); inject(); });
})();
