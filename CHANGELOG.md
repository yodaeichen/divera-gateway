# Änderungen

Die Versionsnummer steht in `app/version.py` und wird unten auf jeder Seite des Gateways angezeigt.

## 2.8.3

- **Sicherheit:** Ein neues Passwort beendet jetzt alle anderen Anmeldungen dieses Benutzers sofort. Bisher blieben sie
  bis zu 12 Stunden gültig, auch auf einem verlorenen Gerät. Wer sein eigenes Passwort ändert, bleibt dort angemeldet
- Nach diesem Update müssen sich alle Benutzer einmal neu anmelden

## 2.8.2

- **Fehler behoben: Bei zwei Mails kurz nacheinander konnte die frühere verloren gehen (Microsoft 365).**
  Microsoft ordnet Mails nach ihrem Eingang im Postfach. Taucht die früher eingegangene Mail erst nach der späteren im
  überwachten Ordner auf, etwa weil eine Posteingangsregel sie mit Verzögerung verschiebt, suchte der nächste Abruf erst
  ab der späteren und übersprang sie für immer. Jetzt schaut jeder Abruf 30 Minuten zurück und überspringt nur, was er
  in diesem Zeitraum schon geliefert hat. Doppelte Übergaben verhindert weiterhin zusätzlich die Liste der verarbeiteten
  Nachrichten. Der Rückblick lässt sich über `M365_OVERLAP_MIN` einstellen
- Vor dem Einrichten oder Zurücksetzen einer Quelle wird nie gesucht; der erste Abruf nach dem Update sucht wie bisher
- IMAP-Postfächer waren nicht betroffen: Dort bekommt eine verschobene Mail eine neue, höhere Nummer

## 2.8.1

- **Abhängigkeiten:** `opentelemetry-api` ist auf Versionen unter 1.46 begrenzt. Mit FastAPI 0.165 und
  opentelemetry-api 1.46 scheitert sonst jede Anfrage mit einem `TypeError`. Betroffen waren Neuinstallationen und die
  automatische Prüfung auf GitHub; ein bestehender Container behält beim Update seine installierten Versionen
- Automatische Prüfung auf GitHub: `actions/checkout@v5` und `actions/setup-python@v6` (laufen auf Node.js 24 statt 20)

## 2.8.0

- **Benutzer der eigenen Löschgruppen verwalten:** Der Bereich „Benutzer und Rechte" hat die neue Stufe
  „eigene Löschgruppen", dazu die Rolle „Löschgruppen-Verwalter" (wie Bearbeiter, plus Benutzerverwaltung).
  Ein solcher Verwalter
  - sieht unter „Benutzer" nur Benutzer, die ausschließlich in seinen Löschgruppen arbeiten
  - legt neue Benutzer nur für seine Löschgruppen an, nie für „alle Löschgruppen"
  - vergibt höchstens die Rechte, die er selbst hat, nie „alle verwalten"
  - kann Administratoren, Benutzer weiterer Löschgruppen und sich selbst weder bearbeiten noch löschen oder einladen
  - hat keinen Zugriff auf Einstellungen, Sicherung und allgemeine Einträge des Systemprotokolls
- Die bisherige Stufe „verwalten" heißt jetzt „alle verwalten"; bestehende Rechte bleiben unverändert

## 2.7.0

- **Termine: Zeilen in der Vorschau bearbeiten.** Nach dem Hochladen hat jede Zeile der Vorschau einen Knopf
  „Bearbeiten" (bei fehlerhaften Zeilen „Korrigieren"). Titel, Datum, Beginn, Ende, Ort, Beschreibung, Gruppen,
  Erinnerung, Rückmeldung und ID lassen sich ändern, Datum und Uhrzeit über den Kalender. Was in der Datei nicht lesbar
  war, zeigt die Maske an. Die geänderte Zeile durchläuft dieselben Prüfungen wie die Datei
- Einzelne Zeilen lassen sich aus dem Import entfernen
- Die Änderungen gelten nur für diesen Import; die Datei auf dem Rechner bleibt unverändert

## 2.6.2

- **Termine:** Die Vorschau sagt oben, was ohne Eingabe gilt. Legt die Datei Gruppen, Erinnerung oder Rückmeldung
  schon für jeden neuen Termin fest, blendet die Maske die dazugehörige Auswahl aus, statt sie wirkungslos anzubieten.
  Übrig bleiben nur Angaben, die dann noch zählen: wie benachrichtigt und wie erinnert wird und eine Frist für Rückmeldungen

## 2.6.1

- **Lizenz:** Der Code steht jetzt unter der MIT-Lizenz (Datei `LICENSE`). Logo und Bilder (`app/static/icons/`,
  `app/static/img/`) sind davon ausgenommen und bleiben vorbehalten

## 2.6.0

- **Mail als Mitteilung weitergeben, ohne Regel:** Unter „Mitteilungen" zeigt „Letzte Mails anzeigen" die neuesten
  Mails aller Postfächer der Löschgruppe. „Übernehmen" trägt Betreff (ohne „WG:" usw.) und Text in das Formular ein;
  zu lange Angaben werden auf die Grenzen von DIVERA gekürzt. Empfänger, Text und Anhänge lassen sich anpassen,
  gesendet wird wie gewohnt erst nach der Bestätigung
- Anhänge der Mail lassen sich einzeln ankreuzen (Vorgabe: keiner); eingebettete Bilder der Signatur werden nicht angeboten
- Im Protokoll steht bei solchen Sendungen, aus welcher Mail sie übernommen wurden
- Nötig sind die Rechte „Von Hand an DIVERA senden" und „Quellen ansehen"

## 2.5.0

- **Anhänge bei Mitteilungen:** Unter „Mitteilungen" lassen sich beim Senden von Hand bis zu fünf Dateien (z. B. ein
  PDF) anhängen. Die Datei liegt bis zur Bestätigung im Datenverzeichnis und wird nach dem Senden, spätestens nach
  einem Tag gelöscht
- **Anhänge aus der Mail bei automatischen Regeln:** neue Auswahl „Anhänge aus der Mail" mit *Keine Anhänge* (Vorgabe),
  *Nur PDF-Dateien* und *Alle Dateien*. Eingebettete Bilder wie Logos in der Signatur gehen nie mit. Die Prüfung
  „Gegen die letzten Nachrichten prüfen" zeigt, welche Dateien mitgehen würden, im Testmodus steht es im Protokoll
- Übertragung: Die Mitteilung wird über `api/v2/news` angelegt, danach jeder Anhang einzeln über
  `api/v2/news/attachment/{id}` hochgeladen. Mit Anhang geht eine Mitteilung deshalb immer über die neuere Schnittstelle
  und braucht den persönlichen Accesskey; eine RIC wird dann nicht übertragen. Lehnt DIVERA einen Anhang ab, steht die
  Meldung im Protokoll als Fehler (die Mitteilung selbst ist dann schon angelegt)
- Grenzen einstellbar über `ATTACH_MAX_MB` (Vorgabe 10 MB je Datei) und `ATTACH_MAX_COUNT` (Vorgabe 5)
- Alarme bleiben ohne Anhänge
- Neue Spalte `attachments` in der Tabelle `rules`; sie wird beim Start von selbst angelegt

## 2.4.1

- **Fester Rahmen:** Die Kopfzeile bleibt oben, Flammen und Fußzeile mit der Versionsnummer bleiben unten am
  Fensterrand stehen, der Inhalt läuft dazwischen. Die Fußzeile ist damit auf jeder Seite ohne Scrollen zu sehen
- Die Höhe der Flammen richtet sich nach der Fensterhöhe; auf dem Handy sind sie flacher und die Kopfzeile läuft mit
  dem Inhalt mit, damit mehr Platz bleibt. Bei sehr niedrigen Fenstern (Handy quer) steht der Fuß am Seitenende
- Alle Seiten haben dieselbe Inhaltsbreite (bis 1400 Pixel)

## 2.4.0

- **Neues Logo:** App-Symbol mit Feuerhintergrund, Atemschutzträger und dem Kürzel „DG"; es erscheint auf dem
  Startbildschirm, im Browser-Tab, in der Kopfzeile und auf der Anmeldeseite
- **Neues Erscheinungsbild:** Flammen und Atemschutzträger als Seitenfuß auf jeder Seite, dazu passende Farben
  (dunkle Kopfzeile mit orangefarbener Linie, warmer heller Grund, dunkle Schaltflächen, Links in Glutorange).
  Alarmrot bleibt den Alarmen vorbehalten
- Kurze Seiten füllen jetzt das ganze Fenster, der Seitenfuß steht immer unten
- Wer die App schon installiert hat, bekommt das neue Symbol je nach Gerät erst nach erneutem Installieren

## 2.3.0

- **Als App auf Handy und Tablet:** Das Gateway lässt sich auf Android, iPhone, iPad und am Rechner installieren
  (eigenes Symbol, eigenes Fenster, ohne App Store). Die Anleitung für das jeweilige Gerät steht unter „Mein Konto"
- **Push-Meldungen:** Je Gerät unter „Mein Konto" einschaltbar, mit Probemeldung und Liste der eigenen Geräte.
  Gemeldet wird dasselbe wie per E-Mail (fehlgeschlagene Übergabe, Störung eines Postfachs, Fehler des Gateways);
  eine E-Mail-Adresse ist dafür nicht mehr nötig
- Oberfläche für das Handy überarbeitet: Menü als Leiste zum Wischen, größere Schaltflächen und Eingabefelder,
  breite Tabellen lassen sich seitlich schieben
- Hinweisseite „Gateway nicht erreichbar", wenn die App den Server nicht erreicht (z. B. VPN nicht verbunden)
- Neue Tabelle `push_devices`; sie entsteht beim ersten Start von selbst. Keine neue Abhängigkeit

## 2.2.0

- Neue Startseite, die sich nach den Rechten des Benutzers richtet: Kacheln für das, was er tun darf, Zustand seiner
  Löschgruppen, die letzten Meldungen an DIVERA und für Administratoren die Übersicht über Anmeldungen und Zähler
- Die Liste der Löschgruppen hat die eigene Adresse `/tenants` und bleibt über das Menü erreichbar
- Benachrichtigungen per E-Mail: Jeder Benutzer wählt unter „Mein Konto", ob er bei fehlgeschlagener Übergabe an
  DIVERA, bei Störungen eines Postfachs und (Administratoren) bei Fehlern des Gateways eine Nachricht bekommt;
  dort lässt sich auch die eigene E-Mail-Adresse ändern und eine Probenachricht senden

## 2.1.0

- Neue Seite „Sicherung" (unter Einstellungen, nur für Administratoren): die ganze Datenbank als ZIP herunterladen,
  auf Wunsch mit dem `SECRET_KEY`, oder per Knopf auf dem Server ablegen
- Automatische Sicherung alle 24 Stunden nach `/var/lib/divera-gateway/backups`, die neuesten 14 bleiben erhalten
  (einstellbar über `BACKUP_HOURS` und `BACKUP_KEEP`)
- Jede Sicherung enthält eine LIESMICH.txt mit den Schritten zur Wiederherstellung

## 2.0.0

Start des Echtbetriebs. Die Oberfläche ist nach Aufgaben geordnet:

- Neue Menüpunkte **Alarme**, **Mitteilungen** und **Termine**: von Hand senden und Termine anlegen, jeweils mit
  eigener Seite; „Alarme" und „Mitteilungen" zeigen die zuletzt von Hand gesendeten Meldungen
- Die Seite der **Löschgruppe** enthält nur noch den automatischen Betrieb: Quellen und automatische Regeln
- Der frühere Menüpunkt „Senden" entfällt; die alte Adresse `/send` führt zu „Mitteilungen"
- Die Art (Alarm oder Mitteilung) ergibt sich aus dem Menüpunkt und muss nicht mehr gewählt werden;
  „Sonderrechte / Priorität" gibt es nur noch bei Alarmen

## 1.34.0

- Bleibt das Stichwort einer Regel leer (z. B. weil ein Platzhalter keinen Wert bekommt), wird der bereinigte Betreff
  als Stichwort übergeben; ohne Stichwort nimmt DIVERA die Meldung an, zeigt sie aber nicht

## 1.33.0

- Neue Seite „Nachsenden" je Postfach-Quelle (ersetzt den Knopf „Zurücksetzen"): zeigt die letzten 25 Nachrichten,
  die greifende Regel, das Stichwort und den letzten Protokollstand; einzelne Nachrichten lassen sich von dort
  erneut an DIVERA übergeben, ohne den Lesestand zu ändern
- „Lesestand zurücksetzen" bleibt für Administratoren über die Seite „Nachsenden" erreichbar

## 1.32.0

- Pause zwischen zwei automatischen Übergaben an DIVERA, je Quelle einstellbar (Vorgabe 10 Sekunden, 0 = aus):
  mehrere Nachrichten aus einem Abruf kommen nacheinander an statt gleichzeitig
- Regelvorschlag bei Betreffs nach dem Muster „Art (Teil, Teil, …)": Zeilen aus der Signatur (Tel, E-Mail, URL)
  werden nicht mehr als Ausdrücke vorgeschlagen

## 1.31.0

- Regelvorschläge sind allgemeiner: Die Betreff-Bedingung entsteht aus dem Vergleich mit weiteren Nachrichten desselben
  Absenders statt aus der einen Beispielnachricht; Kopfzeilen weitergeleiteter Mails werden nicht mehr als Felder vorgeschlagen
- Neue Prüfung „Gegen die letzten Nachrichten prüfen" auf der Regelseite: zeigt, auf welche der letzten zehn Eingänge die Regel greift
- Der Platzhalter `{subject}` liefert den Betreff ohne „WG:", „AW:", „Fwd:" und ohne Markierungen wie „[extern]";
  der unveränderte Betreff steht in `{subject_raw}`

## 1.30.0

- Microsoft 365: Die Nachrichtenliste wird ohne Texte abgefragt, der Text nur für neue Nachrichten einzeln geholt;
  das vermeidet Zeitüberschreitungen und Störungsmeldungen (502) bei größeren Ordnern
- Wiederholung auch bei HTTP 429, 502, 503 und 504 von Microsoft
- Das Zugangs-Token und die ID eines Unterordners werden eine Stunde wiederverwendet statt bei jedem Abruf neu geholt

## 1.29.0

- Abruf von Microsoft-365-Postfächern robuster: längere Wartezeit, zwei Wiederholungen bei Zeitüberschreitung oder
  Verbindungsabbruch, kleinere Antwortseiten; verständlichere Fehlermeldung

## 1.28.0

- Die feste Altersgrenze von 15 Minuten entfällt: Jede Nachricht wird genau einmal übergeben, unabhängig vom Alter
- Optionales Höchstalter je Quelle für Quellen, die Alarme auslösen
- Administratoren können den Lesestand einer Quelle zurücksetzen („ab jetzt neu" oder „erneut lesen ab" einem Zeitpunkt)
- Behoben: Die zuletzt gelesene Nachricht eines Microsoft-365-Postfachs konnte nach einer Woche ohne neue Mails erneut übergeben werden
- Die Einstellung `MAX_AGE_MINUTES` wird nicht mehr ausgewertet

## 1.27.0

- Startseite aufgeräumt: „Letzte Ereignisse" steht nicht mehr dort, sondern nur noch unter „Protokoll"

## 1.26.0

- „Meldung senden": Benachrichtigungswege einzeln wählbar (Push, SMS, Sprachanruf, E-Mail, Pager), für Mitteilungen und Alarme

## 1.25.0

- „Meldung senden": Mitteilung oder Alarm von Hand an DIVERA schicken, ohne Regel, mit Bestätigungsseite
- Systemprotokoll als zweiter Reiter im Protokoll: Verbindungsprobleme der Postfächer, Ablehnungen durch DIVERA,
  fehlgeschlagener E-Mail-Versand, Anmeldungen und Fehlversuche, Änderungen an Löschgruppen, Benutzern und Einstellungen,
  verweigerte Zugriffe und unerwartete Fehler

## 1.24.0

- Terminimport: Benachrichtigung über mehrere Wege wählbar (Push, SMS, Sprachanruf, E-Mail, Pager)
- Erinnerung wahlweise „Tage vorher um Uhrzeit" oder zu einem festen Zeitpunkt aus dem Kalender, per Push und/oder E-Mail
- Rückmeldung je Termin: keine, Zusage oder Absage, zusätzlich Freitext, mit optionaler Frist
- Neue CSV-Spalten „Erinnerung" und „Rückmeldung" für Angaben je Termin

## 1.23.0

- Termine aus einer CSV-Datei in DIVERA anlegen: Hochladen, Vorschau mit Prüfung jeder Zeile, Import nach Bestätigung
- Vorlage zum Herunterladen, Erkennung gängiger Spaltenüberschriften und Datumsformate
- Bereits importierte Termine werden erkannt und nicht doppelt angelegt

## 1.22.0

- Umbenennung in der gesamten Oberfläche: „Kunde" heißt jetzt „Löschgruppe"

## 1.21.0

- Hilfeseite im Gateway: die Schritte bis zur ersten Meldung, Begriffe, alle Felder im Überblick und häufige Fragen

## 1.20.0

- E-Mail-Adresse je Benutzer und Einladung per E-Mail: neue Benutzer legen ihr Passwort über einen Einmal-Link selbst fest
- Einstellungen für den E-Mail-Versand (SMTP) mit Testnachricht
- Link zum Festlegen des Passworts lässt sich beim Benutzer erneut senden

## 1.19.0

- Versionsnummer eingeführt: Anzeige in der Fußzeile, im Startprotokoll und unter `/healthz`
- README und diese Änderungsliste auf den aktuellen Stand gebracht

## 1.18.0

- Übersicht für Administratoren auf der Startseite: angemeldete Benutzer sowie erfolgreiche und fehlgeschlagene Meldungen (24 Stunden, 7 Tage, gesamt, je Löschgruppe)

## 1.17.0

- Schriftzug „powered by yodaeichen", Sponsor-Link in Kopf- und Fußzeile

## 1.16.0

- Rechteverwaltung: Einzelrechte je Bereich, Rollen als Vorlage, Beschränkung auf einzelne Löschgruppen
- Seite „Mein Konto" zum Ändern des eigenen Passworts

## 1.12.0 bis 1.15.0

- Mitteilungen ohne Push über die DIVERA-Schnittstelle v2
- Zweiter Schlüssel je Löschgruppe für die v2-Schnittstelle (System-Benutzer)
- Schlüsselprüfung bei der Löschgruppe, genauere Fehlermeldungen bei Ablehnung durch DIVERA

## 1.9.0 bis 1.11.0

- Einzelne Nachrichten aus dem Verbindungstest von Hand verarbeiten
- Testsendung an DIVERA direkt von der Regelseite, mit Bestätigungsseite
- Personen und Gruppen werden als Liste an DIVERA übergeben

## 1.5.0 bis 1.8.0

- Knopf „Jetzt abrufen" je Löschgruppe, Anzeige von letztem und nächstem Abruf
- Empfänger aus DIVERA laden und in Regeln als Personen oder Gruppen ankreuzen
- Neue Regeln stehen standardmäßig auf „Mitteilung" statt „Alarm"

## 1.1.0 bis 1.4.0

- Unterordner eines Microsoft-365-Postfachs als Pfad angeben
- Verbindungstest zeigt die neuesten Nachrichten
- Regelvorschläge aus einer Nachricht, Probelauf ohne Speichern
- Live-Ansicht der Regel, Erklärung zu jedem Feld, Legende
- Mehrere Suchbegriffe je Bedingung mit Semikolon, mehrere Ausdrücke (einer je Zeile)

## 1.0.0

- Erste Version: Löschgruppen, Quellen (Microsoft 365, IMAP, Webhook), Regeln, Protokoll, Installation auf Proxmox und mit Docker
