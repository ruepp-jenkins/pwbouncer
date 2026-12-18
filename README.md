# Pwbouncer

Kleiner Passwort-Reverse-Proxy für private Webdienste. Ein Container, keine Datenbank.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/login-dark.png">
  <img alt="Pwbouncer Anmeldeseite mit Passwortfeld und Weiter-Button" src="docs/screenshots/login-light.png">
</picture>

[Light Mode](docs/screenshots/login-light.png) · [Dark Mode](docs/screenshots/login-dark.png)

## Deployment mit Coolify

1. Erstelle einen Service vom Typ Docker Compose Empty und füge den Inhalt von `compose.yml` ein. Alternativ verwende das Git-Repository mit der Compose-Datei.
2. Übertrage die Variablen aus `.env.example` in die Environment Variables von Coolify. Setze `PASSWORD_HASHES`, `UPSTREAM_URL` und `PUBLIC_URL` auf deine eigenen Werte.
3. Setze die Domain des Services auf deine HTTPS-Adresse mit dem internen Port aus `PORT`, beispielsweise `https://service.example.com:8080` bei der Standardeinstellung. `PUBLIC_URL` bleibt dabei die öffentliche URL ohne internen Port (`https://service.example.com`).
4. Sorge dafür, dass der Zieldienst aus dem Container erreichbar ist, etwa über ein gemeinsames Docker-Netzwerk oder eine interne Netzwerkadresse.
5. Setze `TRUSTED_PROXIES` auf die IP des Coolify-Proxys, wenn jeder Besucher sein eigenes Anmeldelimit erhalten soll (siehe unten). Starte den Deploy.

Die Compose-Datei verwendet `ruepp/pwbouncer:latest`, zieht bei Deployments das aktuelle Image und bindet keinen Host-Port. Der Container läuft mit einem schreibgeschützten Root-Dateisystem und ohne Volumes. Coolify übernimmt HTTPS und das Routing zum über `PORT` konfigurierten internen Port (Standard 8080).

Außerhalb von Coolify kannst du `cp .env.example .env` ausführen, die Werte anpassen und `docker compose up -d` starten. Ein eigener Reverse Proxy muss den Dienst über das Docker-Netzwerk erreichen können.

## Passwort-Hashes erzeugen

Pwbouncer verwendet PBKDF2-HMAC-SHA256 mit 600.000 Iterationen und einem zufälligen Salt je Passwort. Für jedes gültige Passwort führe in Bash folgendes aus (das Passwort wird verdeckt eingelesen):

```bash
read -r -s -p 'Passwort: ' pwbouncer_password
printf '\n'
printf '%s' "$pwbouncer_password" | docker run --rm -i --read-only ruepp/pwbouncer:latest hash-password
unset pwbouncer_password
```

Kopiere den ausgegebenen Hash. Wiederhole die Schritte für weitere Passwörter. Sobald das neue Image veröffentlicht ist, funktioniert der obige Befehl auch direkt auf dem Coolify-Host. Für einen lokalen Entwicklungsbuild kannst du stattdessen `pwbouncer:local` verwenden oder den Hash über `go run . hash-password` mit derselben Standardeingabe erzeugen.

Trage alle vollständigen Hashes als JSON-Array in `PASSWORD_HASHES` ein. Die folgenden Werte sind Platzhalter.

```dotenv
PASSWORD_HASHES='["pbkdf2-sha256:600000:<salt1>:<hash1>","pbkdf2-sha256:600000:<salt2>:<hash2>"]'
```

Beim einzelnen Eingabefeld in Coolify füge das JSON-Array ohne die äußeren einfachen Anführungszeichen ein. Die Hashes enthalten keine Dollarzeichen und benötigen daher kein Compose-Escaping. Beim Wechsel von einer älteren Installation ersetze `PASSWORDS` durch `PASSWORD_HASHES` und generiere die Hashes neu. Bestehende Sitzungen verlieren dadurch ihre Gültigkeit.

| Variable | Standard | Bedeutung |
|---|---|---|
| PASSWORD_HASHES | Pflicht | JSON-Array mit generierten Passwort-Hashes |
| UPSTREAM_URL | Pflicht | HTTP(S)-Origin des internen Dienstes |
| PUBLIC_URL | Pflicht | Öffentliche HTTP(S)-Origin einschließlich Port, falls nötig |
| TITLE | Geschützter Bereich | Titel |
| TITLE_IMAGE | leer | HTTPS-Bild-URL oder PNG/JPEG/WebP-Data-URL |
| SESSION_TTL | 720h | Gültigkeit ab Anmeldung (Go-Duration) |
| SESSION_SECRET | zufällig | Mindestens 32 Bytes, für Sitzungen über Neustarts hinweg. Erzeugen mit `openssl rand -hex 32` |
| PORT | 8080 | Interner Listen-Port des Containers, einschließlich Compose-Expose und Healthcheck |
| LANGUAGE | auto | auto, de, en |
| TRUSTED_PROXIES | leer | Kommagetrennte IP-Adressen oder CIDR-Bereiche vertrauenswürdiger Reverse Proxies |
| UPSTREAM_HEADER_TIMEOUT | 30s | Maximale Wartezeit auf Antwortheader des Zieldienstes nach Übermittlung der Anfrage |

Änderungen an der Hash-Liste, `SESSION_TTL`, `PUBLIC_URL` oder `SESSION_SECRET` invalidieren bestehende Sitzungen. Nach dem Update auf die neue Sitzungsvalidierung müssen sich Besucher einmal erneut anmelden. HTTPS setzt sichere Cookies. HTTP ist für lokale Tests vorgesehen. Der Upstream sollte seine öffentliche URL kennen, insbesondere wenn er absolute Links erzeugt. WebSockets, Streaming und Uploads werden bis zum Ablauf der Sitzung unterstützt. Geschützte Antworten erhalten `Cache-Control: private, no-store`.

### Vertrauenswürdige Proxies und Anmeldelimit

Hinter Coolify oder einem anderen Reverse Proxy wird die Client-IP standardmäßig über die unmittelbare TCP-Verbindung ermittelt. Um die tatsächliche IP des Besuchers für das Anmeldelimit zu verwenden, trage die IP-Adressen der vertrauenswürdigen Proxy-Container in `TRUSTED_PROXIES` ein. Die IP des Coolify-Proxys lässt sich auf dem Docker-Host beispielsweise mit folgendem Befehl ermitteln:

```bash
docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' coolify-proxy
```

Verwende die Adresse des Proxys auf dem Netzwerk, über das er Pwbouncer erreicht. Alternativ eignen sich CIDR-Bereiche, die ausschließlich vertrauenswürdige Proxies enthalten. Die Proxies müssen die IP ihres unmittelbaren Clients an `X-Forwarded-For` anhängen oder den Header mit dieser IP ersetzen. Wenn die Proxy-IP wechselt, aktualisiere die Konfiguration. Ohne diese Einstellung teilen sich alle Besucher hinter demselben Proxy dessen Anmeldelimit.

Die Anmeldung erlaubt zehn sofortige Passwortversuche je Client-IP (bei IPv6 je /64-Netz) und anschließend einen weiteren alle sechs Sekunden. Containerweit stehen 60 sofortige Versuche und anschließend ein weiterer pro Sekunde zur Verfügung. Maximal vier Passwortprüfungen laufen gleichzeitig. Das Login-Formular muss innerhalb von zehn Sekunden übertragen werden. Der Upstream hat standardmäßig 30 Sekunden Zeit für die HTTP-Antwortheader nach vollständiger Übermittlung der Anfrage. Diese Wartezeit kann mit `UPSTREAM_HEADER_TIMEOUT` erhöht werden.

### Abmelden

Rufe `/_pwbouncer/logout` auf und bestätige die Abmeldung. Dadurch wird das Sitzungscookie im Browser gelöscht. Die signierten Cookies sind zustandslos. Eine bereits kopierte Sitzung bleibt bis zum Ablauf oder einer Änderung der Sitzungskonfiguration gültig. Der Pfad `/_pwbouncer/` ist für Pwbouncer reserviert, `/_pwbouncer/healthz` liefert einen lokalen Healthcheck.

## Entwicklung

`go test ./...` und `go build .` mit Go 1.25 oder neuer. Das Dockerfile lässt sich für AMD64 und ARM64 mit Docker Buildx bauen.

## Jenkins

Die Pipeline baut und testet nativ auf den Jenkins-Agents `docker` (AMD64) und `oracle_docker` (ARM64). Erst nach beiden erfolgreichen Builds veröffentlicht sie ein gemeinsames Multiarch-Manifest auf `ruepp/pwbouncer`. `main` und `master` erhalten das Datum als Tag und `latest`; andere Branches erhalten `<branch>-<datum>`. Die vorhandenen Jenkins-Einstellungen `DOCKER_USERNAME`, Credential `DOCKER_API_PASSWORD` und `DISCORD_WEBHOOK` werden weiterverwendet. Docker-Hub-Zugangsdaten werden je Build-Schritt in einer temporären Docker-Konfiguration außerhalb des Workspace gehalten und beim Beenden entfernt. JUnit-Berichte werden pro Architektur archiviert. Die Basisimages `golang:1-alpine` und `alpine:3` verwenden bewegliche Hauptversions-Tags. URLTrigger prüft ihre Digests alle 5 Minuten und startet bei Änderungen einen neuen Build.
