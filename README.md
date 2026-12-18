# Pwbouncer

A small password-protected reverse proxy for private web services. One container, no database.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/login-dark.png">
  <img alt="Pwbouncer login page with a password field and Continue button" src="docs/screenshots/login-light.png">
</picture>

[Light Mode (German)](docs/screenshots/login-light.png) · [Dark Mode (English)](docs/screenshots/login-dark.png)

## Deployment with Coolify

1. Create a Docker Compose Empty service and paste the contents of `compose.yml`. You can also use the Git repository with its Compose file.
2. Copy the variables from `.env.example` into Coolify's environment variables. Set `PASSWORD_HASHES`, `UPSTREAM_URL`, and `PUBLIC_URL` to your own values.
3. Set the service domain to your HTTPS address with the internal port specified by `PORT`, for example `https://service.example.com:8080` with the default settings. Set `PUBLIC_URL` to the public URL without the internal port (`https://service.example.com`).
4. Ensure the upstream service is reachable from the container, for example through a shared Docker network or an internal network address.
5. Set `TRUSTED_PROXIES` to the Coolify proxy's IP address if each visitor should have an individual login rate limit (see below). Start the deployment.

The Compose file uses `ruepp/pwbouncer:latest`, pulls the current image during deployments, and publishes no host port. The container runs with a read-only root filesystem and no volumes. Coolify handles HTTPS and routes traffic to the internal port configured through `PORT` (8080 by default).

Outside Coolify, run `cp .env.example .env`, edit the values, and start the service with `docker compose up -d`. Your reverse proxy must be able to reach the service through the Docker network.

## Generate password hashes

Pwbouncer uses PBKDF2-HMAC-SHA256 with 600,000 iterations and a random salt for each password. Run the interactive hash generator from a terminal:

```bash
docker run --rm -it --read-only ruepp/pwbouncer:latest hash-password
```

Enter each password when prompted (input is hidden). Press Enter without typing a password to finish. The final output line is the complete JSON array, ready to paste into `PASSWORD_HASHES` in Coolify. Enter at least one password before finishing.

For example, the following illustrates the output format with placeholder hashes:

```json
["pbkdf2-sha256:600000:<salt1>:<hash1>","pbkdf2-sha256:600000:<salt2>:<hash2>"]
```

For a `.env` file, assign the output array to `PASSWORD_HASHES` inside single quotes:

```dotenv
PASSWORD_HASHES='["pbkdf2-sha256:600000:<salt1>:<hash1>","pbkdf2-sha256:600000:<salt2>:<hash2>"]'
```

For a local development build, substitute `pwbouncer:local` for the published image. The non-interactive `hash-password` command also accepts a single password from standard input and writes its individual hash for existing scripts.

In Coolify's individual environment variable field, enter the JSON array without the surrounding single quotes. The hashes contain no dollar signs and require no Compose escaping. When migrating from an older installation, replace `PASSWORDS` with `PASSWORD_HASHES` and generate new hashes. Existing sessions will become invalid.

| Variable | Default | Description |
|---|---|---|
| PASSWORD_HASHES | Required | JSON array of generated password hashes |
| UPSTREAM_URL | Required | HTTP(S) origin of the internal service |
| PUBLIC_URL | Required | Public HTTP(S) origin, including port when needed |
| TITLE | Automatic | Optional custom title (otherwise the localized default title) |
| TITLE_IMAGE | Empty | HTTPS image URL or PNG/JPEG/WebP data URL |
| SESSION_TTL | 720h | Session lifetime after login (Go duration) |
| SESSION_SECRET | Random | At least 32 bytes, for sessions that survive restarts. Generate with `openssl rand -hex 32` |
| PORT | 8080 | Internal container listening port, including Compose exposure and health check |
| LANGUAGE | auto | Default language (`auto`, `de`, or `en`) |
| TRUSTED_PROXIES | Empty | Comma-separated IP addresses or CIDR ranges of trusted reverse proxies |
| UPSTREAM_HEADER_TIMEOUT | 30s | Maximum time to wait for upstream response headers after sending the request |

Changes to the hash list, `SESSION_TTL`, `PUBLIC_URL`, or `SESSION_SECRET` invalidate existing sessions. Visitors must sign in again after upgrading to the new session validation scheme. HTTPS enables secure cookies. HTTP is intended for local testing. The upstream should know its public URL, particularly if it generates absolute links. WebSockets, streaming, and uploads are supported until the session expires. Protected responses use `Cache-Control: private, no-store`.

### Language

Pwbouncer supports German and English. With `LANGUAGE=auto`, the application selects the preferred supported language from the browser settings. English is the fallback when no supported language is available. Administrators can set the default with `LANGUAGE=de` or `LANGUAGE=en`. Visitors can switch between languages using **DE / EN** on the login and logout pages. Their choice is stored in a separate cookie for one year and takes precedence over the default. An empty `TITLE` uses the localized default title. A custom title is displayed exactly as configured in both languages.

### Trusted proxies and login rate limits

Behind Coolify or another reverse proxy, the client IP is determined from the immediate TCP connection by default. To use the visitor's actual IP for login rate limiting, enter the IP addresses of trusted proxy containers in `TRUSTED_PROXIES`. For example, on the Docker host you can obtain the IP address of the Coolify proxy with the following command:

```bash
docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' coolify-proxy
```

Use the proxy's address on the network through which it reaches Pwbouncer. CIDR ranges containing only trusted proxies are also supported. Proxies must append their immediate client's IP to `X-Forwarded-For` or replace the header with that IP. Update the configuration if a proxy IP changes. Without this setting, all visitors behind the same proxy share its login rate limit.

The login endpoint allows ten immediate password attempts per client IP (per /64 subnet for IPv6), followed by one additional attempt every six seconds. The container-wide limit allows 60 immediate attempts, followed by one additional attempt per second. Up to four password checks run concurrently. The login form must be submitted within ten seconds. By default, the upstream has 30 seconds to send HTTP response headers after the full request has been transmitted. Increase this waiting time with `UPSTREAM_HEADER_TIMEOUT` when needed.

### Sign out

Open `/_pwbouncer/logout` and confirm that you want to sign out. This clears the session cookie in the browser. Signed cookies are stateless. A previously copied session remains valid until it expires or the session configuration changes. The path `/_pwbouncer/` is reserved for Pwbouncer, and `/_pwbouncer/healthz` provides a local health check.

## Development

Run `go test ./...` and `go build .` with Go 1.25 or newer. The Dockerfile supports AMD64 and ARM64 builds with Docker Buildx.

## Jenkins

The pipeline builds and tests natively on the Jenkins agents `docker` (AMD64) and `oracle_docker` (ARM64). After both builds succeed, it publishes a shared multi-architecture manifest to `ruepp/pwbouncer`. The `main` and `master` branches receive a date tag and `latest`. Other branches receive `<branch>-<date>`.

The existing Jenkins settings `DOCKER_USERNAME`, the `DOCKER_API_PASSWORD` credential, and `DISCORD_WEBHOOK` are used. Docker Hub credentials are kept in a temporary Docker configuration outside the workspace for each build step and removed when the step exits. JUnit reports are archived for each architecture. The base images `golang:1-alpine` and `alpine:3` use floating major-version tags. URLTrigger checks their digests every five minutes and starts a new build when they change.

## License

Pwbouncer is licensed under the [MIT License](LICENSE).

**Use at your own risk.** This software is provided as is, without warranties. The MIT License contains the applicable disclaimer of warranty and liability, subject to mandatory law.

The Docker image includes the project license and the license and patent notices for the Go standard library and linked Go modules under `/usr/share/licenses/pwbouncer/`.
