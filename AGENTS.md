# Repository Guidelines

## Project Language

Use English for repository documentation, identifiers, code comments, configuration examples, test descriptions, build messages, commits, and pull requests, regardless of the prompt language. Localized UI strings and locale-specific test data follow their intended language.

## Project Structure & Module Organization

Pwbouncer is a Go 1.25+ password-protected reverse proxy with an embedded HTML login page. The Go module uses the standard library and `golang.org/x/term` for interactive password entry.

- `main.go` handles environment configuration, sessions, authentication routes, and proxying.
- `passwords.go` implements password hashing and verification. `network.go` handles trusted proxies, rate limits, and connection deadlines. `language.go` defines localized interface text and language selection.
- `login.html` contains the embedded, bilingual login and logout interface. Screenshots live in `docs/screenshots/`.
- `main_test.go`, `security_test.go`, and `language_test.go` contain functional, security, and localization regression tests.
- `Dockerfile`, `compose.yml`, `Jenkinsfile`, and `scripts/` define container builds, deployment, and native AMD64/ARM64 publishing.

## Build, Test, and Development Commands

- `go test ./...` runs the automated test suite.
- `go vet ./...` checks common Go programming errors.
- `go build .` compiles the application. Set `PASSWORD_HASHES`, `UPSTREAM_URL`, and `PUBLIC_URL` before using `go run .` locally.
- `docker build -t pwbouncer:local .` builds the image and runs its required tests.
- `docker compose --env-file .env.example config --quiet` validates the deployment configuration. Copy the example to `.env` and supply real values before deploying.
- `for script in scripts/*.sh; do bash -n "$script" || exit; done` checks shell syntax.

## Coding Style & Naming Conventions

Use `gofmt` for Go files and idiomatic Go naming. Keep helpers focused and reuse existing configuration, session, and proxy logic. Use descriptive shell variables, quote expansions, and follow existing indentation in Compose and Jenkins files.

## Testing Guidelines

Use Go's `testing` package and `httptest`. Name tests `Test<Behavior>` and add regressions for changed authentication, proxy, timeout, or session behavior. Jenkins exports per-architecture JUnit reports. Keep Dockerfile source and test copy lists current when adding Go files.

## Security & Configuration

Keep proxy destinations fixed by configuration, validate trusted proxy addresses, and preserve secure cookie and cache-control behavior. Keep the runtime read-only and unprivileged. Document environment changes in `.env.example`, `compose.yml`, and `README.md`. Keep real credentials and `.env` files out of Git.

## Commit & Pull Request Guidelines

Use short, descriptive English commit subjects, preferably imperative. Omit co-author trailers. Describe behavior changes and verification in pull requests, link relevant issues, and include updated screenshots for visible interface changes.
