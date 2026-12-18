package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed login.html
var loginHTML string
var page = template.Must(template.New("login").Parse(loginHTML))

const prefix = "/_pwbouncer/"
const protectedCacheControl = "private, no-store"
const loginReadTimeout = 10 * time.Second
const maxNextBytes = 16 * 1024
const maxLoginBodyBytes = 128 * 1024

type config struct {
	upstream, public             *url.URL
	passwords                    []passwordHash
	trustedProxies               []netip.Prefix
	key                          []byte
	title, image, language, port string
	ttl, upstreamHeaderTimeout   time.Duration
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func origin(name string) (*url.URL, error) {
	u, err := url.Parse(os.Getenv(name))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, fmt.Errorf("%s must be an HTTP(S) origin", name)
	}
	if err := normalizeHost(u); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	u.Path, u.RawPath = "", ""
	return u, nil
}

func normalizeHost(u *url.URL) error {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("invalid port")
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port")
		}
		port = strconv.Itoa(n)
		if u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
			port = ""
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	}
	u.Host = host
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	}
	return nil
}
func load() (config, error) {
	var c config
	var err error
	if c.upstream, err = origin("UPSTREAM_URL"); err != nil {
		return c, err
	}
	if c.public, err = origin("PUBLIC_URL"); err != nil {
		return c, err
	}
	if os.Getenv("PASSWORDS") != "" {
		return c, fmt.Errorf("PASSWORDS is obsolete; use PASSWORD_HASHES")
	}
	var passwords []string
	if json.Unmarshal([]byte(os.Getenv("PASSWORD_HASHES")), &passwords) != nil || len(passwords) == 0 {
		return c, fmt.Errorf("PASSWORD_HASHES must be a nonempty JSON string array")
	}
	sort.Strings(passwords)
	for i, value := range passwords {
		p, err := parsePasswordHash(value)
		if err != nil {
			return c, fmt.Errorf("PASSWORD_HASHES entry %d: %w", i+1, err)
		}
		c.passwords = append(c.passwords, p)
	}
	c.ttl, err = time.ParseDuration(env("SESSION_TTL", "720h"))
	if err != nil || c.ttl < time.Second {
		return c, fmt.Errorf("invalid SESSION_TTL")
	}
	c.upstreamHeaderTimeout, err = time.ParseDuration(env("UPSTREAM_HEADER_TIMEOUT", "30s"))
	if err != nil || c.upstreamHeaderTimeout <= 0 {
		return c, fmt.Errorf("invalid UPSTREAM_HEADER_TIMEOUT")
	}
	if c.trustedProxies, err = parseTrustedProxies(os.Getenv("TRUSTED_PROXIES")); err != nil {
		return c, err
	}
	secret := []byte(os.Getenv("SESSION_SECRET"))
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err = rand.Read(secret); err != nil {
			return c, err
		}
	} else if len(secret) < 32 {
		return c, fmt.Errorf("SESSION_SECRET must contain at least 32 bytes")
	}
	mac := hmac.New(sha256.New, secret)
	for _, p := range c.passwords {
		mac.Write(p.salt)
		mac.Write(p.digest)
	}
	mac.Write([]byte("pwbouncer/session/v2\x00" + c.ttl.String() + "\x00" + c.public.String()))
	c.key = mac.Sum(nil)
	c.title = env("TITLE", "Geschützter Bereich")
	c.image = os.Getenv("TITLE_IMAGE")
	c.language = env("LANGUAGE", "auto")
	c.port = env("PORT", "8080")
	if c.language != "auto" && c.language != "de" && c.language != "en" {
		return c, fmt.Errorf("invalid LANGUAGE")
	}
	if p, e := strconv.Atoi(c.port); e != nil || p < 1 || p > 65535 {
		return c, fmt.Errorf("invalid PORT")
	}
	if c.image != "" {
		u, e := url.Parse(c.image)
		if e != nil || !((u.Scheme == "https" && u.Hostname() != "" && u.User == nil) || strings.HasPrefix(c.image, "data:image/png;base64,") || strings.HasPrefix(c.image, "data:image/jpeg;base64,") || strings.HasPrefix(c.image, "data:image/webp;base64,")) {
			return c, fmt.Errorf("invalid TITLE_IMAGE")
		}
	}
	return c, nil
}
func (c config) cookieName() string {
	if c.public.Scheme == "https" {
		return "__Host-pwbouncer"
	}
	return "pwbouncer"
}
func (c config) signature(s string) string {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func (c config) sessionExpiry(r *http.Request) time.Time {
	cookie, err := r.Cookie(c.cookieName())
	if err != nil {
		return time.Time{}
	}
	parts := strings.SplitN(cookie.Value, ".", 3)
	if len(parts) != 3 || len(parts[1]) != 32 {
		return time.Time{}
	}
	expiry, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || expiry <= time.Now().Unix() || !hmac.Equal([]byte(parts[2]), []byte(c.signature(parts[0]+"."+parts[1]))) {
		return time.Time{}
	}
	return time.Unix(expiry, 0)
}
func (c config) sessionCookie() *http.Cookie {
	return &http.Cookie{Name: c.cookieName(), Path: "/", HttpOnly: true, Secure: c.public.Scheme == "https", SameSite: http.SameSiteLaxMode}
}
func (c config) issue(w http.ResponseWriter) error {
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	expiry := time.Now().Add(c.ttl)
	payload := strconv.FormatInt(expiry.Unix(), 10) + "." + base64.RawURLEncoding.EncodeToString(nonce)
	cookie := c.sessionCookie()
	cookie.Value = payload + "." + c.signature(payload)
	cookie.Expires = expiry
	cookie.MaxAge = int(c.ttl.Seconds())
	http.SetCookie(w, cookie)
	return nil
}
func safeNext(s string) string {
	u, e := url.ParseRequestURI(s)
	if e != nil || len(s) > maxNextBytes || u.IsAbs() || !strings.HasPrefix(s, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n\t") || strings.HasPrefix(path.Clean(u.Path)+"/", prefix) {
		return "/"
	}
	return u.RequestURI()
}
func reservedCookie(name string) bool { return name == "pwbouncer" || name == "__Host-pwbouncer" }

func redirect(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func handler(c config) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = c.upstreamHeaderTimeout
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(c.upstream)
		c.setProxyHeaders(p.Out.Header, p.In)
		p.Out.Header.Del("Cookie")
		for _, cookie := range p.In.Cookies() {
			if !reservedCookie(cookie.Name) {
				p.Out.AddCookie(cookie)
			}
		}
	}, ModifyResponse: func(r *http.Response) error {
		r.Header.Set("Cache-Control", protectedCacheControl)
		for _, name := range []string{"Expires", "Surrogate-Control", "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "X-Accel-Expires"} {
			r.Header.Del(name)
		}
		cookies := r.Header.Values("Set-Cookie")
		r.Header.Del("Set-Cookie")
		for _, raw := range cookies {
			name, _, _ := strings.Cut(raw, "=")
			if !reservedCookie(strings.TrimSpace(name)) {
				r.Header.Add("Set-Cookie", raw)
			}
		}
		if loc, err := url.Parse(r.Header.Get("Location")); err == nil && loc.Host != "" && loc.User == nil {
			origin := *loc
			if origin.Scheme == "" {
				origin.Scheme = c.upstream.Scheme
			}
			if normalizeHost(&origin) == nil && origin.Host == c.upstream.Host {
				loc.Host = c.public.Host
				loc.Scheme = c.public.Scheme
				r.Header.Set("Location", loc.String())
			}
		}
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
		w.Header().Set("Cache-Control", protectedCacheControl)
		http.Error(w, "Upstream unavailable", http.StatusBadGateway)
	}}
	limit := loginLimiter{clients: make(map[netip.Addr]tokenBucket)}
	passwordChecks := make(chan struct{}, 4)
	render := func(w http.ResponseWriter, r *http.Request, next, problem string, status int) {
		lang := c.language
		if lang == "auto" {
			lang = "en"
			if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "de") {
				lang = "de"
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src https: data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(status)
		_ = page.Execute(w, struct {
			Title, Lang, Next, Problem string
			Image                      template.URL
			Logout                     bool
		}{c.title, lang, next, problem, template.URL(c.image), r.URL.Path == prefix+"logout"})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		// Bound reads and writes for public endpoints, including unread bodies on
		// rejected requests. Authenticated requests get the session deadline below.
		_ = rc.SetReadDeadline(time.Now().Add(loginReadTimeout))
		_ = rc.SetWriteDeadline(time.Now().Add(2 * loginReadTimeout))
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodConnect || r.URL.IsAbs() || strings.HasPrefix(r.URL.Path, "//") {
			http.Error(w, "Invalid request", 400)
			return
		}
		if r.URL.Path == prefix+"healthz" && r.Method == "GET" {
			w.Write([]byte("ok"))
			return
		}
		if r.URL.Path == prefix+"logout" {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				render(w, r, "", "", http.StatusOK)
			case http.MethodPost:
				if r.Header.Get("Origin") != c.public.String() {
					http.Error(w, "Invalid origin", http.StatusForbidden)
					return
				}
				cookie := c.sessionCookie()
				cookie.MaxAge = -1
				cookie.Expires = time.Unix(1, 0)
				http.SetCookie(w, cookie)
				redirect(w, "/")
			default:
				w.Header().Set("Allow", "GET, HEAD, POST")
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
			return
		}
		if r.URL.Path == prefix+"login" && r.Method == http.MethodPost {
			if r.Header.Get("Origin") != c.public.String() {
				http.Error(w, "Invalid origin", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
			err := r.ParseForm()
			if err != nil {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					w.Header().Set("Connection", "close")
					http.Error(w, "Login request timed out", http.StatusRequestTimeout)
					return
				}
				http.Error(w, "Invalid form", http.StatusBadRequest)
				return
			}
			next := safeNext(r.PostForm.Get("next"))
			password := r.PostForm.Get("password")
			if len(password) == 0 || len(password) > maxPasswordBytes {
				render(w, r, next, "password", http.StatusUnauthorized)
				return
			}
			if !limit.allow(c.clientIP(r), time.Now()) {
				w.Header().Set("Retry-After", "6")
				render(w, r, next, "rate", http.StatusTooManyRequests)
				return
			}
			select {
			case passwordChecks <- struct{}{}:
			default:
				w.Header().Set("Retry-After", "1")
				render(w, r, next, "rate", http.StatusTooManyRequests)
				return
			}
			matched := verifyPasswords(password, c.passwords)
			<-passwordChecks
			if !matched {
				render(w, r, next, "password", http.StatusUnauthorized)
				return
			}
			if c.issue(w) != nil {
				http.Error(w, "Session unavailable", http.StatusInternalServerError)
				return
			}
			redirect(w, next)
			return
		}
		if strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		if expiry := c.sessionExpiry(r); !expiry.IsZero() {
			ctx, cancel := context.WithDeadline(r.Context(), expiry)
			defer cancel()
			w.Header().Del("Cache-Control")
			_ = rc.SetReadDeadline(expiry)
			_ = rc.SetWriteDeadline(expiry)
			proxy.ServeHTTP(sessionWriter{ResponseWriter: w, expiry: expiry}, r.WithContext(ctx))
			return
		}
		if r.Method == "GET" || r.Method == "HEAD" {
			render(w, r, safeNext(r.URL.RequestURI()), "", 401)
			return
		}
		http.Error(w, "Authentication required", 401)
	})
}
func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "hash-password" {
			log.Fatal("usage: pwbouncer [hash-password]")
		}
		if err := hashPasswordFromStdin(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	c, err := load()
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: ":" + c.port, Handler: handler(c), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 20}
	log.Printf("Pwbouncer listening on port %s", c.port)
	log.Fatal(server.ListenAndServe())
}
