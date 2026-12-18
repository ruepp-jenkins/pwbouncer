package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed login.html
var loginHTML string
var page = template.Must(template.New("login").Parse(loginHTML))

const prefix = "/_pwbouncer/"

type config struct {
	upstream, public             *url.URL
	passwords                    []passwordHash
	key                          []byte
	title, image, language, port string
	ttl                          time.Duration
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
	u.Path = ""
	return u, nil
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
	mac.Write([]byte(c.public.String()))
	c.key = mac.Sum(nil)
	c.ttl, err = time.ParseDuration(env("SESSION_TTL", "720h"))
	if err != nil || c.ttl < time.Second {
		return c, fmt.Errorf("invalid SESSION_TTL")
	}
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
func (c config) valid(r *http.Request) bool {
	cookie, err := r.Cookie(c.cookieName())
	if err != nil {
		return false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 {
		return false
	}
	expiry, err := strconv.ParseInt(parts[0], 10, 64)
	return err == nil && expiry > time.Now().Unix() && hmac.Equal([]byte(parts[2]), []byte(c.signature(parts[0]+"."+parts[1])))
}
func (c config) issue(w http.ResponseWriter) error {
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	expiry := time.Now().Add(c.ttl)
	payload := strconv.FormatInt(expiry.Unix(), 10) + "." + base64.RawURLEncoding.EncodeToString(nonce)
	http.SetCookie(w, &http.Cookie{Name: c.cookieName(), Value: payload + "." + c.signature(payload), Path: "/", Expires: expiry, MaxAge: int(c.ttl.Seconds()), HttpOnly: true, Secure: c.public.Scheme == "https", SameSite: http.SameSiteLaxMode})
	return nil
}
func safeNext(s string) string {
	u, e := url.ParseRequestURI(s)
	if e != nil || u.IsAbs() || !strings.HasPrefix(s, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n\t") || strings.HasPrefix(u.Path, prefix) {
		return "/"
	}
	return s
}
func reservedCookie(name string) bool { return name == "pwbouncer" || name == "__Host-pwbouncer" }

type limiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (l *limiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.tokens = min(10, l.tokens+now.Sub(l.last).Seconds()/6)
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
func handler(c config) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(c.upstream)
		p.SetXForwarded()
		p.Out.Header.Set("X-Forwarded-Host", c.public.Host)
		p.Out.Header.Set("X-Forwarded-Proto", c.public.Scheme)
		p.Out.Header.Del("Cookie")
		for _, cookie := range p.In.Cookies() {
			if !reservedCookie(cookie.Name) {
				p.Out.AddCookie(cookie)
			}
		}
	}, ModifyResponse: func(r *http.Response) error {
		cookies := r.Header.Values("Set-Cookie")
		r.Header.Del("Set-Cookie")
		for _, raw := range cookies {
			name, _, _ := strings.Cut(raw, "=")
			if !reservedCookie(strings.TrimSpace(name)) {
				r.Header.Add("Set-Cookie", raw)
			}
		}
		if loc, e := url.Parse(r.Header.Get("Location")); e == nil && strings.EqualFold(loc.Host, c.upstream.Host) {
			loc.Host = c.public.Host
			loc.Scheme = c.public.Scheme
			r.Header.Set("Location", loc.String())
		}
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) { http.Error(w, "Upstream unavailable", 502) }}
	limit := limiter{tokens: 10, last: time.Now()}
	render := func(w http.ResponseWriter, r *http.Request, next, problem string, status int) {
		lang := c.language
		if lang == "auto" {
			lang = "en"
			if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "de") {
				lang = "de"
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src https: data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(status)
		_ = page.Execute(w, struct {
			Title, Lang, Next, Problem string
			Image                      template.URL
		}{c.title, lang, next, problem, template.URL(c.image)})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.IsAbs() || strings.HasPrefix(r.URL.Path, "//") {
			http.Error(w, "Invalid request", 400)
			return
		}
		if r.URL.Path == prefix+"healthz" && r.Method == "GET" {
			w.Write([]byte("ok"))
			return
		}
		if r.URL.Path == prefix+"login" && r.Method == "POST" {
			if r.Header.Get("Origin") != c.public.String() {
				http.Error(w, "Invalid origin", 403)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 16384)
			if r.ParseForm() != nil {
				http.Error(w, "Invalid form", 400)
				return
			}
			next := safeNext(r.PostForm.Get("next"))
			if !limit.allow() {
				w.Header().Set("Retry-After", "6")
				render(w, r, next, "rate", 429)
				return
			}
			if !verifyPasswords(r.PostForm.Get("password"), c.passwords) {
				render(w, r, next, "password", 401)
				return
			}
			if c.issue(w) != nil {
				http.Error(w, "Session unavailable", 500)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		if strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		if c.valid(r) {
			proxy.ServeHTTP(w, r)
			return
		}
		if r.Method == "GET" || r.Method == "HEAD" {
			render(w, r, safeNext(r.URL.RequestURI()), "", 401)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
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
