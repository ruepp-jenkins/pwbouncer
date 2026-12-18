package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T, upstream, public, password string) config {
	t.Helper()
	hash, err := generatePasswordHash(password)
	if err != nil {
		t.Fatal(err)
	}
	hashes, err := json.Marshal([]string{hash})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWORD_HASHES", string(hashes))
	t.Setenv("PASSWORDS", "")
	t.Setenv("UPSTREAM_URL", upstream)
	t.Setenv("PUBLIC_URL", public)
	t.Setenv("SESSION_SECRET", strings.Repeat("s", 32))
	t.Setenv("SESSION_TTL", "720h")
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("UPSTREAM_HEADER_TIMEOUT", "30s")
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testSession(t *testing.T, c config) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if err := c.issue(w); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0]
}

func loginRequest(origin, password, next string) *http.Request {
	form := url.Values{"password": {password}, "next": {next}}
	r := httptest.NewRequest(http.MethodPost, prefix+"login", strings.NewReader(form.Encode()))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestProtectedResponseAndForwarding(t *testing.T) {
	requests := make(chan http.Header, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Clone()
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("CDN-Cache-Control", "public, max-age=3600")
		w.Header().Set("Surrogate-Control", "max-age=3600")
		w.Header().Set("Expires", "Wed, 01 Jan 2030 00:00:00 GMT")
		w.Header().Add("Set-Cookie", "__Host-pwbouncer=fake; Path=/; Secure")
		w.Header().Add("Set-Cookie", "__Host-pwbouncer-language=de; Path=/; Secure")
		w.Header().Add("Set-Cookie", "app=ok; Path=/")
		fmt.Fprint(w, "private")
	}))
	defer backend.Close()
	c := testConfig(t, backend.URL, "https://example.test", "secret")
	h := handler(c)
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	r.RemoteAddr = "203.0.113.7:1234"
	r.AddCookie(testSession(t, c))
	r.AddCookie(&http.Cookie{Name: c.languageCookieName(), Value: "de"})
	r.AddCookie(&http.Cookie{Name: "app", Value: "ok"})
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL", "Forwarded", "CF-Connecting-IP", "X-Forwarded-Prefix"} {
		r.Header.Set(name, "attacker")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "private" || w.Header().Get("Cache-Control") != protectedCacheControl {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	for _, name := range []string{"Expires", "CDN-Cache-Control", "Surrogate-Control"} {
		if w.Header().Get(name) != "" {
			t.Errorf("cache override %s passed through", name)
		}
	}
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != "app" {
		t.Fatal("upstream cookie filtering failed")
	}
	received := <-requests
	for name, want := range map[string]string{
		"X-Forwarded-For": "203.0.113.7", "X-Real-IP": "203.0.113.7", "X-Forwarded-Host": "example.test", "X-Forwarded-Proto": "https", "X-Forwarded-Port": "443", "Cookie": "app=ok",
		"X-Original-URL": "", "X-Rewrite-URL": "", "Forwarded": "", "CF-Connecting-IP": "", "X-Forwarded-Prefix": "",
	} {
		if received.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, received.Get(name), want)
		}
	}
}

func TestTrustedProxyAndRateLimit(t *testing.T) {
	trusted, err := parseTrustedProxies("10.0.0.0/24, 2001:db8:1::1")
	if err != nil {
		t.Fatal(err)
	}
	c := config{trustedProxies: trusted}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.2:1234"
	r.Header.Add("X-Forwarded-For", "192.0.2.99, 203.0.113.7")
	r.Header.Add("X-Forwarded-For", "10.0.0.3")
	if got := c.clientIP(r).String(); got != "203.0.113.7" {
		t.Fatal(got)
	}
	r.RemoteAddr = "203.0.113.8:1234"
	if got := c.clientIP(r).String(); got != "203.0.113.8" {
		t.Fatal("untrusted proxy accepted", got)
	}
	r.RemoteAddr = "10.0.0.2:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.7, invalid")
	if got := c.clientIP(r).String(); got != "10.0.0.2" {
		t.Fatal("malformed chain accepted", got)
	}
	for _, invalid := range []string{"0.0.0.0/0", "::/0", "bad", "10.0.0.0/40"} {
		if _, err := parseTrustedProxies(invalid); err == nil {
			t.Errorf("invalid trusted proxy accepted: %s", invalid)
		}
	}

	limit := loginLimiter{clients: make(map[netip.Addr]tokenBucket)}
	now := time.Now()
	first := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < clientBurst; i++ {
		if !limit.allow(first, now) {
			t.Fatal("initial client burst denied")
		}
	}
	for i := 0; i < globalBurst; i++ {
		if limit.allow(first, now) {
			t.Fatal("client limit bypassed")
		}
	}
	if !limit.allow(netip.MustParseAddr("203.0.113.8"), now) {
		t.Fatal("one client blocked another")
	}
	if !limit.allow(first, now.Add(clientRefill)) {
		t.Fatal("client bucket did not refill")
	}
	for i := 0; i < clientBurst; i++ {
		if !limit.allow(netip.MustParseAddr("2001:db8:2::1"), now.Add(clientRefill)) {
			t.Fatal("IPv6 initial burst denied")
		}
	}
	if limit.allow(netip.MustParseAddr("2001:db8:2::2"), now.Add(clientRefill)) {
		t.Fatal("IPv6 subnet bypassed client limit")
	}
	for i := 0; i < globalBurst; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
		limit.allow(ip, now.Add(clientRefill))
	}
	if limit.allow(netip.MustParseAddr("203.0.113.9"), now.Add(clientRefill)) {
		t.Fatal("global limit bypassed")
	}
}

func TestLoginLongPasswordAndExactRedirect(t *testing.T) {
	password := strings.Repeat("+", maxPasswordBytes)
	c := testConfig(t, "http://127.0.0.1:12345", "https://EXAMPLE.test:443", password)
	if c.public.String() != "https://example.test" {
		t.Fatal(c.public)
	}
	h := handler(c)
	next := "/files/a//b%2Fc?x=1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, loginRequest("https://example.test", password, next))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != next {
		t.Fatal(w.Code, w.Header())
	}
	for _, unsafe := range []string{"/../_pwbouncer/logout", "/%2e%2e/_pwbouncer/login", "/%2fother.test", "/\\other.test"} {
		if safeNext(unsafe) != "/" {
			t.Errorf("unsafe redirect %q", unsafe)
		}
	}
}

func TestSessionTTLChangeAndLogout(t *testing.T) {
	c := testConfig(t, "http://127.0.0.1:12345", "https://example.test", "secret")
	cookie := testSession(t, c)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(cookie)
	reloaded, err := load()
	if err != nil || reloaded.sessionExpiry(r).IsZero() {
		t.Fatal("session did not survive unchanged configuration", err)
	}
	t.Setenv("SESSION_TTL", "1h")
	shorter, err := load()
	if err != nil || !shorter.sessionExpiry(r).IsZero() {
		t.Fatal("old session survived changed TTL", err)
	}
	h := handler(c)
	request := func(method, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, prefix+"logout", nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request(http.MethodGet, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/_pwbouncer/logout"`) || len(w.Result().Cookies()) != 0 {
		t.Fatal("logout confirmation failed", w.Code, w.Body.String())
	}
	if w := request(http.MethodPost, "https://evil.test"); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatal("cross-origin logout accepted")
	}
	w := request(http.MethodPost, c.public.String())
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || len(cookies) != 1 || cookies[0].MaxAge != -1 || cookies[0].Name != cookie.Name || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("logout did not remove cookie", w.Code, w.Header())
	}
}

type timeoutReader struct{}

func (timeoutReader) Read([]byte) (int, error) { return 0, &net.DNSError{IsTimeout: true} }
func (timeoutReader) Close() error             { return nil }

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadline, writeDeadline time.Time
}

func (w *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.readDeadline = deadline
	return nil
}
func (w *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.writeDeadline = deadline
	return nil
}

func TestLoginBodyTimeout(t *testing.T) {
	c := testConfig(t, "http://127.0.0.1:12345", "https://example.test", "secret")
	r := loginRequest(c.public.String(), "secret", "/")
	r.Body = timeoutReader{}
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	handler(c).ServeHTTP(w, r)
	if w.Code != http.StatusRequestTimeout || w.readDeadline.Before(started.Add(loginReadTimeout)) || w.readDeadline.After(time.Now().Add(loginReadTimeout)) || w.writeDeadline.IsZero() {
		t.Fatal(w.Code, w.readDeadline, w.writeDeadline)
	}
}

func TestStreamingExpires(t *testing.T) {
	cancelled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: before\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(cancelled)
		case <-time.After(5 * time.Second):
			fmt.Fprint(w, "data: after\n\n")
		}
	}))
	defer backend.Close()
	c := testConfig(t, backend.URL, "https://example.test", "secret")
	c.ttl = 3 * time.Second
	proxy := httptest.NewServer(handler(c))
	defer proxy.Close()
	r, err := http.NewRequest(http.MethodGet, proxy.URL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(testSession(t, c))
	client := &http.Client{Timeout: 6 * time.Second}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	if string(data) != "data: before\n\n" {
		t.Fatalf("unexpected stream: %q", data)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("upstream stream was not cancelled at session expiry")
	}
}

func TestUpgradeExpires(t *testing.T) {
	closed := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nbefore")
		if err := rw.Flush(); err != nil {
			return
		}
		_, err = rw.ReadByte()
		if err == io.EOF {
			close(closed)
		}
	}))
	defer backend.Close()
	c := testConfig(t, backend.URL, "https://example.test", "secret")
	c.ttl = 3 * time.Second
	proxy := httptest.NewServer(handler(c))
	defer proxy.Close()
	conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	cookie := testSession(t, c)
	fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: %s=%s\r\n\r\n", cookie.Name, cookie.Value)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal("upgrade failed", err, response)
	}
	data := make([]byte, len("before"))
	if _, err := io.ReadFull(reader, data); err != nil || string(data) != "before" {
		t.Fatal("upgrade data failed", err, string(data))
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatal("upgraded connection did not close at expiry", err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("upgraded upstream connection did not close")
	}
}

func TestLoginLimitSeparatesTrustedClients(t *testing.T) {
	c := testConfig(t, "http://127.0.0.1:12345", "https://example.test", "secret")
	c.trustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}
	h := handler(c)
	login := func(password, forwarded string) int {
		r := loginRequest(c.public.String(), password, "/")
		r.RemoteAddr = "10.0.0.2:1111"
		r.Header.Set("X-Forwarded-For", forwarded)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < clientBurst; i++ {
		if got := login("", "203.0.113.1"); got != http.StatusUnauthorized {
			t.Fatal("empty password", got)
		}
	}
	for i := 0; i < clientBurst; i++ {
		if got := login("wrong", fmt.Sprintf("192.0.2.%d, 203.0.113.1", i)); got != http.StatusUnauthorized {
			t.Fatal("initial password attempt", got)
		}
	}
	if got := login("secret", "192.0.2.99, 203.0.113.1"); got != http.StatusTooManyRequests {
		t.Fatal("spoofed client IP bypassed limit", got)
	}
	if got := login("secret", "203.0.113.2"); got != http.StatusSeeOther {
		t.Fatal("another trusted client was blocked", got)
	}
}

func TestAuthenticatedUploadAndUpstreamTimeout(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-r.Context().Done()
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, "upload failed", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, n)
	}))
	defer backend.Close()
	c := testConfig(t, backend.URL, "https://example.test", "secret")
	c.upstreamHeaderTimeout = 100 * time.Millisecond
	h := handler(c)
	cookie := testSession(t, c)
	uploadSize := 2 * maxLoginBodyBytes
	r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(strings.Repeat("a", uploadSize)))
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != fmt.Sprint(uploadSize) {
		t.Fatal("authenticated upload was limited", w.Code, w.Body.String())
	}
	r = httptest.NewRequest(http.MethodGet, "/slow", nil)
	r.AddCookie(cookie)
	r.AddCookie(&http.Cookie{Name: c.languageCookieName(), Value: "de"})
	r.Header.Set("Accept-Language", "en")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway || w.Header().Get("Cache-Control") != protectedCacheControl || w.Header().Get("Content-Language") != "de" || !strings.Contains(w.Body.String(), "Zieldienst nicht erreichbar") {
		t.Fatal("upstream timeout failed", w.Code, w.Header())
	}
}
