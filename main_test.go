package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestGate(t *testing.T) {
	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.RequestURI() != "/private?q=1" || r.Header.Get("X-Forwarded-Host") != "example.test" || r.Header.Get("Cookie") != "app=ok" {
			t.Errorf("unexpected upstream request: %s %v", r.URL, r.Header)
		}
		w.Write([]byte("private"))
	}))
	defer upstream.Close()
	t.Setenv("UPSTREAM_URL", upstream.URL)
	t.Setenv("PUBLIC_URL", "https://example.test")
	t.Setenv("PASSWORDS", "")
	var hashes []string
	for _, password := range []string{"first", "second"} {
		hash, err := generatePasswordHash(password)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, hash)
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWORD_HASHES", string(encoded))
	t.Setenv("SESSION_SECRET", strings.Repeat("x", 32))
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	h := handler(c)
	request := func(method, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
			r.AddCookie(&http.Cookie{Name: "app", Value: "ok"})
		}
		r.Header.Set("X-Forwarded-Host", "evil.test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/private?q=1", nil); w.Code != 401 || hits != 0 {
		t.Fatal("unauthenticated access")
	}
	for _, password := range []string{"wrong", "first", "second"} {
		form := url.Values{"password": {password}, "next": {"/private?q=1"}}
		r := httptest.NewRequest("POST", prefix+"login", strings.NewReader(form.Encode()))
		r.Header.Set("Origin", c.public.String())
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if password == "wrong" {
			if w.Code != 401 {
				t.Fatal(w.Code)
			}
			continue
		}
		if w.Code != 303 || w.Header().Get("Location") != "/private?q=1" {
			t.Fatal(w.Code, w.Header())
		}
		cookie := w.Result().Cookies()[0]
		if !cookie.Secure || !cookie.HttpOnly {
			t.Fatal("unsafe cookie")
		}
		if got := request("GET", "/private?q=1", cookie); got.Code != 200 || got.Body.String() != "private" {
			t.Fatal(got.Code, got.Body.String())
		}
		cookie.Value += "x"
		if got := request("GET", "/private?q=1", cookie); got.Code != 401 {
			t.Fatal("tampered session accepted")
		}
	}
	if w := request("GET", "http://evil.test/private", nil); w.Code != 400 {
		t.Fatal("absolute target accepted")
	}
	expired := c
	expired.ttl = -time.Hour
	w := httptest.NewRecorder()
	if err := expired.issue(w); err != nil {
		t.Fatal(err)
	}
	if got := request("GET", "/private?q=1", w.Result().Cookies()[0]); got.Code != 401 {
		t.Fatal("expired session accepted")
	}
}
func TestSafeNext(t *testing.T) {
	for _, s := range []string{"//evil.test", "https://evil.test", "/%2fexample.test", "/\\evil.test", "/_pwbouncer/login"} {
		if safeNext(s) != "/" {
			t.Errorf("unsafe redirect %q", s)
		}
	}
}

func TestPasswordHashes(t *testing.T) {
	password := "a secret : $ with spaces"
	first, err := generatePasswordHash(password)
	if err != nil {
		t.Fatal(err)
	}
	second, err := generatePasswordHash(password)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("hashes use the same salt")
	}
	parsed, err := parsePasswordHash(first)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPasswords(password, []passwordHash{parsed}) || verifyPasswords("wrong", []passwordHash{parsed}) {
		t.Fatal("password verification failed")
	}
	for _, invalid := range []string{"plaintext", "pbkdf2-sha256:600000:a:b", strings.Replace(first, ":600000:", ":1:", 1)} {
		if _, err := parsePasswordHash(invalid); err == nil {
			t.Fatal("invalid hash accepted")
		}
	}
	var output strings.Builder
	if err := hashPasswordFromStdin(strings.NewReader(password), &output); err != nil {
		t.Fatal(err)
	}
	parsed, err = parsePasswordHash(strings.TrimSpace(output.String()))
	if err != nil || !verifyPasswords(password, []passwordHash{parsed}) {
		t.Fatal("generated CLI hash invalid")
	}
}

func TestCollectPasswordHashes(t *testing.T) {
	passwords := []string{"family secret", "friend:$ secret with spaces", ""}
	index := 0
	hashes, err := collectPasswordHashes(func(prompt string) (string, error) {
		if !strings.Contains(prompt, "empty to finish") || index >= len(passwords) {
			t.Fatalf("unexpected prompt: %q", prompt)
		}
		password := passwords[index]
		index++
		return password, nil
	})
	if err != nil || len(hashes) != 2 || index != len(passwords) {
		t.Fatalf("expected two hashes after three prompts, got %d: %v", len(hashes), err)
	}
	for i, hash := range hashes {
		parsed, err := parsePasswordHash(hash)
		if err != nil || !verifyPasswords(passwords[i], []passwordHash{parsed}) {
			t.Fatalf("hash %d does not match the entered password: %v", i, err)
		}
	}
	empty, err := collectPasswordHashes(func(string) (string, error) { return "", nil })
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty input must produce an empty JSON array: %v", err)
	}
}
