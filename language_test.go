package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBrowserLanguage(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{"de-DE,de;q=0.9,en;q=0.8", "de"},
		{"de-CH", "de"},
		{"en-GB,de;q=0.8", "en"},
		{"de;q=0.2,en-US;q=0.9", "en"},
		{"en;q=0.2,DE;q=0.9", "de"},
		{"fr-FR,fr;q=0.9,de;q=0.7", "de"},
		{"fr-FR,es;q=0.9", "en"},
		{"de;q=0,fr", "en"},
		{"de;q=bogus,fr", "en"},
		{"de;q=2,en;q=0.5", "en"},
		{"delta", "en"},
		{"*", "en"},
		{"", "en"},
	} {
		if got := browserLanguage(tc.header); got != tc.want {
			t.Errorf("browserLanguage(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestLanguageSwitch(t *testing.T) {
	c := testConfig(t, "http://127.0.0.1:12345", "https://example.test", "secret")
	c.language = "auto"
	c.title = ""
	h := handler(c)
	get := func(path, accept string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Accept-Language", accept)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	assertPage := func(w *httptest.ResponseRecorder, status int, language, content string) {
		t.Helper()
		if w.Code != status || w.Header().Get("Content-Language") != language || w.Header().Get("Referrer-Policy") != "same-origin" || !strings.Contains(w.Body.String(), `lang="`+language+`"`) || !strings.Contains(w.Body.String(), content) {
			t.Fatalf("expected %d in %s with %q; got %d %v", status, language, content, w.Code, w.Header())
		}
	}
	const next = "/files/a//b?x=1"
	assertPage(get(next, "de-DE", nil), 401, "de", "Geschützter Bereich")
	assertPage(get(next, "fr-FR", nil), 401, "en", "Protected area")
	assertPage(get(next, "en", &http.Cookie{Name: c.languageCookieName(), Value: "invalid"}), 401, "en", "Protected area")

	switchLanguage := func(origin, language, target string) *httptest.ResponseRecorder {
		form := url.Values{"language": {language}, "next": {target}}
		r := httptest.NewRequest(http.MethodPost, prefix+"language", strings.NewReader(form.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := switchLanguage(c.public.String(), "en", next)
	cookies := w.Result().Cookies()
	if w.Code != 303 || w.Header().Get("Location") != next || len(cookies) != 1 || cookies[0].Name != c.languageCookieName() || cookies[0].Value != "en" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].MaxAge <= 0 {
		t.Fatal("language change failed", w.Code, w.Header())
	}
	cookie := cookies[0]
	assertPage(get(next, "de-DE", cookie), 401, "en", "Enter the password to continue.")

	r := loginRequest(c.public.String(), "wrong", next)
	r.Header.Set("Accept-Language", "de")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertPage(w, 401, "en", "The password is incorrect.")
	if !strings.Contains(w.Body.String(), `name="next" value="/files/a//b?x=1"`) {
		t.Fatal("login lost original path")
	}
	assertPage(get(prefix+"logout", "de", cookie), 200, "en", "Do you want to sign out?")
	w = switchLanguage(c.public.String(), "de", prefix+"logout")
	if w.Code != 303 || w.Header().Get("Location") != prefix+"logout" {
		t.Fatal("switching language left logout page", w.Code, w.Header())
	}
	assertPage(get(prefix+"logout", "en", w.Result().Cookies()[0]), 200, "de", "Möchtest du dich abmelden?")

	if w = switchLanguage(c.public.String(), "fr", next); w.Code != 400 || len(w.Result().Cookies()) != 0 {
		t.Fatal("unsupported language accepted")
	}
	if w = switchLanguage("https://evil.test", "en", next); w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatal("cross-origin language change accepted")
	}
	if w = switchLanguage(c.public.String(), "en", "//evil.test"); w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Fatal("unsafe redirect accepted")
	}
}

func TestConfiguredLanguageAndTitle(t *testing.T) {
	c := testConfig(t, "http://127.0.0.1:12345", "http://example.test", "secret")
	c.language = "de"
	c.title = "My service"
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Accept-Language", "en")
	if c.text(r).Code != "de" {
		t.Fatal("configured language ignored")
	}
	r.AddCookie(&http.Cookie{Name: c.languageCookieName(), Value: "en"})
	w := httptest.NewRecorder()
	handler(c).ServeHTTP(w, r)
	if w.Header().Get("Content-Language") != "en" || !strings.Contains(w.Body.String(), "<h1>My service</h1>") {
		t.Fatal("visitor preference or custom title lost", w.Header())
	}
	w = httptest.NewRecorder()
	c.setLanguageCookie(w, "de")
	if cookie := w.Result().Cookies()[0]; cookie.Name != "pwbouncer-language" || cookie.Secure {
		t.Fatal("local HTTP language cookie invalid")
	}
}
