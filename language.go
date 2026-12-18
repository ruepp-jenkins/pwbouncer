package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

type interfaceText struct {
	Code, DefaultTitle                         string
	LoginPrompt, PasswordLabel, Show, Hide     string
	Continue, WrongPassword, RateLimit         string
	LogoutPrompt, Logout, LanguageLabel        string
	InvalidRequest, InvalidOrigin, InvalidForm string
	InvalidLanguage, MethodNotAllowed, Timeout string
	SessionUnavailable, AuthenticationRequired string
	NotFound, UpstreamUnavailable              string
}

var translations = map[string]interfaceText{
	"en": {
		Code: "en", DefaultTitle: "Protected area",
		LoginPrompt: "Enter the password to continue.", PasswordLabel: "Password", Show: "Show", Hide: "Hide",
		Continue: "Continue", WrongPassword: "The password is incorrect.", RateLimit: "Please wait a moment.",
		LogoutPrompt: "Do you want to sign out?", Logout: "Sign out", LanguageLabel: "Language",
		InvalidRequest: "Invalid request", InvalidOrigin: "Invalid origin", InvalidForm: "Invalid form",
		InvalidLanguage: "Language unavailable", MethodNotAllowed: "Method not allowed", Timeout: "Request timed out",
		SessionUnavailable: "Session unavailable", AuthenticationRequired: "Authentication required",
		NotFound: "Page not found", UpstreamUnavailable: "Upstream unavailable",
	},
	"de": {
		Code: "de", DefaultTitle: "Geschützter Bereich",
		LoginPrompt: "Gib das Passwort ein, um fortzufahren.", PasswordLabel: "Passwort", Show: "Anzeigen", Hide: "Verbergen",
		Continue: "Weiter", WrongPassword: "Das Passwort ist nicht korrekt.", RateLimit: "Bitte warte einen Moment.",
		LogoutPrompt: "Möchtest du dich abmelden?", Logout: "Abmelden", LanguageLabel: "Sprache",
		InvalidRequest: "Ungültige Anfrage", InvalidOrigin: "Ungültiger Ursprung", InvalidForm: "Ungültiges Formular",
		InvalidLanguage: "Sprache nicht verfügbar", MethodNotAllowed: "Methode nicht erlaubt", Timeout: "Zeitlimit für die Anfrage überschritten",
		SessionUnavailable: "Sitzung nicht verfügbar", AuthenticationRequired: "Anmeldung erforderlich",
		NotFound: "Seite nicht gefunden", UpstreamUnavailable: "Zieldienst nicht erreichbar",
	},
}

func browserLanguage(header string) string {
	best := "en"
	bestQuality := 0.0
	for _, preference := range strings.Split(header, ",") {
		tag, parameter, hasParameter := strings.Cut(strings.TrimSpace(preference), ";")
		language, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
		if _, supported := translations[language]; !supported {
			continue
		}
		quality := 1.0
		if hasParameter {
			name, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			var err error
			quality, err = strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil {
				continue
			}
		}
		if quality > bestQuality && quality <= 1 {
			best, bestQuality = language, quality
		}
	}
	return best
}

func (c config) languageCookieName() string { return c.cookieName() + "-language" }

type languageContextKey struct{}

func (c config) text(r *http.Request) interfaceText {
	if text, ok := r.Context().Value(languageContextKey{}).(interfaceText); ok {
		return text
	}
	if cookie, err := r.Cookie(c.languageCookieName()); err == nil {
		if text, supported := translations[cookie.Value]; supported {
			return text
		}
	}
	if text, supported := translations[c.language]; supported {
		return text
	}
	return translations[browserLanguage(strings.Join(r.Header.Values("Accept-Language"), ","))]
}

func (c config) setLanguageCookie(w http.ResponseWriter, language string) {
	const duration = 365 * 24 * time.Hour
	cookie := c.sessionCookie()
	cookie.Name = c.languageCookieName()
	cookie.Value = language
	cookie.MaxAge = int(duration.Seconds())
	cookie.Expires = time.Now().Add(duration)
	http.SetCookie(w, cookie)
}

func (t interfaceText) writeError(w http.ResponseWriter, message string, status int) {
	w.Header().Set("Content-Language", t.Code)
	http.Error(w, message, status)
}
