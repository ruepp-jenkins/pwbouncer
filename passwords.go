package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

const passwordIterations = 600000
const passwordHashPrefix = "pbkdf2-sha256:600000:"
const maxPasswordBytes = 16384

type passwordHash struct {
	salt, digest []byte
}

func parsePasswordHash(value string) (passwordHash, error) {
	var p passwordHash
	if !strings.HasPrefix(value, passwordHashPrefix) {
		return p, fmt.Errorf("expected a PBKDF2-SHA256 password hash with 600000 iterations")
	}
	salt, digest, ok := strings.Cut(strings.TrimPrefix(value, passwordHashPrefix), ":")
	if !ok {
		return p, fmt.Errorf("invalid password hash format")
	}
	var err error
	p.salt, err = base64.RawURLEncoding.Strict().DecodeString(salt)
	if err != nil || len(p.salt) != 16 {
		return p, fmt.Errorf("invalid password hash salt")
	}
	p.digest, err = base64.RawURLEncoding.Strict().DecodeString(digest)
	if err != nil || len(p.digest) != sha256.Size {
		return p, fmt.Errorf("invalid password hash digest")
	}
	return p, nil
}

func generatePasswordHash(password string) (string, error) {
	if len(password) == 0 || len(password) > maxPasswordBytes {
		return "", fmt.Errorf("password must contain 1 to %d bytes", maxPasswordBytes)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	digest, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, sha256.Size)
	if err != nil {
		return "", err
	}
	return passwordHashPrefix + base64.RawURLEncoding.EncodeToString(salt) + ":" + base64.RawURLEncoding.EncodeToString(digest), nil
}

func verifyPasswords(password string, hashes []passwordHash) bool {
	if len(password) == 0 || len(password) > maxPasswordBytes {
		return false
	}
	matched := 0
	for _, p := range hashes {
		digest, err := pbkdf2.Key(sha256.New, password, p.salt, passwordIterations, sha256.Size)
		if err != nil {
			return false
		}
		matched |= subtle.ConstantTimeCompare(digest, p.digest)
	}
	return matched == 1
}

func hashPasswordFromStdin(input io.Reader, output io.Writer) error {
	password, err := io.ReadAll(io.LimitReader(input, maxPasswordBytes+1))
	if err != nil {
		return err
	}
	hash, err := generatePasswordHash(string(password))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, hash)
	return err
}

// collectPasswordHashes returns a complete JSON-ready list. An empty password
// finishes the interactive session without adding an entry.
func collectPasswordHashes(readPassword func(string) (string, error)) ([]string, error) {
	hashes := make([]string, 0)
	for {
		password, err := readPassword(fmt.Sprintf("Password %d (empty to finish): ", len(hashes)+1))
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("password input cancelled")
		}
		if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
			return nil, err
		}
		if password == "" {
			return hashes, nil
		}
		// The terminal line editor caps input at 4096 runes. Reject a full
		// buffer to avoid hashing a potentially truncated password.
		if utf8.RuneCountInString(password) >= 4096 {
			return nil, fmt.Errorf("password is too long for interactive input")
		}
		hash, err := generatePasswordHash(password)
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
}

func readInteractivePasswordHashes(input *os.File, prompt io.Writer) ([]string, error) {
	fd := int(input.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	defer term.Restore(fd, state)
	terminal := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{input, prompt}, "")
	return collectPasswordHashes(terminal.ReadPassword)
}

func hashPasswordCommand(input *os.File, output, prompt io.Writer) error {
	if !term.IsTerminal(int(input.Fd())) {
		return hashPasswordFromStdin(input, output)
	}
	hashes, err := readInteractivePasswordHashes(input, prompt)
	if err != nil {
		return err
	}
	// The terminal has been restored before writing the paste-ready JSON.
	return json.NewEncoder(output).Encode(hashes)
}
