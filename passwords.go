package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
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
