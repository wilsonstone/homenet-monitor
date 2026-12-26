package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const encPrefix = "enc:v1:"

// Box encrypts and decrypts sensitive configuration strings using AES-256-GCM.
type Box struct {
	key []byte
}

// NewBox creates a Box from a master passphrase/key, or loads/generates a persisted key file in dataDir.
func NewBox(envKey, dataDir string) (*Box, error) {
	if strings.TrimSpace(envKey) != "" {
		sum := sha256.Sum256([]byte(envKey))
		return &Box{key: sum[:]}, nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	keyFile := filepath.Join(dataDir, ".master.key")
	raw, err := os.ReadFile(keyFile)
	if err == nil && len(raw) >= 32 {
		sum := sha256.Sum256(raw)
		return &Box{key: sum[:]}, nil
	}
	gen := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, gen); err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(gen)
	if err := os.WriteFile(keyFile, []byte(encoded), 0o600); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(encoded))
	return &Box{key: sum[:]}, nil
}

// KeyBytes returns a copy of the 32-byte key (used internally for HMAC session signing).
func (b *Box) KeyBytes() []byte {
	cp := make([]byte, len(b.key))
	copy(cp, b.key)
	return cp
}

// Encrypt encrypts plaintext into "enc:v1:<base64>".
func (b *Box) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt decrypts "enc:v1:<base64>" back to plaintext. Plain values pass through unchanged.
func (b *Box) Decrypt(ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, encPrefix) {
		return ciphertext, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, encPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
