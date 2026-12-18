package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// secretBox encrypts small secrets at rest (TOTP seeds) with AES-256-GCM. The key lives
// in secret_key_file, generated on first start; losing it means users re-enrol TOTP.
type secretBox struct {
	aead cipher.AEAD
	key  []byte
}

func loadSecretBox(path string) (*secretBox, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		rand.Read(key)
		raw = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		_, werr := f.Write(raw)
		if err := errors.Join(werr, f.Close()); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("secret_key_file must hold 32 base64-encoded bytes")
	}
	block, _ := aes.NewCipher(key)
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &secretBox{aead: aead, key: key}, nil
}

// subkey derives a key for another purpose from the secret key, so the secret key itself
// is only ever used to encrypt.
func (b *secretBox) subkey(purpose string) []byte {
	m := hmac.New(sha256.New, b.key)
	m.Write([]byte("gatehouse/" + purpose))
	return m.Sum(nil)
}

// seal binds the ciphertext to context (the user ID), so rows can't be swapped.
func (b *secretBox) seal(plain []byte, context string) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	rand.Read(nonce)
	return b.aead.Seal(nonce, nonce, plain, []byte(context))
}

func (b *secretBox) open(sealed []byte, context string) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("short ciphertext")
	}
	return b.aead.Open(nil, sealed[:n], sealed[n:], []byte(context))
}
