// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
)

const dirtyBitKey = "crypt:"

var allowedCiphers = map[string]bool{
	"aes-256-gcm": true,
	"aes-256-cbc": true,
	"aes-128-gcm": true,
	"aes-128-cbc": true,
	"aes-256-ecb": true,
	"aes-128-ecb": true,
}

type keyEntry struct {
	key     []byte
	hmacKey []byte
}

type resolvedConfig struct {
	cipher string
	ring   []keyEntry
}

// baseEncrypter resolves and caches cipher, primary key and decryption key ring.
type baseEncrypter struct {
	cfg  Config
	once sync.Once
	res  resolvedConfig
	err  error
}

func (b *baseEncrypter) resolve() (resolvedConfig, error) {
	b.once.Do(func() { b.res, b.err = resolveConfig(b.cfg) })
	return b.res, b.err
}

// Cipher returns the normalized (lowercase, whitelisted) cipher in use,
// or "" when the configuration is invalid.
func (b *baseEncrypter) Cipher() string {
	res, err := b.resolve()
	if err != nil {
		return ""
	}
	return res.cipher
}

func resolveConfig(cfg Config) (resolvedConfig, error) {
	cipherName := strings.ToLower(cfg.Cipher)
	if cipherName == "" {
		cipherName = DefaultCipher
	}
	if !allowedCiphers[cipherName] {
		return resolvedConfig{}, fmt.Errorf("%w: unsupported encryption cipher [%s]", ErrMissingCipher, cipherName)
	}

	if cfg.Key == "" {
		return resolvedConfig{}, ErrMissingKey
	}
	key, err := normalizeKey(cfg.Key)
	if err != nil {
		return resolvedConfig{}, err
	}
	expected := expectedKeyLength(cipherName)
	if len(key) != expected {
		return resolvedConfig{}, fmt.Errorf(
			"%w: the encryption key must be %d bytes for cipher [%s]", ErrMissingKey, expected, cipherName)
	}

	ring := []keyEntry{makeKeyEntry(key)}
	for _, raw := range cfg.PreviousKeys {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prev, err := normalizeKey(raw)
		if err != nil {
			return resolvedConfig{}, err
		}
		if len(prev) == 0 || bytes.Equal(prev, key) {
			continue
		}
		if len(prev) != expected {
			return resolvedConfig{}, fmt.Errorf(
				"%w: the previous encryption key must be %d bytes for cipher [%s]", ErrMissingKey, expected, cipherName)
		}
		if containsKey(ring, prev) {
			continue
		}
		ring = append(ring, makeKeyEntry(prev))
	}

	return resolvedConfig{cipher: cipherName, ring: ring}, nil
}

func normalizeKey(key string) ([]byte, error) {
	if !strings.HasPrefix(key, "base64:") {
		return []byte(key), nil
	}
	decoded, err := base64DecodeStrict(key[7:])
	if err != nil {
		return nil, fmt.Errorf("%w: the encryption key is not valid base64", ErrMissingKey)
	}
	return []byte(decoded), nil
}

func expectedKeyLength(cipherName string) int {
	if strings.Contains(cipherName, "256") {
		return 32
	}
	return 16
}

func makeKeyEntry(key []byte) keyEntry {
	h := sha256.New()
	h.Write(key)
	h.Write([]byte(":hmac"))
	return keyEntry{key: key, hmacKey: h.Sum(nil)}
}

func containsKey(ring []keyEntry, key []byte) bool {
	for _, entry := range ring {
		if bytes.Equal(entry.key, key) {
			return true
		}
	}
	return false
}

// preparePlaintext mirrors PHP preparePlaintext(): serialize=true uses the
// envelope; serialize=false accepts scalars and Stringer values verbatim.
func preparePlaintext(value any, serialize bool) (string, error) {
	if serialize {
		return Serialize(value)
	}

	switch v := value.(type) {
	case string:
		return v, nil
	case bool:
		if v {
			return "1", nil
		}
		return "", nil
	case fmt.Stringer:
		return v.String(), nil
	}

	rv := reflect.ValueOf(value)
	if rv.IsValid() {
		switch rv.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			return strconv.FormatInt(rv.Int(), 10), nil
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return strconv.FormatUint(rv.Uint(), 10), nil
		case reflect.Float32, reflect.Float64:
			return formatScalarFloat(rv.Float()), nil
		}
	}

	return "", fmt.Errorf(
		"%w: values of type %T need the serialization envelope; pass serialize=true (arrays and objects cannot be encrypted with serialize=false)",
		ErrSerialization, value)
}
