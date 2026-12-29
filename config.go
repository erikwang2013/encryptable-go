// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
)

// DefaultCipher is used when Config.Cipher is empty.
const DefaultCipher = "aes-256-gcm"

// Config holds the encryption settings shared by PHPEncrypter and DBEncrypter.
// Cipher defaults to DefaultCipher when empty.
type Config struct {
	Key          string
	Cipher       string
	PreviousKeys []string
	DBDriver     string
}

// ConfigFromEnv reads ENCRYPTION_KEY, ENCRYPTION_CIPHER, ENCRYPTION_PREVIOUS_KEYS
// and ENCRYPTION_DB_DRIVER.
func ConfigFromEnv() Config {
	cipher := os.Getenv("ENCRYPTION_CIPHER")
	if cipher == "" {
		cipher = DefaultCipher
	}

	return Config{
		Key:          os.Getenv("ENCRYPTION_KEY"),
		Cipher:       cipher,
		PreviousKeys: ParsePreviousKeys(os.Getenv("ENCRYPTION_PREVIOUS_KEYS")),
		DBDriver:     os.Getenv("ENCRYPTION_DB_DRIVER"),
	}
}

// ParsePreviousKeys turns a comma-separated list or JSON array string into keys.
func ParsePreviousKeys(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}

	if strings.HasPrefix(raw, "[") {
		var items []any
		if err := json.Unmarshal([]byte(raw), &items); err == nil {
			return normalizeKeys(items)
		}
	}

	parts := strings.Split(raw, ",")
	items := make([]any, len(parts))
	for i, p := range parts {
		items[i] = p
	}

	return normalizeKeys(items)
}

func normalizeKeys(items []any) []string {
	out := []string{}
	for _, item := range items {
		var s string
		switch v := item.(type) {
		case string:
			s = v
		case float64:
			s = strconv.FormatFloat(v, 'G', 14, 64)
		default:
			continue
		}
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}

	return out
}

func cloneConfig(cfg Config) Config {
	cfg.PreviousKeys = append([]string(nil), cfg.PreviousKeys...)
	return cfg
}
