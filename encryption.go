// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

// Package encryptable is a pure-Go port of the PHP package
// erikwang2013/encryptable: query-friendly encryption of sensitive values.
//
// It provides two crypto paths that are byte-for-byte compatible with the PHP
// implementation's payload formats:
//
//   - PHPEncrypter: application-level payloads (random IV, AES-GCM/CBC/ECB,
//     HMAC-SHA256, serialization envelope) with a primary key plus previous-key
//     decryption ring for zero-downtime key rotation.
//   - DBEncrypter: deterministic AES-ECB ciphertext (HMAC-SHA256 prefix) for
//     equality lookups, and MySQL / PostgreSQL SQL decrypt fragments.
//
// Both paths share the same key and cipher config. Configure sets the
// package-level config used by PHP() and DB(); without it they read
// ENCRYPTION_KEY, ENCRYPTION_CIPHER, ENCRYPTION_PREVIOUS_KEYS and
// ENCRYPTION_DB_DRIVER from the environment.
package encryptable

import "sync"

var (
	fallbackMu  sync.RWMutex
	fallbackCfg *Config
)

// Configure sets the package-level config used by PHP() and DB().
// Passing a zero Config disables environment fallback (and yields ErrMissingKey on use).
func Configure(cfg Config) {
	cfg = cloneConfig(cfg)
	fallbackMu.Lock()
	fallbackCfg = &cfg
	fallbackMu.Unlock()
}

func currentConfig() Config {
	fallbackMu.RLock()
	cfg := fallbackCfg
	fallbackMu.RUnlock()
	if cfg == nil {
		return ConfigFromEnv()
	}
	return cloneConfig(*cfg)
}

// PHP returns an application-level encrypter built from the configured config
// or, when Configure was never called, from the environment.
func PHP() *PHPEncrypter {
	return NewPHPEncrypter(currentConfig())
}

// DB returns a deterministic database encrypter built from the configured
// config or, when Configure was never called, from the environment.
func DB() *DBEncrypter {
	return NewDBEncrypter(currentConfig())
}

// IsEncrypted reports whether value looks like an application-level ciphertext.
func IsEncrypted(value any) bool {
	return PHP().IsEncrypted(value)
}
