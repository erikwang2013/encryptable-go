// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func configureForTest(t *testing.T, cfg Config) {
	t.Helper()
	Configure(cfg)
	t.Cleanup(func() {
		fallbackMu.Lock()
		fallbackCfg = nil
		fallbackMu.Unlock()
	})
}

func TestConfigureEnablesPHPRoundTrip(t *testing.T) {
	configureForTest(t, Config{Key: testKey32})

	payload, err := PHP().Encrypt("123-45-6789", true)
	if err != nil {
		t.Fatal(err)
	}
	if payload == "123-45-6789" {
		t.Fatal("value was not encrypted")
	}
	if !IsEncrypted(payload) {
		t.Fatal("IsEncrypted must detect the ciphertext")
	}
	got, err := PHP().Decrypt(payload, true, true)
	if err != nil || got != "123-45-6789" {
		t.Fatalf("decrypt = %v, %v", got, err)
	}
}

func TestConfigureWithoutKeyStillThrows(t *testing.T) {
	configureForTest(t, Config{})

	if _, err := PHP().Encrypt("x", true); !errors.Is(err, ErrMissingKey) {
		t.Fatalf("error = %v, want ErrMissingKey", err)
	}
}

func TestDBDefaultsToMySQLGrammar(t *testing.T) {
	configureForTest(t, Config{Key: testKey16, Cipher: "aes-128-ecb"})

	sql, err := DB().DecryptSQL("phone")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "CONVERT( SUBSTRING( AES_DECRYPT( FROM_BASE64(phone)") {
		t.Fatalf("mysql fragment = %s", sql)
	}
}

func TestDBUsesConfiguredDBDriverForPostgresGrammar(t *testing.T) {
	configureForTest(t, Config{Key: testKey16, Cipher: "aes-128-ecb", DBDriver: "pgsql"})

	sql, err := DB().DecryptSQL("phone")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "decode(phone, 'base64')") || !strings.Contains(sql, "'aes-ecb'") {
		t.Fatalf("postgres fragment = %s", sql)
	}
	if strings.Contains(sql, "FROM_BASE64") {
		t.Fatalf("postgres fragment must not use MySQL functions: %s", sql)
	}
}

func TestDBEnvDriverFallbackAndConfigPrecedence(t *testing.T) {
	t.Setenv("ENCRYPTION_DB_DRIVER", "pgsql")

	db := NewDBEncrypter(Config{Key: testKey16, Cipher: "aes-128-ecb"})
	sql, err := db.DecryptSQL("phone")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "decode(phone, 'base64')") {
		t.Fatalf("env driver not used: %s", sql)
	}

	override := NewDBEncrypter(Config{Key: testKey16, Cipher: "aes-128-ecb", DBDriver: "mysql"})
	sql, err = override.DecryptSQL("phone")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "FROM_BASE64(phone)") {
		t.Fatalf("config driver must win over env: %s", sql)
	}
}

func TestScalarsCanSkipSerialization(t *testing.T) {
	configureForTest(t, Config{Key: testKey32})

	payload, err := PHP().Encrypt(42, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PHP().Decrypt(payload, false, true)
	if err != nil || got != "42" {
		t.Fatalf("got %v, %v; want \"42\"", got, err)
	}
}

func TestArraysAreRejected(t *testing.T) {
	configureForTest(t, Config{Key: testKey32})

	if _, err := PHP().Encrypt([]string{"a"}, true); !errors.Is(err, ErrSerialization) {
		t.Fatalf("error = %v, want ErrSerialization", err)
	} else if !strings.Contains(err.Error(), "cannot be serialized") {
		t.Fatalf("message = %v", err)
	}
	if _, err := PHP().Encrypt([]string{"a"}, false); !errors.Is(err, ErrSerialization) {
		t.Fatalf("error = %v, want ErrSerialization", err)
	} else if !strings.Contains(err.Error(), "need the serialization envelope") {
		t.Fatalf("message = %v", err)
	}
}

func TestDBEncrypterAcceptsScalarsWithoutSerialization(t *testing.T) {
	configureForTest(t, Config{Key: testKey32, Cipher: "aes-256-ecb"})

	payload, err := DB().Encrypt(42, false)
	if err != nil {
		t.Fatal(err)
	}
	again, err := DB().Encrypt(payload, false)
	if err != nil || again != payload {
		t.Fatalf("re-encrypting ciphertext must be a no-op: %q, %v", again, err)
	}
	same, err := DB().Encrypt(42, false)
	if err != nil || same != payload {
		t.Fatalf("deterministic encrypt mismatch: %q, %v", same, err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "")
	t.Setenv("ENCRYPTION_CIPHER", "")
	t.Setenv("ENCRYPTION_PREVIOUS_KEYS", "")
	t.Setenv("ENCRYPTION_DB_DRIVER", "")

	cfg := ConfigFromEnv()
	if cfg.Key != "" || cfg.Cipher != DefaultCipher || len(cfg.PreviousKeys) != 0 || cfg.DBDriver != "" {
		t.Fatalf("empty env = %+v", cfg)
	}

	t.Setenv("ENCRYPTION_KEY", "env-key")
	t.Setenv("ENCRYPTION_CIPHER", "aes-128-ecb")
	t.Setenv("ENCRYPTION_PREVIOUS_KEYS", "a, b, c")
	t.Setenv("ENCRYPTION_DB_DRIVER", "pgsql")

	cfg = ConfigFromEnv()
	if cfg.Key != "env-key" || cfg.Cipher != "aes-128-ecb" || cfg.DBDriver != "pgsql" {
		t.Fatalf("env config = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.PreviousKeys, []string{"a", "b", "c"}) {
		t.Fatalf("previous keys = %#v", cfg.PreviousKeys)
	}

	t.Setenv("ENCRYPTION_PREVIOUS_KEYS", `["x","y"]`)
	if got := ConfigFromEnv().PreviousKeys; !reflect.DeepEqual(got, []string{"x", "y"}) {
		t.Fatalf("json previous keys = %#v", got)
	}
}

func TestFacadeReadsEnvWhenNotConfigured(t *testing.T) {
	setFallback(t, nil)
	t.Setenv("ENCRYPTION_KEY", testKey16)
	t.Setenv("ENCRYPTION_CIPHER", "aes-128-ecb")
	t.Setenv("ENCRYPTION_PREVIOUS_KEYS", "")

	payload, err := PHP().Encrypt("from-env", true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PHP().Decrypt(payload, true, true)
	if err != nil || got != "from-env" {
		t.Fatalf("env roundtrip = %v, %v", got, err)
	}
}

func TestParsePreviousKeys(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{"", []string{}},
		{"   ", []string{}},
		{"a, b, c", []string{"a", "b", "c"}},
		{`["x","y"]`, []string{"x", "y"}},
		{"a,,b", []string{"a", "b"}},
		{`["x",""]`, []string{"x"}},
		{`["x", true]`, []string{"x"}},
		{`["x", 1]`, []string{"x", "1"}},
		{"[bad", []string{"[bad"}},
	}
	for _, tc := range cases {
		got := ParsePreviousKeys(tc.raw)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParsePreviousKeys(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
}

func TestFacadeIsEncrypted(t *testing.T) {
	configureForTest(t, Config{Key: testKey32})

	payload, err := PHP().Encrypt("test", true)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(payload) {
		t.Fatal("IsEncrypted(ciphertext) = false")
	}
	if IsEncrypted("plain text") || IsEncrypted(123) || IsEncrypted(nil) || IsEncrypted([]string{"arr"}) {
		t.Fatal("IsEncrypted must reject non-ciphertexts")
	}
}
