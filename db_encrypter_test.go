// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// ── Deterministic format (HMAC-prefix + ECB) ──

func TestDBFormat128And256(t *testing.T) {
	cases := []struct {
		name   string
		key    string
		cipher string
	}{
		{"aes-128-ecb", testKey16, "aes-128-ecb"},
		{"aes-256-gcm", testKey32, "aes-256-gcm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := makeDB(tc.key, tc.cipher)
			payload, err := db.Encrypt("hello", false)
			if err != nil {
				t.Fatal(err)
			}
			decoded := mustB64(t, payload)
			if len(decoded) < hmacLength+1 {
				t.Fatalf("payload too short: %d", len(decoded))
			}
			mac := decoded[:hmacLength]
			ciphertext := decoded[hmacLength:]

			if !bytes.Equal(mac, testHMAC(tc.key, []byte("hello"))) {
				t.Fatal("HMAC mismatch")
			}
			plain := string(testUnpadPKCS7(t, testECBDecrypt(t, tc.key, ciphertext)))
			if plain != "hello" {
				t.Fatalf("plaintext = %q, want hello", plain)
			}
		})
	}
}

func TestDBEncryptMatchesPHPFixtures(t *testing.T) {
	payload, err := makeDB(testKey16, "aes-128-ecb").Encrypt("hello", false)
	if err != nil || payload != fxDB128Raw {
		t.Fatalf("db128 = %q, %v; want fixture", payload, err)
	}

	payload, err = makeDB(testKey32, "aes-256-gcm").Encrypt("hello", false)
	if err != nil || payload != fxDB256Raw {
		t.Fatalf("db256 = %q, %v; want fixture", payload, err)
	}

	payload, err = makeDB(testKey32, "aes-256-gcm").Encrypt(42, true)
	if err != nil || payload != fxDB256Ser {
		t.Fatalf("db256 serialized = %q, %v; want fixture", payload, err)
	}
}

func TestDBEncryptIsDeterministic(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")

	a, _ := db.Encrypt("same", false)
	b, _ := db.Encrypt("same", false)
	if a != b {
		t.Fatal("expected deterministic ciphertext")
	}
}

func TestDBSerializedEnvelopeIsEmbedded(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")
	payload, err := db.Encrypt(42, true)
	if err != nil {
		t.Fatal(err)
	}
	decoded := mustB64(t, payload)
	plain := string(testUnpadPKCS7(t, testECBDecrypt(t, testKey16, decoded[hmacLength:])))
	if plain != "integer:42" {
		t.Fatalf("embedded plaintext = %q", plain)
	}
}

func TestDBEncryptUnsupportedTypeAndNil(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")

	if _, err := db.Encrypt([]string{"array"}, true); !errors.Is(err, ErrSerialization) {
		t.Fatalf("error = %v, want ErrSerialization", err)
	}
	if got, err := db.Encrypt(nil, true); err != nil || got != "" {
		t.Fatalf("Encrypt(nil) = %q, %v", got, err)
	}
}

// ── isEncrypted ──

func TestDBIsEncrypted(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")

	for _, value := range []any{123, nil, []string{"x"}} {
		if db.IsEncrypted(value) {
			t.Errorf("IsEncrypted(%v) = true, want false", value)
		}
	}
	if db.IsEncrypted(base64.StdEncoding.EncodeToString(make([]byte, 32))) {
		t.Error("32-byte payload must be below the floor")
	}
	if db.IsEncrypted("not base64 at all") {
		t.Error("garbage must not be recognized")
	}
	if db.IsEncrypted(base64.StdEncoding.EncodeToString(append([]byte{0x01}, make([]byte, 40)...))) {
		t.Error("PHP-format marker must not be recognized as DB payload")
	}
	if db.IsEncrypted(base64.StdEncoding.EncodeToString(append([]byte{0x02}, make([]byte, 40)...))) {
		t.Error("PHP-format marker must not be recognized as DB payload")
	}
}

func TestDBPreventsDoubleEncryption(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")
	payload, _ := db.Encrypt("once", false)

	if !db.IsEncrypted(payload) {
		t.Fatal("encoded payload must be recognized")
	}
	again, err := db.Encrypt(payload, false)
	if err != nil || again != payload {
		t.Fatalf("double encryption not prevented: %q, %v", again, err)
	}
}

func TestDBEncryptDoesNotSkipBase64Plaintext(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")
	plain := base64.StdEncoding.EncodeToString(make([]byte, 40))

	if !db.IsEncrypted(plain) {
		t.Fatal("cheap heuristic must flag base64 lookalike")
	}
	payload, err := db.Encrypt(plain, false)
	if err != nil {
		t.Fatal(err)
	}
	if payload == plain {
		t.Fatal("base64 plaintext must be encrypted")
	}
	decoded := mustB64(t, payload)
	got := string(testUnpadPKCS7(t, testECBDecrypt(t, testKey16, decoded[hmacLength:])))
	if got != plain {
		t.Fatalf("decrypted = %q, want base64 plaintext", got)
	}
}

func TestDBEncryptDoesNotReEncryptMarkerCollidingCiphertext(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")
	payload, err := db.Encrypt("user-203", false)
	if err != nil {
		t.Fatal(err)
	}
	decoded := mustB64(t, payload)
	if decoded[0] != formatV2 {
		t.Fatalf("fixture assumption changed: first byte = %#x", decoded[0])
	}
	if db.IsEncrypted(payload) {
		t.Fatal("fixture assumption changed: heuristic now flags the payload")
	}

	again, err := db.Encrypt(payload, false)
	if err != nil || again != payload {
		t.Fatalf("ciphertext must be returned unchanged: got %q, %v", again, err)
	}
}

func TestDBPreviousKeyRingIsUsedForDoubleEncryptionCheck(t *testing.T) {
	oldPayload, err := makeDB(testRotOldKey, "aes-128-ecb").Encrypt("hello", false)
	if err != nil {
		t.Fatal(err)
	}

	rotated := makeDB(testRotNewKey, "aes-128-ecb", testRotOldKey)
	got, err := rotated.Encrypt(oldPayload, false)
	if err != nil || got != oldPayload {
		t.Fatalf("ring key must recognize old ciphertext: %q, %v", got, err)
	}

	fresh := makeDB(testRotNewKey, "aes-128-ecb")
	got, err = fresh.Encrypt(oldPayload, false)
	if err != nil {
		t.Fatal(err)
	}
	if got == oldPayload {
		t.Fatal("new key alone must not treat old ciphertext as already encrypted")
	}
}

// ── SQL decrypt fragments ──

func TestDBSQLFragmentsMatchPHP(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")
	sql, err := db.DecryptSQL("email")
	if err != nil || sql != fxDBMySQLSQL {
		t.Fatalf("mysql fragment = %q, %v", sql, err)
	}

	pg := NewDBEncrypter(Config{Key: testKey16, Cipher: "aes-128-ecb", DBDriver: "pgsql"})
	sql, err = pg.DecryptSQL("users.email")
	if err != nil || sql != fxDBPGSQL {
		t.Fatalf("postgres fragment = %q, %v", sql, err)
	}
}

func TestDBSQLKeyIsHexEncodedForUnsafeKeyBytes(t *testing.T) {
	rawKey := "k'k\\k\x00" + strings.Repeat("k", 10)
	if len(rawKey) != 16 {
		t.Fatalf("test key length = %d", len(rawKey))
	}
	db := makeDB("base64:"+base64.StdEncoding.EncodeToString([]byte(rawKey)), "aes-128-ecb")

	sql, err := db.DecryptSQL("email")
	if err != nil {
		t.Fatal(err)
	}
	expectedHex := "6b276b5c6b00" + strings.Repeat("6b", 10)
	if !strings.Contains(sql, "UNHEX('"+expectedHex+"')") {
		t.Fatalf("mysql fragment missing hex key: %s", sql)
	}
	if strings.Contains(sql, rawKey) || strings.Contains(sql, "k''") {
		t.Fatalf("raw key bytes leaked into SQL: %s", sql)
	}

	pg := NewDBEncrypter(Config{Key: rawKey, Cipher: "aes-128-ecb", DBDriver: "postgresql"})
	sql, err = pg.DecryptSQL("email")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "decode('"+expectedHex+"', 'hex')") || strings.Contains(sql, rawKey) {
		t.Fatalf("postgres fragment wrong: %s", sql)
	}
}

func TestDBColumnReferenceValidation(t *testing.T) {
	db := makeDB(testKey16, "aes-128-ecb")

	for _, good := range []string{"email", "users.email", "_private_col"} {
		if _, err := db.DecryptSQL(good); err != nil {
			t.Errorf("DecryptSQL(%q) error: %v", good, err)
		}
	}
	for _, bad := range []string{"", `foo" bar`, "foo;DROP TABLE users", "foo-bar", "1abc", "a b", "o'ne"} {
		if _, err := db.DecryptSQL(bad); !errors.Is(err, ErrInvalidColumn) {
			t.Errorf("DecryptSQL(%q) error = %v, want ErrInvalidColumn", bad, err)
		}
	}
}

func TestDBEncrypterRejectsInvalidCipher(t *testing.T) {
	if _, err := makeDB(testKey16, "des-ecb").Encrypt("x", true); !errors.Is(err, ErrMissingCipher) {
		t.Fatalf("error = %v, want ErrMissingCipher", err)
	}
}

func TestDBCipherMapping(t *testing.T) {
	for _, cipherName := range []string{"aes-128-ecb", "aes-128-cbc", "aes-128-gcm"} {
		payload, err := makeDB(testKey16, cipherName).Encrypt("x", false)
		if err != nil {
			t.Fatalf("%s: %v", cipherName, err)
		}
		decoded := mustB64(t, payload)
		if got := string(testUnpadPKCS7(t, testECBDecrypt(t, testKey16, decoded[hmacLength:]))); got != "x" {
			t.Errorf("%s: decrypted %q", cipherName, got)
		}
	}
	for _, cipherName := range []string{"aes-256-ecb", "aes-256-cbc", "aes-256-gcm"} {
		payload, err := makeDB(testKey32, cipherName).Encrypt("x", false)
		if err != nil {
			t.Fatalf("%s: %v", cipherName, err)
		}
		decoded := mustB64(t, payload)
		if got := string(testUnpadPKCS7(t, testECBDecrypt(t, testKey32, decoded[hmacLength:]))); got != "x" {
			t.Errorf("%s: decrypted %q", cipherName, got)
		}
	}
}
