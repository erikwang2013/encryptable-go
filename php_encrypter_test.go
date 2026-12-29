// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// ── V1 (non-AEAD) format ──

func TestV1ECBPayloadStructureAndHMAC(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	payload, err := enc.Encrypt("secret", false)
	if err != nil {
		t.Fatal(err)
	}
	decoded := mustB64(t, payload)

	if decoded[0] != formatV1 {
		t.Fatalf("marker = %#x, want V1", decoded[0])
	}
	mac := decoded[len(decoded)-hmacLength:]
	ciphertext := decoded[1 : len(decoded)-hmacLength]

	if !bytes.Equal(mac, testHMAC(testKey16, ciphertext)) {
		t.Fatal("HMAC mismatch")
	}
	plain := string(testUnpadPKCS7(t, testECBDecrypt(t, testKey16, ciphertext)))
	if plain != "crypt:secret" {
		t.Fatalf("plaintext = %q, want crypt:secret", plain)
	}
}

func TestV1CBCRoundtripAndPayloadStructure(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-cbc")

	payload, err := enc.Encrypt("cbc-value", false)
	if err != nil {
		t.Fatal(err)
	}
	decoded := mustB64(t, payload)
	if decoded[0] != formatV1 {
		t.Fatalf("marker = %#x, want V1", decoded[0])
	}
	iv := decoded[1 : 1+16]
	mac := decoded[len(decoded)-hmacLength:]
	ciphertext := decoded[1+16 : len(decoded)-hmacLength]

	if !bytes.Equal(mac, testHMAC(testKey32, iv, ciphertext)) {
		t.Fatal("HMAC mismatch")
	}
	plain := string(testUnpadPKCS7(t, testCBCDecrypt(t, testKey32, iv, ciphertext)))
	if plain != "crypt:cbc-value" {
		t.Fatalf("plaintext = %q", plain)
	}

	got, err := enc.Decrypt(payload, false, true)
	if err != nil || got != "cbc-value" {
		t.Fatalf("roundtrip = %v, %v", got, err)
	}
}

// ── V2 (AEAD/GCM) format ──

func TestV2GCMPayloadStructure(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-gcm")

	payload, err := enc.Encrypt("secret", false)
	if err != nil {
		t.Fatal(err)
	}
	decoded := mustB64(t, payload)
	if decoded[0] != formatV2 {
		t.Fatalf("marker = %#x, want V2", decoded[0])
	}
	iv := decoded[1 : 1+12]
	tag := decoded[1+12 : 1+12+16]
	ciphertext := decoded[1+12+16 : len(decoded)-hmacLength]
	mac := decoded[len(decoded)-hmacLength:]

	if !bytes.Equal(mac, testHMAC(testKey32, iv, tag, ciphertext)) {
		t.Fatal("HMAC mismatch")
	}
	plain := string(testGCMOpen(t, testKey32, iv, ciphertext, tag))
	if plain != "crypt:secret" {
		t.Fatalf("plaintext = %q, want crypt:secret", plain)
	}
}

func TestV2AES128GCMRoundtrip(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-gcm")

	payload, err := enc.Encrypt("gcm-128", true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := enc.Decrypt(payload, true, true)
	if err != nil || got != "gcm-128" {
		t.Fatalf("roundtrip = %v, %v", got, err)
	}
}

func TestGCMUsesRandomIVForDistinctCiphertexts(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-gcm")

	a, _ := enc.Encrypt("same", false)
	b, _ := enc.Encrypt("same", false)
	if a == b {
		t.Fatal("expected distinct ciphertexts")
	}
}

// ── Integrity / tampering ──

func TestTamperedCiphertextStrictErrorAndLaxPassThrough(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-gcm")
	payload, _ := enc.Encrypt("integrity-check", true)

	decoded := mustB64(t, payload)
	if decoded[2] == 0x00 {
		decoded[2] = 0x01
	} else {
		decoded[2] = 0x00
	}
	tampered := base64.StdEncoding.EncodeToString(decoded)

	if _, err := enc.Decrypt(tampered, true, true); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("strict error = %v, want ErrDecrypt", err)
	}
	got, err := enc.Decrypt(tampered, true, false)
	if err != nil || got != tampered {
		t.Fatalf("lax = %v, %v; want tampered unchanged", got, err)
	}
}

func TestInvalidBase64StrictAndLax(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	if _, err := enc.Decrypt("!!!not-base64!!!", true, true); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("strict error = %v, want ErrDecrypt", err)
	}
	got, err := enc.Decrypt("!!!not-base64!!!", true, false)
	if err != nil || got != "!!!not-base64!!!" {
		t.Fatalf("lax = %v, %v", got, err)
	}
}

// ── Null / empty handling ──

func TestNullAndEmptyHandling(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	if got, err := enc.Encrypt(nil, true); err != nil || got != "" {
		t.Fatalf("Encrypt(nil) = %q, %v", got, err)
	}
	if got, err := enc.Encrypt(nil, false); err != nil || got != "" {
		t.Fatalf("Encrypt(nil,false) = %q, %v", got, err)
	}
	got, err := enc.Decrypt("", true, false)
	if err != nil || got != "" {
		t.Fatalf("Decrypt(\"\") = %v, %v", got, err)
	}
}

// ── isEncrypted ──

func TestPHPIsEncrypted(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	for _, value := range []any{123, nil, []string{"arr"}, 3.14} {
		if enc.IsEncrypted(value) {
			t.Errorf("IsEncrypted(%v) = true, want false", value)
		}
	}
	for _, value := range []string{"plain text", "crypt:abc", ""} {
		if enc.IsEncrypted(value) {
			t.Errorf("IsEncrypted(%q) = true, want false", value)
		}
	}

	short := base64.StdEncoding.EncodeToString(append([]byte{0x01}, make([]byte, 32)...))
	if enc.IsEncrypted(short) {
		t.Error("33-byte payload must be below the 34-byte floor")
	}
	ok1 := base64.StdEncoding.EncodeToString(append([]byte{0x01}, make([]byte, 33)...))
	ok2 := base64.StdEncoding.EncodeToString(append([]byte{0x02}, make([]byte, 33)...))
	if !enc.IsEncrypted(ok1) || !enc.IsEncrypted(ok2) {
		t.Error("34-byte payloads must be recognized")
	}
}

// ── V0 legacy (prefixless) payloads ──

func TestV0LegacyPayloadDecrypts(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	got, err := enc.Decrypt(fxV0ECBRaw, false, false)
	if err != nil || got != "legacy" {
		t.Fatalf("raw v0 = %v, %v", got, err)
	}
	got, err = enc.Decrypt(fxV0ECBSer, true, false)
	if err != nil || got != "legacy-value" {
		t.Fatalf("serialized v0 = %v, %v", got, err)
	}

	cbc := makePHP(testKey16, "aes-128-cbc")
	got, err = cbc.Decrypt(fxV0CBCRaw, false, false)
	if err != nil || got != "legacy" {
		t.Fatalf("cbc v0 = %v, %v", got, err)
	}
}

func TestV0LegacyRotationMigrates(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	if enc.IsEncrypted(fxV0ECBRaw) {
		t.Fatal("V0 payload must not be flagged as encrypted")
	}

	rotated, err := enc.RotateToCurrentKey(fxV0ECBRaw, false)
	if err != nil {
		t.Fatal(err)
	}
	if rotated == fxV0ECBRaw || !enc.IsEncrypted(rotated) {
		t.Fatal("rotation must produce a V1/V2 payload")
	}
	got, err := enc.Decrypt(rotated, false, true)
	if err != nil || got != "legacy" {
		t.Fatalf("rotated decrypt = %v, %v", got, err)
	}

	rotatedSer, err := enc.RotateToCurrentKey(fxV0ECBSer, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err = enc.Decrypt(rotatedSer, true, true)
	if err != nil || got != "legacy-value" {
		t.Fatalf("serialized rotation = %v, %v", got, err)
	}
}

func TestRotateLeavesNonEncryptedPayloadsUnchanged(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	got, err := enc.RotateToCurrentKey("plain text", false)
	if err != nil || got != "plain text" {
		t.Fatalf("plaintext = %q, %v", got, err)
	}
	base64Plain := base64.StdEncoding.EncodeToString([]byte("just bytes"))
	got, err = enc.RotateToCurrentKey(base64Plain, false)
	if err != nil || got != base64Plain {
		t.Fatalf("base64 plaintext = %q, %v", got, err)
	}
}

func TestRotatePropagatesStrictFailure(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")
	payload, _ := enc.Encrypt("rotate-me", true)

	decoded := mustB64(t, payload)
	decoded[0] = formatV2
	if decoded[3] == 0x00 {
		decoded[3] = 0x01
	} else {
		decoded[3] = 0x00
	}
	if _, err := enc.RotateToCurrentKey(base64.StdEncoding.EncodeToString(decoded), true); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("error = %v, want ErrDecrypt", err)
	}
}

func TestV2MarkerWithNonAEADCipherFailsSilently(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")
	payload, _ := enc.Encrypt("guard-value", false)

	decoded := mustB64(t, payload)
	decoded[0] = formatV2
	claimed := base64.StdEncoding.EncodeToString(decoded)

	got, err := enc.Decrypt(claimed, true, false)
	if err != nil || got != claimed {
		t.Fatalf("invalid combo must fail silently: %v, %v", got, err)
	}
}

// ── Serialization coupling ──

func TestSerializeFalseStoresRawString(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")
	payload, err := enc.Encrypt("raw", false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := enc.Decrypt(payload, false, true)
	if err != nil || got != "raw" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestDecryptRawPayloadWithUnserializeThrows(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")
	payload, _ := enc.Encrypt("raw", false)

	if _, err := enc.Decrypt(payload, true, true); !errors.Is(err, ErrUnserialization) {
		t.Fatalf("error = %v, want ErrUnserialization", err)
	}
}

func TestEncryptUnsupportedTypeThrows(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	if _, err := enc.Encrypt([]string{"nested"}, true); !errors.Is(err, ErrSerialization) {
		t.Fatalf("error = %v, want ErrSerialization", err)
	}
	if _, err := enc.Encrypt([]string{"nested"}, false); !errors.Is(err, ErrSerialization) {
		t.Fatalf("error = %v, want ErrSerialization", err)
	} else if !strings.Contains(err.Error(), "need the serialization envelope") {
		t.Fatalf("error message = %v", err)
	}
}

// ── Double-encryption guard ──

func TestEncryptAlreadyEncryptedPayloadIsUnchanged(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-gcm")
	once, _ := enc.Encrypt("double", true)

	twice, err := enc.Encrypt(once, true)
	if err != nil {
		t.Fatal(err)
	}
	if twice != once {
		t.Fatal("already encrypted payload must be returned unchanged")
	}
}

func TestEncryptDoesNotSkipLookalikeCiphertext(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")
	plain := base64.StdEncoding.EncodeToString(append([]byte{0x01}, make([]byte, 40)...))

	if !enc.IsEncrypted(plain) {
		t.Fatal("format-only detection must flag lookalike")
	}
	payload, err := enc.Encrypt(plain, false)
	if err != nil {
		t.Fatal(err)
	}
	if payload == plain {
		t.Fatal("lookalike plaintext must be encrypted")
	}
	got, err := enc.Decrypt(payload, false, true)
	if err != nil || got != plain {
		t.Fatalf("got %v, %v", got, err)
	}
}

// ── Scalar roundtrips through serialize ──

func TestScalarRoundtrips(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")

	cases := []struct {
		value any
		want  any
	}{
		{"str", "str"},
		{42, int64(42)},
		{3.14, float64(3.14)},
		{true, true},
		{false, false},
	}
	for _, tc := range cases {
		payload, err := enc.Encrypt(tc.value, true)
		if err != nil {
			t.Fatalf("Encrypt(%v): %v", tc.value, err)
		}
		got, err := enc.Decrypt(payload, true, true)
		if err != nil || got != tc.want {
			t.Errorf("roundtrip %v = %v, %v; want %v", tc.value, got, err, tc.want)
		}
	}
}

// ── Key validation ──

func TestKeyAndCipherValidation(t *testing.T) {
	if _, err := makePHP(testKey16, "aes-256-ecb").Encrypt("test", true); !errors.Is(err, ErrMissingKey) {
		t.Errorf("16-byte key with 256 cipher: %v", err)
	}
	if _, err := makePHP("", "aes-128-ecb").Encrypt("test", true); !errors.Is(err, ErrMissingKey) {
		t.Errorf("empty key: %v", err)
	}
	if _, err := makePHP(testKey16, "des-ecb").Encrypt("test", true); !errors.Is(err, ErrMissingCipher) {
		t.Errorf("unsupported cipher des-ecb: %v", err)
	}
	if _, err := makePHP(testKey16, "rc4").Encrypt("test", true); !errors.Is(err, ErrMissingCipher) {
		t.Errorf("unsupported cipher rc4: %v", err)
	}
	if _, err := makePHP(testKey16, "invalid-cipher-algo").Encrypt("test", true); !errors.Is(err, ErrMissingCipher) {
		t.Errorf("unsupported cipher: %v", err)
	}

	base64Key := "base64:" + base64.StdEncoding.EncodeToString([]byte(testKey32))
	enc := makePHP(base64Key, "aes-256-gcm")
	payload, err := enc.Encrypt("secret", true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := enc.Decrypt(payload, true, true); err != nil || got != "secret" {
		t.Fatalf("base64 key roundtrip = %v, %v", got, err)
	}

	upper := makePHP(testKey32, "AES-256-GCM")
	if upper.Cipher() != "aes-256-gcm" {
		t.Fatalf("Cipher() = %q", upper.Cipher())
	}
	payload, err = upper.Encrypt("roundtrip", true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := upper.Decrypt(payload, true, true); err != nil || got != "roundtrip" {
		t.Fatalf("uppercase cipher roundtrip = %v, %v", got, err)
	}
}

func TestPlaintextStartingWithDirtyBitRoundtrips(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb")
	payload, err := enc.Encrypt("crypt:secret", false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := enc.Decrypt(payload, false, true)
	if err != nil || got != "crypt:secret" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestWrongLengthPreviousKeyThrows(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb", strings.Repeat("x", 32))
	if _, err := enc.Encrypt("x", true); !errors.Is(err, ErrMissingKey) {
		t.Fatalf("error = %v, want ErrMissingKey", err)
	}
}

// ── Key rotation ──

func TestDecryptTriesPreviousKeyAfterPrimaryChanged(t *testing.T) {
	payload, err := makePHP(testRotOldKey, "aes-128-ecb").Encrypt("hello", true)
	if err != nil {
		t.Fatal(err)
	}

	// Cross-language fixture encrypted with testRotOldKey.
	got, err := makePHP(testRotOldKey, "aes-128-ecb").Decrypt(fxRotOldPayload, true, true)
	if err != nil || got != "payload-text" {
		t.Fatalf("fixture = %v, %v", got, err)
	}

	enc := makePHP(testRotNewKey, "aes-128-ecb", testRotOldKey)
	got, err = enc.Decrypt(payload, true, true)
	if err != nil || got != "hello" {
		t.Fatalf("previous key decrypt = %v, %v", got, err)
	}
	if _, err := makePHP(testRotNewKey, "aes-128-ecb").Decrypt(payload, true, true); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("new key alone must fail: %v", err)
	}
}

func TestPreviousKeysAcceptBase64Prefix(t *testing.T) {
	oldKey := []byte("0123456789abcdef")
	newKey := []byte("fedcba9876543210")
	payload, _ := makePHP(string(oldKey), "aes-128-ecb").Encrypt("hello", true)

	enc := NewPHPEncrypter(Config{
		Key:          "base64:" + base64.StdEncoding.EncodeToString(newKey),
		Cipher:       "aes-128-ecb",
		PreviousKeys: []string{"base64:" + base64.StdEncoding.EncodeToString(oldKey)},
	})
	if got, err := enc.Decrypt(payload, true, true); err != nil || got != "hello" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestRotateToCurrentKeyReEncryptsWithPrimary(t *testing.T) {
	payload, _ := makePHP(testRotOldKey, "aes-128-ecb").Encrypt("payload-text", true)

	enc := makePHP(testRotNewKey, "aes-128-ecb", testRotOldKey)
	rotated, err := enc.RotateToCurrentKey(payload, true)
	if err != nil {
		t.Fatal(err)
	}
	if rotated == payload {
		t.Fatal("rotated payload must differ")
	}
	if got, err := enc.Decrypt(rotated, true, true); err != nil || got != "payload-text" {
		t.Fatalf("rotated decrypt = %v, %v", got, err)
	}
	// Rotated payload must decrypt with the new primary alone.
	if got, err := makePHP(testRotNewKey, "aes-128-ecb").Decrypt(rotated, true, true); err != nil || got != "payload-text" {
		t.Fatalf("new primary alone = %v, %v", got, err)
	}
}

// ── Cross-language fixtures (PHP → Go) ──

func TestDecryptsPHPPayloads(t *testing.T) {
	cases := []struct {
		name        string
		key         string
		cipher      string
		payload     string
		unserialize bool
		want        any
	}{
		{"ecb raw", testKey16, "aes-128-ecb", fxPHPECBRaw, false, "secret"},
		{"ecb serialized", testKey16, "aes-128-ecb", fxPHPECBSer, true, "secret"},
		{"cbc raw", testKey32, "aes-256-cbc", fxPHPCBCRaw, false, "cbc-value"},
		{"cbc serialized", testKey32, "aes-256-cbc", fxPHPCBCSer, true, int64(42)},
		{"gcm raw", testKey32, "aes-256-gcm", fxPHPGCMRaw, false, "secret"},
		{"gcm serialized", testKey32, "aes-256-gcm", fxPHPGCMSer, true, float64(3.14)},
		{"gcm 128 serialized", testKey16, "aes-128-gcm", fxPHPGCM128Ser, true, "gcm-128"},
		{"gcm bool", testKey32, "aes-256-gcm", fxPHPGCMBool, true, true},
		{"ecb256 empty", testKey32, "aes-256-ecb", fxPHPECB256EmptyRaw, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := makePHP(tc.key, tc.cipher)
			got, err := enc.Decrypt(tc.payload, tc.unserialize, true)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v (%T), want %v (%T)", got, got, tc.want, tc.want)
			}
		})
	}
}

// ── Additional coverage: rotation on AEAD/CBC, concurrency, error branches ──

func TestDecryptValidBase64PlaintextWithGCM(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-gcm")

	if _, err := enc.Decrypt("dGVzdA==", true, true); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("strict error = %v, want ErrDecrypt", err)
	}
	got, err := enc.Decrypt("dGVzdA==", true, false)
	if err != nil || got != "dGVzdA==" {
		t.Fatalf("lax = %v, %v", got, err)
	}
}

func TestKeyRingAndRotationForGCMAndCBC(t *testing.T) {
	oldKey := strings.Repeat("a", 32)
	newKey := strings.Repeat("b", 32)

	for _, cipherName := range []string{"aes-256-gcm", "aes-256-cbc"} {
		t.Run(cipherName, func(t *testing.T) {
			payload, err := makePHP(oldKey, cipherName).Encrypt("hello", true)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := makePHP(newKey, cipherName).Decrypt(payload, true, true); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("new key alone must fail: %v", err)
			}

			enc := makePHP(newKey, cipherName, oldKey)
			got, err := enc.Decrypt(payload, true, true)
			if err != nil || got != "hello" {
				t.Fatalf("ring decrypt = %v, %v", got, err)
			}

			rotated, err := enc.RotateToCurrentKey(payload, true)
			if err != nil {
				t.Fatal(err)
			}
			if rotated == payload {
				t.Fatal("rotated payload must differ")
			}
			if got, err := makePHP(newKey, cipherName).Decrypt(rotated, true, true); err != nil || got != "hello" {
				t.Fatalf("new primary alone = %v, %v", got, err)
			}
		})
	}
}

func TestConcurrentEncryptDecryptAndFacade(t *testing.T) {
	enc := makePHP(testKey32, "aes-256-gcm")
	configureForTest(t, Config{Key: testKey32, Cipher: "aes-256-gcm"})

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				msg := fmt.Sprintf("goroutine-%d-msg-%d", id, i)
				ct, err := enc.Encrypt(msg, true)
				if err != nil {
					errs <- err
					return
				}
				got, err := enc.Decrypt(ct, true, true)
				if err != nil || got != msg {
					errs <- fmt.Errorf("shared encrypter roundtrip: %v, %v", got, err)
					return
				}
				ct2, err := PHP().Encrypt(msg, true)
				if err != nil {
					errs <- err
					return
				}
				got2, err := PHP().Decrypt(ct2, true, true)
				if err != nil || got2 != msg {
					errs <- fmt.Errorf("facade roundtrip: %v, %v", got2, err)
					return
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			Configure(Config{Key: testKey32, Cipher: "aes-256-gcm"})
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestInvalidBase64PreviousKeyThrows(t *testing.T) {
	enc := makePHP(testKey16, "aes-128-ecb", "base64:!!!")
	if _, err := enc.Encrypt("x", true); !errors.Is(err, ErrMissingKey) {
		t.Fatalf("error = %v, want ErrMissingKey", err)
	}
}

func TestEncryptLookalikeWithInvalidConfigReturnsConfigError(t *testing.T) {
	enc := makePHP("", "aes-128-ecb")
	lookalike := base64.StdEncoding.EncodeToString(append([]byte{formatV1}, make([]byte, 40)...))
	if _, err := enc.Encrypt(lookalike, false); !errors.Is(err, ErrMissingKey) {
		t.Fatalf("error = %v, want ErrMissingKey", err)
	}
}
