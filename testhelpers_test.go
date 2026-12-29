// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

const (
	testKey16     = "0123456789abcdef"
	testKey32     = "0123456789abcdef0123456789abcdef"
	testRotOldKey = "aaaaaaaaaaaaaaaa"
	testRotNewKey = "bbbbbbbbbbbbbbbb"
)

func testHMACKey(key string) []byte {
	sum := sha256.Sum256([]byte(key + ":hmac"))
	return sum[:]
}

func testHMAC(key string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, testHMACKey(key))
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid base64 fixture: %v", err)
	}
	return decoded
}

func testECBDecrypt(t *testing.T, key string, ciphertext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	bs := block.BlockSize()
	if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		t.Fatalf("invalid ECB ciphertext length %d", len(ciphertext))
	}
	out := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i += bs {
		block.Decrypt(out[i:i+bs], ciphertext[i:i+bs])
	}
	return out
}

func testCBCDecrypt(t *testing.T, key string, iv, ciphertext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	bs := block.BlockSize()
	if len(iv) != bs || len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		t.Fatalf("invalid CBC input iv=%d ct=%d", len(iv), len(ciphertext))
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	return out
}

func testGCMOpen(t *testing.T, key string, iv, ciphertext, tag []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	combined := append(append([]byte{}, ciphertext...), tag...)
	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		t.Fatalf("GCM open failed: %v", err)
	}
	return plain
}

func testUnpadPKCS7(t *testing.T, data []byte) []byte {
	t.Helper()
	if len(data) == 0 {
		t.Fatal("empty padded data")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(data) {
		t.Fatalf("invalid padding %d", pad)
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			t.Fatalf("invalid padding bytes")
		}
	}
	return data[:len(data)-pad]
}

func makePHP(key, cipherName string, previous ...string) *PHPEncrypter {
	return NewPHPEncrypter(Config{Key: key, Cipher: cipherName, PreviousKeys: previous})
}

func makeDB(key, cipherName string, previous ...string) *DBEncrypter {
	return NewDBEncrypter(Config{Key: key, Cipher: cipherName, PreviousKeys: previous})
}

func setFallback(t *testing.T, cfg *Config) {
	t.Helper()
	fallbackMu.Lock()
	fallbackCfg = cfg
	fallbackMu.Unlock()
	t.Cleanup(func() {
		fallbackMu.Lock()
		fallbackCfg = nil
		fallbackMu.Unlock()
	})
}
