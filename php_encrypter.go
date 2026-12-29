// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// PHPEncrypter is the application-level path: random IV, optional AEAD,
// HMAC-SHA256 and the \x01/\x02 payload formats shared with the PHP package.
type PHPEncrypter struct {
	baseEncrypter
}

// NewPHPEncrypter returns an encrypter for cfg. Validation is lazy and surfaces on first use.
func NewPHPEncrypter(cfg Config) *PHPEncrypter {
	e := &PHPEncrypter{}
	e.cfg = cloneConfig(cfg)
	return e
}

// Encrypt encrypts value. With serialize=true the value goes through the
// Serialize envelope; with serialize=false it must be a scalar or fmt.Stringer.
// A nil value returns "". Note that "" is not ciphertext: Decrypt("", …, true)
// returns ErrDecrypt, so handle SQL NULL before calling the encrypter.
func (e *PHPEncrypter) Encrypt(value any, serialize bool) (string, error) {
	if value == nil {
		return "", nil
	}

	if s, ok := value.(string); ok && e.IsEncrypted(s) {
		decryptable, err := e.isDecryptablePayload(s)
		if err != nil {
			return "", err
		}
		if decryptable {
			return s, nil
		}
	}

	plain, err := preparePlaintext(value, serialize)
	if err != nil {
		return "", err
	}
	plain = dirtyBitKey + plain

	res, err := e.resolve()
	if err != nil {
		return "", err
	}
	primary := res.ring[0]

	iv := make([]byte, ivLength(res.cipher))
	if len(iv) > 0 {
		if _, err := rand.Read(iv); err != nil {
			return "", fmt.Errorf("%w: %v", ErrEncrypt, err)
		}
	}

	if isAEADCipher(res.cipher) {
		ciphertext, tag, err := aesGCMSeal(primary.key, iv, []byte(plain))
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrEncrypt, err)
		}
		mac := hmacSHA256(primary.hmacKey, iv, tag, ciphertext)
		payload := make([]byte, 0, 1+len(iv)+len(tag)+len(ciphertext)+len(mac))
		payload = append(payload, formatV2)
		payload = append(payload, iv...)
		payload = append(payload, tag...)
		payload = append(payload, ciphertext...)
		payload = append(payload, mac...)
		return base64.StdEncoding.EncodeToString(payload), nil
	}

	var ciphertext []byte
	if isECBCipher(res.cipher) {
		ciphertext, err = aesECBEncrypt(primary.key, []byte(plain))
	} else {
		ciphertext, err = aesCBCEncrypt(primary.key, iv, []byte(plain))
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrEncrypt, err)
	}
	mac := hmacSHA256(primary.hmacKey, iv, ciphertext)
	payload := make([]byte, 0, 1+len(iv)+len(ciphertext)+len(mac))
	payload = append(payload, formatV1)
	payload = append(payload, iv...)
	payload = append(payload, ciphertext...)
	payload = append(payload, mac...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// Decrypt decodes and authenticates payload, then optionally unserializes it.
// In non-strict mode undecodable/undecryptable input is returned unchanged;
// in strict mode it returns ErrDecrypt. Configuration errors always propagate.
func (e *PHPEncrypter) Decrypt(payload string, unserialize, strict bool) (any, error) {
	decoded, err := base64DecodeStrict(payload)
	if err != nil {
		if strict {
			return nil, fmt.Errorf("%w: base64 decoding failed", ErrDecrypt)
		}
		return payload, nil
	}

	plain, ok, err := e.tryOpenSSLDecrypt(decoded)
	if err != nil {
		return nil, err
	}
	if !ok {
		if strict {
			return nil, fmt.Errorf("%w: invalid ciphertext or HMAC", ErrDecrypt)
		}
		return payload, nil
	}

	// tryDecryptV0/V1/V2 only accept plaintexts carrying the dirty bit.
	plain = plain[len(dirtyBitKey):]

	if unserialize {
		return Unserialize(plain)
	}
	return plain, nil
}

// RotateToCurrentKey decrypts with any key in the ring and re-encrypts with
// the primary key. Non-encrypted payloads are returned unchanged.
func (e *PHPEncrypter) RotateToCurrentKey(payload string, serialize bool) (string, error) {
	if !e.IsEncrypted(payload) {
		decryptable, err := e.isDecryptablePayload(payload)
		if err != nil {
			return "", err
		}
		if !decryptable {
			return payload, nil
		}
	}

	plain, err := e.Decrypt(payload, serialize, true)
	if err != nil {
		return "", err
	}

	return e.Encrypt(plain, serialize)
}

// IsEncrypted is a cheap format check (strict base64 + \x01/\x02 marker + minimum length).
func (e *PHPEncrypter) IsEncrypted(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}

	decoded, err := base64DecodeStrict(s)
	if err != nil || decoded == "" {
		return false
	}

	if decoded[0] != formatV1 && decoded[0] != formatV2 {
		return false
	}

	return len(decoded) >= 1+hmacLength+1
}

func (e *PHPEncrypter) isDecryptablePayload(value string) (bool, error) {
	decoded, err := base64DecodeStrict(value)
	if err != nil {
		return false, nil
	}
	_, ok, err := e.tryOpenSSLDecrypt(decoded)
	if err != nil {
		return false, err
	}
	return ok, nil
}

// tryOpenSSLDecrypt attempts decryption with every key in the ring.
func (e *PHPEncrypter) tryOpenSSLDecrypt(decoded string) (string, bool, error) {
	res, err := e.resolve()
	if err != nil {
		return "", false, err
	}

	data := []byte(decoded)
	if len(data) > 0 && data[0] == formatV2 {
		plain, ok := e.tryDecryptV2(data, res)
		return plain, ok, nil
	}
	if len(data) > 0 && data[0] == formatV1 && !isAEADCipher(res.cipher) {
		plain, ok := e.tryDecryptV1(data, res)
		return plain, ok, nil
	}
	if !isAEADCipher(res.cipher) {
		plain, ok := e.tryDecryptV0(data, res)
		return plain, ok, nil
	}

	return "", false, nil
}

func (e *PHPEncrypter) tryDecryptV1(data []byte, res resolvedConfig) (string, bool) {
	ivLen := ivLength(res.cipher)
	if len(data) < 1+ivLen+hmacLength {
		return "", false
	}
	iv := data[1 : 1+ivLen]
	ciphertext := data[1+ivLen : len(data)-hmacLength]
	mac := data[len(data)-hmacLength:]

	for _, key := range res.ring {
		expected := hmacSHA256(key.hmacKey, iv, ciphertext)
		if !hmac.Equal(expected, mac) {
			continue
		}
		plain, err := aesDecrypt(res.cipher, key.key, iv, ciphertext)
		if err == nil && bytes.HasPrefix(plain, []byte(dirtyBitKey)) {
			return string(plain), true
		}
	}

	return "", false
}

func (e *PHPEncrypter) tryDecryptV2(data []byte, res resolvedConfig) (string, bool) {
	ivLen := ivLength(res.cipher)
	if len(data) < 1+ivLen+tagLength+hmacLength {
		return "", false
	}
	iv := data[1 : 1+ivLen]
	tag := data[1+ivLen : 1+ivLen+tagLength]
	ciphertext := data[1+ivLen+tagLength : len(data)-hmacLength]
	mac := data[len(data)-hmacLength:]

	for _, key := range res.ring {
		expected := hmacSHA256(key.hmacKey, iv, tag, ciphertext)
		if !hmac.Equal(expected, mac) {
			continue
		}

		var plain []byte
		var err error
		if isAEADCipher(res.cipher) {
			plain, err = aesGCMOpen(key.key, iv, ciphertext, tag)
		} else {
			plain, err = aesDecrypt(res.cipher, key.key, iv, ciphertext)
		}
		if err == nil && bytes.HasPrefix(plain, []byte(dirtyBitKey)) {
			return string(plain), true
		}
	}

	return "", false
}

// tryDecryptV0 handles legacy prefixless (non-AEAD) payloads; CBC uses a zero IV
// to match OpenSSL's behaviour when no IV is supplied.
func (e *PHPEncrypter) tryDecryptV0(data []byte, res resolvedConfig) (string, bool) {
	iv := make([]byte, ivLength(res.cipher))
	for _, key := range res.ring {
		plain, err := aesDecrypt(res.cipher, key.key, iv, data)
		if err == nil && bytes.HasPrefix(plain, []byte(dirtyBitKey)) {
			return string(plain), true
		}
	}

	return "", false
}
