// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
)

const columnPattern = `^[A-Za-z_][A-Za-z0-9_.]*$`

var columnRegexp = regexp.MustCompile(columnPattern)

// DBEncrypter produces deterministic AES-ECB ciphertext for equality lookups:
//
//	base64( hmac32 + aes-ecb(plaintext) )
//
// and SQL fragments that decrypt a stored column in MySQL or PostgreSQL.
// The format matches the PHP package's DBEncrypter and is NOT interchangeable
// with PHPEncrypter payloads.
type DBEncrypter struct {
	baseEncrypter
}

// NewDBEncrypter returns a DB encrypter for cfg. The dialect comes from
// cfg.DBDriver, falling back to ENCRYPTION_DB_DRIVER, then MySQL.
func NewDBEncrypter(cfg Config) *DBEncrypter {
	e := &DBEncrypter{}
	e.cfg = cloneConfig(cfg)
	return e
}

// Encrypt produces deterministic ciphertext for value. nil returns "".
func (e *DBEncrypter) Encrypt(value any, serialize bool) (string, error) {
	if value == nil {
		return "", nil
	}

	// Authenticate via HMAC instead of trusting the IsEncrypted heuristic:
	// the first HMAC byte can be 0x01/0x02, which the heuristic rejects.
	if s, ok := value.(string); ok {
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

	res, err := e.resolve()
	if err != nil {
		return "", err
	}
	primary := res.ring[0]

	mac := hmacSHA256(primary.hmacKey, []byte(plain))
	ciphertext, err := aesECBEncrypt(primary.key, []byte(plain))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrEncrypt, err)
	}

	payload := make([]byte, 0, len(mac)+len(ciphertext))
	payload = append(payload, mac...)
	payload = append(payload, ciphertext...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// DecryptSQL returns the dialect-appropriate SQL fragment that decrypts the
// given column (e.g. for SELECT / WHERE clauses). column must be a plain or
// qualified identifier ([A-Za-z_][A-Za-z0-9_.]*).
//
// The fragment embeds the primary key as hex. Never log the returned SQL
// (query logs, slow logs, ORM debug output): treat it like the key itself.
func (e *DBEncrypter) DecryptSQL(column string) (string, error) {
	if !columnRegexp.MatchString(column) {
		return "", fmt.Errorf("%w [%s]: expected a column name matching %s", ErrInvalidColumn, column, columnPattern)
	}

	res, err := e.resolve()
	if err != nil {
		return "", err
	}
	keyHex := hex.EncodeToString(res.ring[0].key)

	if e.isPostgres() {
		return fmt.Sprintf(
			"substring( convert_from( decrypt( decode(%s, 'base64'), decode('%s', 'hex'), 'aes-ecb' ), 'UTF8' ) from 33 )",
			column, keyHex), nil
	}

	return fmt.Sprintf(
		"CONVERT( SUBSTRING( AES_DECRYPT( FROM_BASE64(%s), UNHEX('%s') ), 33 ) USING 'UTF8' )",
		column, keyHex), nil
}

// IsEncrypted is a cheap heuristic: strict base64, at least 33 bytes decoded,
// and the first byte is not a PHP-format marker (\x01/\x02). It can report
// false for a valid DB ciphertext whose first HMAC byte is 0x01/0x02, and true
// for base64-looking plaintext. Encrypt itself verifies the HMAC before
// skipping re-encryption, so do not use this for correctness decisions.
func (e *DBEncrypter) IsEncrypted(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}

	decoded, err := base64DecodeStrict(s)
	if err != nil || len(decoded) < hmacLength+1 {
		return false
	}

	return decoded[0] != formatV1 && decoded[0] != formatV2
}

func (e *DBEncrypter) isDecryptablePayload(value string) (bool, error) {
	decoded, err := base64DecodeStrict(value)
	if err != nil || len(decoded) < hmacLength+1 {
		return false, nil
	}

	res, err := e.resolve()
	if err != nil {
		return false, err
	}

	mac := decoded[:hmacLength]
	ciphertext := decoded[hmacLength:]
	for _, key := range res.ring {
		plain, err := aesECBDecrypt(key.key, []byte(ciphertext))
		if err != nil {
			continue
		}
		expected := hmacSHA256(key.hmacKey, plain)
		if hmac.Equal(expected, []byte(mac)) {
			return true, nil
		}
	}

	return false, nil
}

func (e *DBEncrypter) isPostgres() bool {
	driver := strings.TrimSpace(e.cfg.DBDriver)
	if driver == "" {
		driver = strings.TrimSpace(os.Getenv("ENCRYPTION_DB_DRIVER"))
	}

	switch strings.ToLower(driver) {
	case "pgsql", "postgres", "postgresql":
		return true
	}
	return false
}
