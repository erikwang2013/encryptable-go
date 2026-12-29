**Languages:** **English (this page)** | [简体中文](docs/README.zh-CN.md)

---

# encryptable-go

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A pure-Go port of the PHP package [`erikwang2013/encryptable`](https://github.com/erikwang2013/encryptable): query-friendly encryption of sensitive values, with payload formats that are **byte-for-byte compatible** with the PHP implementation.

- **Application path** (`PHPEncrypter`): random IV, AES-GCM/CBC/ECB, HMAC-SHA256, serialization envelope, key-rotation ring.
- **Database path** (`DBEncrypter`): deterministic AES-ECB ciphertext for equality lookups, plus MySQL / PostgreSQL SQL decrypt fragments.
- **Zero dependencies**: standard library only (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`).

## Requirements

- Go 1.24.1 or newer.

## Installation

```bash
go get github.com/erikwang2013/encryptable-go
```

## Quick start

```go
package main

import (
	"fmt"

	"github.com/erikwang2013/encryptable-go"
)

func main() {
	// Option A: configure in code.
	encryptable.Configure(encryptable.Config{
		Key:    "0123456789abcdef0123456789abcdef", // 32 bytes for aes-256-*
		Cipher: "aes-256-gcm",                      // default when empty
	})

	// Option B: nothing to configure; PHP() / DB() read ENCRYPTION_* env vars.

	ciphertext, err := encryptable.PHP().Encrypt("123-45-6789", true)
	if err != nil {
		panic(err)
	}
	fmt.Println(ciphertext, encryptable.IsEncrypted(ciphertext)) // true

	plain, err := encryptable.PHP().Decrypt(ciphertext, true, true)
	if err != nil {
		panic(err)
	}
	fmt.Println(plain) // 123-45-6789
}
```

### Direct constructors

```go
enc := encryptable.NewPHPEncrypter(encryptable.Config{
	Key:          "base64:...",                        // raw bytes or base64: envelope
	Cipher:       "aes-256-gcm",
	PreviousKeys: []string{"old-key-32-bytes-............"},
})
db := encryptable.NewDBEncrypter(encryptable.Config{
	Key:      "0123456789abcdef", // 16 bytes for aes-128-*
	Cipher:   "aes-128-ecb",
	DBDriver: "pgsql",            // mysql (default) or pgsql / postgres / postgresql
})
```

## Configuration

| `Config` field | Env var | Description |
|----------------|---------|-------------|
| `Key` | `ENCRYPTION_KEY` | Primary key. Raw bytes or `base64:…` (decoded automatically). Length must be 32 bytes for `aes-256-*`, 16 bytes for `aes-128-*`. |
| `Cipher` | `ENCRYPTION_CIPHER` | Default `aes-256-gcm`. Whitelist: `aes-256-gcm`, `aes-256-cbc`, `aes-128-gcm`, `aes-128-cbc`, `aes-256-ecb`, `aes-128-ecb` (case-insensitive). |
| `PreviousKeys` | `ENCRYPTION_PREVIOUS_KEYS` | Retired keys tried for decrypt after the primary, in order. Env accepts comma-separated (`k1,k2`) or a JSON array (`["k1","k2"]`). |
| `DBDriver` | `ENCRYPTION_DB_DRIVER` | SQL dialect for `DecryptSQL`: `mysql` (default) or `pgsql` / `postgres` / `postgresql`. |

Helpers:

- `ConfigFromEnv() Config` — builds a `Config` from the env vars above.
- `ParsePreviousKeys(raw string) []string` — parses the comma-separated or JSON-array form.
- `Configure(cfg Config)` — sets the package-level config for `PHP()` / `DB()`. Calling `Configure` with a zero `Config` disables env fallback. Until `Configure` is called, `PHP()` / `DB()` read `ConfigFromEnv()`.
- `PHP() *PHPEncrypter`, `DB() *DBEncrypter`, `IsEncrypted(value any) bool` — package-level facade.

## Application encryption (`PHPEncrypter`)

```go
enc := encryptable.NewPHPEncrypter(encryptable.Config{Key: key, Cipher: "aes-256-gcm"})

// Serialization envelope (default in PHP): supports string, integers, floats, bool, nil.
ct, err := enc.Encrypt(42, true)                  // "integer:42" inside the payload
value, err := enc.Decrypt(ct, true, true)         // int64(42)

// Raw string mode: scalar values are stored verbatim (no envelope).
ct, err = enc.Encrypt("secret", false)
raw, err := enc.Decrypt(ct, false, true)          // "secret"

// Key rotation: decrypt with any ring key, re-encrypt with the primary.
rotated, err := enc.RotateToCurrentKey(ct, false)

// Cheap format check: strict base64 + \x01/\x02 marker + minimum length.
ok := enc.IsEncrypted(ct)
cipherName := enc.Cipher()                        // normalized lowercase cipher
```

### Methods

| Method | Notes |
|--------|-------|
| `Encrypt(value any, serialize bool) (string, error)` | `nil` returns `""`. Already-encrypted payloads that authenticate with the ring are returned unchanged (no double encryption). With `serialize=false` accepts string, bool, numeric kinds and `fmt.Stringer`; other types return `ErrSerialization`. |
| `Decrypt(payload string, unserialize, strict bool) (any, error)` | Non-strict: undecodable/undecryptable input is returned unchanged. Strict: returns `ErrDecrypt`. Config errors always propagate. `unserialize=true` decodes the envelope (integers → `int64`, floats → `float64`). |
| `RotateToCurrentKey(payload string, serialize bool) (string, error)` | Non-encrypted payloads are returned unchanged; legacy V0 payloads are authenticated and migrated to the current format. |
| `IsEncrypted(value any) bool` | Format-only check; runs no crypto. |
| `Cipher() string` | Normalized cipher, or `""` when the config is invalid. |

### Payload formats

All payloads are standard base64 of:

- **V2 (AEAD, e.g. `aes-*-gcm`)**: `\x02 || iv(12) || tag(16) || ciphertext || hmac(32)`
- **V1 (non-AEAD)**: `\x01 || iv(16 for CBC, 0 for ECB) || ciphertext || hmac(32)`
- **V0 (legacy, decrypt only)**: prefixless non-AEAD ciphertext; never flagged by `IsEncrypted` but accepted by `Decrypt` and migrated by `RotateToCurrentKey`.

Details:

- Plaintext is prefixed with the dirty bit `crypt:` before encryption and stripped on decrypt.
- HMAC key: `SHA256(key || ":hmac")`; V2 HMAC covers `iv || tag || ciphertext`, V1 covers `iv || ciphertext`.
- AEAD tag length 16 bytes; CBC/ECB use PKCS#7 padding.
- Decryption tries the primary key first, then `PreviousKeys` in order; a plaintext is accepted only when it starts with `crypt:`.
- `Encrypt(nil, …)` returns `""`; `""` is not ciphertext, so `Decrypt("", …, true)` returns `ErrDecrypt`. Handle SQL `NULL` before calling the encrypter.

## Database encryption (`DBEncrypter`)

Deterministic ciphertext so encrypted columns stay queryable:

```
base64( HMAC-SHA256(plaintext, SHA256(key || ":hmac")) || AES-ECB-PKCS7(plaintext) )
```

```go
db := encryptable.NewDBEncrypter(encryptable.Config{Key: key, Cipher: "aes-256-ecb"})

stored, err := db.Encrypt("value to compare", false) // deterministic: same plaintext → same ciphertext
sql, err := db.DecryptSQL("email")                   // SQL fragment for SELECT / WHERE
ok := db.IsEncrypted(stored)
```

| Method | Notes |
|--------|-------|
| `Encrypt(value any, serialize bool) (string, error)` | `nil` returns `""`. Same envelope rules as `PHPEncrypter`. Deterministic; the AES variant follows the key size (`aes-128-*` → AES-128-ECB, else AES-256-ECB). |
| `DecryptSQL(column string) (string, error)` | Returns the dialect-appropriate SQL that strips the 32-byte HMAC and decrypts the column. `column` must match `^[A-Za-z_][A-Za-z0-9_.]*$`, else `ErrInvalidColumn`. |
| `IsEncrypted(value any) bool` | Cheap heuristic: strict base64, at least 33 bytes decoded, first byte not `\x01`/`\x02`. It can return false for a valid DB ciphertext whose first HMAC byte is `\x01`/`\x02`, and true for base64-looking plaintext; `Encrypt` verifies the HMAC itself before skipping re-encryption, so do not use this for correctness decisions. |
| `Cipher() string` | Normalized cipher, or `""` when invalid. |

SQL fragments (key embedded as hex):

- **MySQL**: `CONVERT( SUBSTRING( AES_DECRYPT( FROM_BASE64(col), UNHEX('<hex>') ), 33 ) USING 'UTF8' )`
- **PostgreSQL**: `substring( convert_from( decrypt( decode(col, 'base64'), decode('<hex>', 'hex'), 'aes-ecb' ), 'UTF8' ) from 33 )`

Notes:

- The DB format is **not interchangeable** with `PHPEncrypter` payloads — never mix both in one column.
- `DecryptSQL` embeds the primary key as hex in the SQL text. Never log the returned fragment (query logs, slow logs, ORM debug output); treat it like the key itself.
- SQL fragments use the **primary key only**. `PreviousKeys` is used only for double-encryption detection; rotate DB columns with an app-side re-encrypt pipeline.
- MySQL: set `block_encryption_mode` to `aes-128-ecb` or `aes-256-ecb` to match the key size. PostgreSQL: pgcrypto selects AES from the key length (`'aes-ecb'` is explicit).

## Serializer

`Serialize(value any) (string, error)` / `Unserialize(payload string) (any, error)` implement the envelope shared with PHP:

| Value | Serialized | Unserialized |
|-------|------------|--------------|
| string | `string:…` | `string` |
| integers | `integer:42` | `int64` |
| floats | `double:3.0`, `double:1.0E+25`, `double:INF`, `double:NAN` | `float64` |
| bool | `boolean:1` / `boolean:0` | `bool` |
| nil | `NULL:` | `nil` |

Float formatting matches PHP's `var_export` (shortest round-trip, decimal point or exponent always present), so deterministic DB ciphertexts of floats are byte-identical across Go and PHP. Raw mode (`serialize=false`) follows PHP's `(string)` cast (precision 14, e.g. `1.0E+16`, `9.9E-5`). Unsigned integers above `math.MaxInt64` return `ErrSerialization`.

## Errors

| Sentinel | Meaning |
|----------|---------|
| `ErrDecrypt` | Payload cannot be decoded or authenticated (strict mode). |
| `ErrEncrypt` | Encryption failed. |
| `ErrMissingKey` | Key is missing, invalid base64, or the wrong length (primary or previous). |
| `ErrMissingCipher` | Unsupported or missing cipher. |
| `ErrSerialization` | Value cannot enter the serialization envelope. |
| `ErrUnserialization` | Serialized envelope is malformed. |
| `ErrInvalidColumn` | DB column reference fails identifier validation. |

Use `errors.Is(err, encryptable.ErrDecrypt)` etc.

## Compatibility with the PHP package

- Payload formats (`\x01`/`\x02`/V0), HMAC derivation, dirty bit, serialization envelope and DB format match `erikwang2013/encryptable` byte-for-byte.
- Go can decrypt payloads produced by PHP and PHP can decrypt payloads produced by Go; DB ciphertexts are identical for identical inputs.
- Not ported (PHP-framework specific): Eloquent cast `Encryptable`, Laravel validation rules (`UniqueEncrypted`, `ExistsEncrypted`), Laravel/Webman/Hyperf/ThinkPHP bridges, Composer plugin, mascot. Go has no equivalent framework layer; use `PHPEncrypter` / `DBEncrypter` directly.

## Development

```bash
go vet ./...
go test -race -cover ./...
```

## License

This project is released under the [MIT License](LICENSE).

You may use, copy, modify, merge, publish, distribute, sublicense and sell copies of the software, including commercial use, provided the copyright notice and this permission notice are included in all copies or substantial portions of the software. The software is provided "as is", without warranty of any kind, express or implied; see [LICENSE](LICENSE) for the full text.
