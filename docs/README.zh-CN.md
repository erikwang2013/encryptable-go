**语言：** [English](../README.md) | **简体中文（本页）**

---

# encryptable-go

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)

PHP 包 [`erikwang2013/encryptable`](https://github.com/erikwang2013/encryptable) 的纯 Go 移植：面向敏感字段的可查询加密，载荷格式与 PHP 实现**逐字节兼容**。

- **应用层路径**（`PHPEncrypter`）：随机 IV、AES-GCM/CBC/ECB、HMAC-SHA256、序列化信封、密钥轮换环。
- **数据库路径**（`DBEncrypter`）：确定性 AES-ECB 密文（支持等值查询），并生成 MySQL / PostgreSQL 的 SQL 解密片段。
- **零外部依赖**：仅使用 Go 标准库（`crypto/aes`、`crypto/cipher`、`crypto/hmac`、`crypto/sha256`）。

## 环境要求

- Go 1.24.1 或更高版本。

## 安装

```bash
go get github.com/erikwang2013/encryptable-go
```

## 快速开始

```go
package main

import (
	"fmt"

	"github.com/erikwang2013/encryptable-go"
)

func main() {
	// 方式 A：代码内配置。
	encryptable.Configure(encryptable.Config{
		Key:    "0123456789abcdef0123456789abcdef", // aes-256-* 需要 32 字节
		Cipher: "aes-256-gcm",                      // 留空时的默认值
	})

	// 方式 B：无需配置；PHP() / DB() 会读取 ENCRYPTION_* 环境变量。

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

### 直接构造

```go
enc := encryptable.NewPHPEncrypter(encryptable.Config{
	Key:          "base64:...",                        // 原始字节或 base64: 前缀
	Cipher:       "aes-256-gcm",
	PreviousKeys: []string{"old-key-32-bytes-............"},
})
db := encryptable.NewDBEncrypter(encryptable.Config{
	Key:      "0123456789abcdef", // aes-128-* 需要 16 字节
	Cipher:   "aes-128-ecb",
	DBDriver: "pgsql",            // mysql（默认）或 pgsql / postgres / postgresql
})
```

## 配置

| `Config` 字段 | 环境变量 | 说明 |
|---------------|----------|------|
| `Key` | `ENCRYPTION_KEY` | 主密钥。原始字节或 `base64:…`（自动解码）。`aes-256-*` 必须为 32 字节，`aes-128-*` 必须为 16 字节。 |
| `Cipher` | `ENCRYPTION_CIPHER` | 默认 `aes-256-gcm`。白名单：`aes-256-gcm`、`aes-256-cbc`、`aes-128-gcm`、`aes-128-cbc`、`aes-256-ecb`、`aes-128-ecb`（大小写不敏感）。 |
| `PreviousKeys` | `ENCRYPTION_PREVIOUS_KEYS` | 已退役的旧密钥，解密时在主密钥之后按顺序尝试。环境变量支持逗号分隔（`k1,k2`）或 JSON 数组（`["k1","k2"]`）。 |
| `DBDriver` | `ENCRYPTION_DB_DRIVER` | `DecryptSQL` 使用的 SQL 方言：`mysql`（默认）或 `pgsql` / `postgres` / `postgresql`。 |

辅助函数：

- `ConfigFromEnv() Config` — 从上述环境变量构造 `Config`。
- `ParsePreviousKeys(raw string) []string` — 解析逗号分隔或 JSON 数组形式。
- `Configure(cfg Config)` — 设置 `PHP()` / `DB()` 使用的包级配置。传入零值 `Config` 会禁用环境变量回退。未调用 `Configure` 时，`PHP()` / `DB()` 读取 `ConfigFromEnv()`。
- `PHP() *PHPEncrypter`、`DB() *DBEncrypter`、`IsEncrypted(value any) bool` — 包级门面。

## 应用层加密（`PHPEncrypter`）

```go
enc := encryptable.NewPHPEncrypter(encryptable.Config{Key: key, Cipher: "aes-256-gcm"})

// 序列化信封（对应 PHP 的默认行为）：支持 string、整数、浮点、bool、nil。
ct, err := enc.Encrypt(42, true)                  // 载荷内部为 "integer:42"
value, err := enc.Decrypt(ct, true, true)         // int64(42)

// 原始字符串模式：标量值原样存储（不加信封）。
ct, err = enc.Encrypt("secret", false)
raw, err := enc.Decrypt(ct, false, true)          // "secret"

// 密钥轮换：用环内任意密钥解密，再用主密钥重新加密。
rotated, err := enc.RotateToCurrentKey(ct, false)

// 轻量格式检查：严格 base64 + \x01/\x02 标记 + 最小长度。
ok := enc.IsEncrypted(ct)
cipherName := enc.Cipher()                        // 规范化的小写 cipher
```

### 方法说明

| 方法 | 说明 |
|------|------|
| `Encrypt(value any, serialize bool) (string, error)` | `nil` 返回 `""`。已加密且能被密钥环认证的载荷原样返回（避免二次加密）。`serialize=false` 时接受 string、bool、数值类型和 `fmt.Stringer`，其他类型返回 `ErrSerialization`。 |
| `Decrypt(payload string, unserialize, strict bool) (any, error)` | 非严格模式：无法解码/解密的输入原样返回。严格模式：返回 `ErrDecrypt`。配置错误始终向上返回。`unserialize=true` 解码信封（整数 → `int64`，浮点 → `float64`）。 |
| `RotateToCurrentKey(payload string, serialize bool) (string, error)` | 非加密载荷原样返回；V0 遗留载荷会被认证并迁移为当前格式。 |
| `IsEncrypted(value any) bool` | 仅做格式检查，不执行加解密。 |
| `Cipher() string` | 规范化后的 cipher；配置无效时返回 `""`。 |

### 载荷格式

所有载荷均为以下字节串的标准 base64：

- **V2（AEAD，如 `aes-*-gcm`）**：`\x02 || iv(12) || tag(16) || ciphertext || hmac(32)`
- **V1（非 AEAD）**：`\x01 || iv(CBC 为 16，ECB 为 0) || ciphertext || hmac(32)`
- **V0（遗留，仅解密）**：无前缀的非 AEAD 密文；`IsEncrypted` 不会识别，但 `Decrypt` 可解密，`RotateToCurrentKey` 可迁移。

细节：

- 加密前明文加上 `crypt:` 脏位，解密后剥离。
- HMAC 密钥：`SHA256(key || ":hmac")`；V2 的 HMAC 覆盖 `iv || tag || ciphertext`，V1 覆盖 `iv || ciphertext`。
- AEAD tag 长度 16 字节；CBC/ECB 使用 PKCS#7 填充。
- 解密先尝试主密钥，再按顺序尝试 `PreviousKeys`；只有明文以 `crypt:` 开头才视为解密成功。
- `Encrypt(nil, …)` 返回 `""`；`""` 不是密文，`Decrypt("", …, true)` 会返回 `ErrDecrypt`。SQL `NULL` 请在调用加密器之前单独处理。

## 数据库加密（`DBEncrypter`）

密文具有确定性，加密列仍可做等值查询：

```
base64( HMAC-SHA256(plaintext, SHA256(key || ":hmac")) || AES-ECB-PKCS7(plaintext) )
```

```go
db := encryptable.NewDBEncrypter(encryptable.Config{Key: key, Cipher: "aes-256-ecb"})

stored, err := db.Encrypt("value to compare", false) // 确定性：相同明文 → 相同密文
sql, err := db.DecryptSQL("email")                   // 用于 SELECT / WHERE 的 SQL 片段
ok := db.IsEncrypted(stored)
```

| 方法 | 说明 |
|------|------|
| `Encrypt(value any, serialize bool) (string, error)` | `nil` 返回 `""`。信封规则与 `PHPEncrypter` 相同。确定性加密；AES 位数由密钥长度决定（`aes-128-*` → AES-128-ECB，其余 → AES-256-ECB）。 |
| `DecryptSQL(column string) (string, error)` | 返回当前方言下剥离 32 字节 HMAC 并解密该列的 SQL 片段。`column` 必须匹配 `^[A-Za-z_][A-Za-z0-9_.]*$`，否则返回 `ErrInvalidColumn`。 |
| `IsEncrypted(value any) bool` | 轻量启发式：严格 base64、解码后至少 33 字节、首字节不是 `\x01`/`\x02`。有效 DB 密文的首个 HMAC 字节为 `\x01`/`\x02` 时可能误报 false，形似 base64 的明文可能误报 true；`Encrypt` 会自行校验 HMAC 后再跳过二次加密，因此不要用它做正确性判断。 |
| `Cipher() string` | 规范化后的 cipher；配置无效时返回 `""`。 |

SQL 片段（密钥以十六进制内嵌）：

- **MySQL**：`CONVERT( SUBSTRING( AES_DECRYPT( FROM_BASE64(col), UNHEX('<hex>') ), 33 ) USING 'UTF8' )`
- **PostgreSQL**：`substring( convert_from( decrypt( decode(col, 'base64'), decode('<hex>', 'hex'), 'aes-ecb' ), 'UTF8' ) from 33 )`

注意：

- DB 格式与 `PHPEncrypter` 载荷**不可混用**——同一列不要混存两种格式。
- `DecryptSQL` 会把主密钥以十六进制嵌入 SQL 文本。切勿记录返回的片段（查询日志、慢日志、ORM 调试输出）；请像对待密钥一样对待它。
- SQL 片段只使用**主密钥**。`PreviousKeys` 仅用于二次加密检测；DB 列轮换请在应用侧重新加密并写回。
- MySQL：将 `block_encryption_mode` 设为 `aes-128-ecb` 或 `aes-256-ecb` 以匹配密钥长度。PostgreSQL：pgcrypto 按密钥长度选择 AES 变体（片段中显式指定 `'aes-ecb'`）。

## 序列化信封

`Serialize(value any) (string, error)` / `Unserialize(payload string) (any, error)` 实现与 PHP 共用的信封：

| 值类型 | 序列化结果 | 反序列化类型 |
|--------|------------|--------------|
| string | `string:…` | `string` |
| 整数 | `integer:42` | `int64` |
| 浮点 | `double:3.0`、`double:1.0E+25`、`double:INF`、`double:NAN` | `float64` |
| bool | `boolean:1` / `boolean:0` | `bool` |
| nil | `NULL:` | `nil` |

浮点格式与 PHP 的 `var_export` 一致（最短可往返表示，始终带小数点或指数），因此浮点值的 DB 确定性密文在 Go 与 PHP 之间逐字节一致。原始模式（`serialize=false`）遵循 PHP 的 `(string)` 转换（precision 14，如 `1.0E+16`、`9.9E-5`）。超过 `math.MaxInt64` 的无符号整数返回 `ErrSerialization`。

## 错误类型

| 哨兵错误 | 含义 |
|----------|------|
| `ErrDecrypt` | 载荷无法解码或认证（严格模式）。 |
| `ErrEncrypt` | 加密失败。 |
| `ErrMissingKey` | 密钥缺失、base64 非法或长度不符（主密钥或旧密钥）。 |
| `ErrMissingCipher` | cipher 缺失或不在白名单内。 |
| `ErrSerialization` | 值无法进入序列化信封。 |
| `ErrUnserialization` | 序列化信封格式非法。 |
| `ErrInvalidColumn` | 数据库列引用未通过标识符校验。 |

使用 `errors.Is(err, encryptable.ErrDecrypt)` 等方式判断。

## 与 PHP 包的兼容性

- 载荷格式（`\x01`/`\x02`/V0）、HMAC 派生、脏位、序列化信封和 DB 格式均与 `erikwang2013/encryptable` 逐字节一致。
- Go 可以解密 PHP 生成的载荷，PHP 也可以解密 Go 生成的载荷；相同输入的 DB 密文完全一致。
- 未移植（PHP 框架专属）：Eloquent Cast `Encryptable`、Laravel 校验规则（`UniqueEncrypted`、`ExistsEncrypted`）、Laravel/Webman/Hyperf/ThinkPHP 桥接、Composer 插件、项目宠物。Go 没有对应框架层，直接使用 `PHPEncrypter` / `DBEncrypter` 即可。

## 开发

```bash
go vet ./...
go test -race -cover ./...
```

## 许可证

本项目基于 [MIT 许可证](../LICENSE) 开源。

你可以自由使用、复制、修改、合并、发布、分发、再许可和销售本软件的副本（包括商业用途），条件是所有副本或重要部分都保留版权声明和本许可声明。本软件按“原样”提供，不附带任何明示或暗示的担保；完整条款见 [LICENSE](../LICENSE)。
