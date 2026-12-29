// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import "errors"

var (
	// ErrDecrypt is returned when a payload cannot be decoded or authenticated.
	ErrDecrypt = errors.New("decryption failed")
	// ErrEncrypt is returned when encryption fails.
	ErrEncrypt = errors.New("encryption failed")
	// ErrMissingKey is returned when the key is absent, malformed or the wrong length.
	ErrMissingKey = errors.New("no encryption key has been specified")
	// ErrMissingCipher is returned when the cipher is unsupported.
	ErrMissingCipher = errors.New("no encryption cipher has been specified")
	// ErrSerialization is returned when a value cannot enter the serialization envelope.
	ErrSerialization = errors.New("the given value cannot be serialized")
	// ErrUnserialization is returned when a serialized envelope is malformed.
	ErrUnserialization = errors.New("the given value cannot be unserialized")
	// ErrInvalidColumn is returned when a DB column reference fails identifier validation.
	ErrInvalidColumn = errors.New("invalid DB column reference")
)
