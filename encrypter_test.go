// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"errors"
	"math"
	"strings"
	"testing"
)

type testStringer struct{}

func (testStringer) String() string { return "from-stringer" }

func TestPreparePlaintextRawMode(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{"abc", "abc"},
		{true, "1"},
		{false, ""},
		{int(-7), "-7"},
		{int64(42), "42"},
		{uint(5), "5"},
		{uint64(8), "8"},
		{float32(3.5), "3.5"},
		{3.14, "3.14"},
		{runtimeSum(0.1, 0.2), "0.3"},
		{1e16, "1.0E+16"},
		{9.9e-5, "9.9E-5"},
		{negZero(), "-0"},
		{math.Inf(1), "INF"},
		{math.Inf(-1), "-INF"},
		{math.NaN(), "NAN"},
		{testStringer{}, "from-stringer"},
	}
	for _, tc := range cases {
		got, err := preparePlaintext(tc.value, false)
		if err != nil || got != tc.want {
			t.Errorf("preparePlaintext(%T(%v), false) = %q, %v; want %q", tc.value, tc.value, got, err, tc.want)
		}
	}

	for _, bad := range []any{nil, []string{"x"}, map[string]int{"a": 1}} {
		_, err := preparePlaintext(bad, false)
		if !errors.Is(err, ErrSerialization) {
			t.Errorf("preparePlaintext(%T, false) error = %v, want ErrSerialization", bad, err)
		} else if !strings.Contains(err.Error(), "need the serialization envelope") {
			t.Errorf("preparePlaintext(%T, false) message = %v", bad, err)
		}
	}
}

func TestCipherOnInvalidAndValidConfig(t *testing.T) {
	if got := makePHP(testKey16, "des-ecb").Cipher(); got != "" {
		t.Errorf("PHP Cipher() = %q, want empty", got)
	}
	if got := makeDB(testKey16, "des-ecb").Cipher(); got != "" {
		t.Errorf("DB Cipher() = %q, want empty", got)
	}
	if got := makePHP(testKey16, "aes-128-ecb").Cipher(); got != "aes-128-ecb" {
		t.Errorf("PHP Cipher() = %q", got)
	}
	if got := makeDB(testKey32, "AES-256-GCM").Cipher(); got != "aes-256-gcm" {
		t.Errorf("DB Cipher() = %q", got)
	}
}
