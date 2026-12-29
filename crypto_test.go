// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import "testing"

func TestBase64DecodeStrictMatchesPHP(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   \t\r\n", ""},
		{"aGVsbG8", "hello"},
		{"aGVsbG8=", "hello"},
		{"aGVs bG8=", "hello"},
		{"aGVsbG8=\n", "hello"},
		{"aGVsbG\t8=", "hello"},
		{"aGVsbG9", "hello"}, // non-canonical trailing bits accepted, like PHP
		{"ab", "i"},
		{"abc", "\x69\xb7"},
		{"abcd", "\x69\xb7\x1d"},
	}
	for _, tc := range valid {
		got, err := base64DecodeStrict(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("base64DecodeStrict(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"aGVsbG8==",
		"aGVsbG8===",
		"a=b",
		"aGVsbG8=x",
		"aGVsbG8=A",
		"aGVsbG8=abc",
		"a",
		"abcde",
		"====",
		"==",
		"!!",
	}
	for _, in := range invalid {
		if got, err := base64DecodeStrict(in); err == nil {
			t.Errorf("base64DecodeStrict(%q) = %q, want error", in, got)
		}
	}
}
