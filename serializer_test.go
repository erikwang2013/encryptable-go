// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"errors"
	"math"
	"testing"
)

func runtimeSum(a, b float64) float64 { return a + b }

func negZero() float64 { return math.Copysign(0, -1) }

func TestSerializeScalarFormats(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{"hello", "string:hello"},
		{42, "integer:42"},
		{int64(-7), "integer:-7"},
		{3.14, "double:3.14"},
		{true, "boolean:1"},
		{false, "boolean:0"},
		{nil, "NULL:"},
	}
	for _, tc := range cases {
		got, err := Serialize(tc.value)
		if err != nil {
			t.Fatalf("Serialize(%v) error: %v", tc.value, err)
		}
		if got != tc.want {
			t.Errorf("Serialize(%v) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestUnserializeScalars(t *testing.T) {
	if got, err := Unserialize("string:hello"); err != nil || got != "hello" {
		t.Fatalf("string: %v %v", got, err)
	}
	if got, err := Unserialize("integer:42"); err != nil || got != int64(42) {
		t.Fatalf("integer: %v (%T) %v", got, got, err)
	}
	if got, err := Unserialize("double:3.14"); err != nil || got != float64(3.14) {
		t.Fatalf("double: %v %v", got, err)
	}
	if got, err := Unserialize("double:3"); err != nil || got != float64(3) {
		t.Fatalf("double int form: %v %v", got, err)
	}
	if got, err := Unserialize("boolean:1"); err != nil || got != true {
		t.Fatalf("boolean true: %v %v", got, err)
	}
	if got, err := Unserialize("boolean:0"); err != nil || got != false {
		t.Fatalf("boolean false: %v %v", got, err)
	}
	if got, err := Unserialize("NULL:"); err != nil || got != nil {
		t.Fatalf("NULL: %v %v", got, err)
	}
}

func TestSerializeRejectsUnsupportedTypes(t *testing.T) {
	for _, value := range []any{[]string{"array"}, map[string]int{"a": 1}, struct{}{}, make(chan int)} {
		if _, err := Serialize(value); !errors.Is(err, ErrSerialization) {
			t.Errorf("Serialize(%T) error = %v, want ErrSerialization", value, err)
		}
	}
}

func TestUnserializeRejectsMalformedPayloads(t *testing.T) {
	for _, payload := range []string{"no-colon", "array:1", "float:1.5", "object:stdClass", "resource:x"} {
		if _, err := Unserialize(payload); !errors.Is(err, ErrUnserialization) {
			t.Errorf("Unserialize(%q) error = %v, want ErrUnserialization", payload, err)
		}
	}
}

func TestUnserializePreservesColonsAndNullValue(t *testing.T) {
	if got, err := Unserialize("string:a:b"); err != nil || got != "a:b" {
		t.Fatalf("colon value: %v %v", got, err)
	}
	if got, err := Unserialize("string:http://x:8080"); err != nil || got != "http://x:8080" {
		t.Fatalf("url value: %v %v", got, err)
	}
	if got, err := Unserialize("NULL:anything"); err != nil || got != nil {
		t.Fatalf("NULL ignores value: %v %v", got, err)
	}
}

func TestUnserializeNonNumericIntegerCoercesToZero(t *testing.T) {
	if got, err := Unserialize("integer:abc"); err != nil || got != int64(0) {
		t.Fatalf("got %v %v, want int64(0)", got, err)
	}
	if got, err := Unserialize("integer:12abc"); err != nil || got != int64(12) {
		t.Fatalf("got %v %v, want int64(12)", got, err)
	}
}

func TestFloatFormattingMatchesPHP(t *testing.T) {
	cases := []struct {
		value float64
		want  string
	}{
		{runtimeSum(0.1, 0.2), "double:0.30000000000000004"},
		{3.14, "double:3.14"},
		{3.0, "double:3.0"},
		{0.0, "double:0.0"},
		{negZero(), "double:-0.0"},
		{42.0, "double:42.0"},
		{100000.0, "double:100000.0"},
		{1e16, "double:10000000000000000.0"},
		{1e17, "double:1.0E+17"},
		{1e25, "double:1.0E+25"},
		{1e-4, "double:0.0001"},
		{9.9e-5, "double:9.9E-5"},
		{1.5e-7, "double:1.5E-7"},
		{123456789012345.0, "double:123456789012345.0"},
		{123456789012345.67, "double:123456789012345.67"},
		{1.0000000000000002, "double:1.0000000000000002"},
		{math.Inf(1), "double:INF"},
		{math.Inf(-1), "double:-INF"},
		{math.NaN(), "double:NAN"},
	}
	for _, tc := range cases {
		got, err := Serialize(tc.value)
		if err != nil {
			t.Fatalf("Serialize(%v) error: %v", tc.value, err)
		}
		if got != tc.want {
			t.Errorf("Serialize(%v) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestRoundTripThroughSerialize(t *testing.T) {
	values := []any{"s", 7, 1.5, true, false, nil}
	for _, value := range values {
		serialized, err := Serialize(value)
		if err != nil {
			t.Fatalf("Serialize(%v): %v", value, err)
		}
		if _, err := Unserialize(serialized); err != nil {
			t.Fatalf("Unserialize(%q): %v", serialized, err)
		}
	}
}

func TestFloatRoundtripKeepsFullPrecision(t *testing.T) {
	values := []float64{runtimeSum(0.1, 0.2), 1.0000000000000002, 1e25, 1e-5, negZero()}
	for _, value := range values {
		serialized, err := Serialize(value)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unserialize(serialized)
		if err != nil {
			t.Fatal(err)
		}
		f, ok := got.(float64)
		if !ok || f != value {
			t.Errorf("roundtrip %v through %q gave %v", value, serialized, got)
		}
		if value == 0 && math.Signbit(f) != math.Signbit(value) {
			t.Errorf("roundtrip lost negative zero sign via %q", serialized)
		}
	}
}

func TestSpecialFloatsUnserialize(t *testing.T) {
	if got, _ := Unserialize("double:INF"); !math.IsInf(got.(float64), 1) {
		t.Errorf("INF: %v", got)
	}
	if got, _ := Unserialize("double:-INF"); !math.IsInf(got.(float64), -1) {
		t.Errorf("-INF: %v", got)
	}
	if got, _ := Unserialize("double:NAN"); !math.IsNaN(got.(float64)) {
		t.Errorf("NAN: %v", got)
	}
}

func TestUnserializePHPFixtures(t *testing.T) {
	if got, _ := Unserialize("double:0.30000000000000004"); got != runtimeSum(0.1, 0.2) {
		t.Errorf("double fixture: %v", got)
	}
	if got, _ := Unserialize("double:3.0"); got != float64(3) {
		t.Errorf("3.0 fixture: %v", got)
	}
	if got, _ := Unserialize("double:-0.0"); !math.Signbit(got.(float64)) {
		t.Errorf("-0.0 fixture lost sign: %v", got)
	}
	if got, _ := Unserialize("double:1.0E+25"); got != float64(1e25) {
		t.Errorf("1.0E+25 fixture: %v", got)
	}
}

func TestSerializeUintBoundaries(t *testing.T) {
	got, err := Serialize(uint64(1<<63 - 1))
	if err != nil || got != "integer:9223372036854775807" {
		t.Fatalf("max int64 as uint: %q, %v", got, err)
	}
	if _, err := Serialize(uint64(1) << 63); !errors.Is(err, ErrSerialization) {
		t.Fatalf("uint64 overflow error = %v, want ErrSerialization", err)
	}
	if got, err := Serialize(uint(7)); err != nil || got != "integer:7" {
		t.Fatalf("uint: %q, %v", got, err)
	}
}

func TestUnserializeCoercions(t *testing.T) {
	if got, err := Unserialize("double:abc"); err != nil || got != float64(0) {
		t.Fatalf("double:abc = %v, %v", got, err)
	}
	if got, err := Unserialize("double:12.5abc"); err != nil || got != float64(12.5) {
		t.Fatalf("double:12.5abc = %v, %v", got, err)
	}
}
