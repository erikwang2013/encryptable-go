// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package encryptable

import (
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
)

var leadingNumber = regexp.MustCompile(`^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?`)

// Serialize puts a scalar into the envelope shared with the PHP package:
// "string:…", "integer:…", "double:…", "boolean:0|1", "NULL:".
// Supported types are string, integers, floats, bool and nil.
func Serialize(value any) (string, error) {
	if value == nil {
		return "NULL:", nil
	}

	switch v := value.(type) {
	case string:
		return "string:" + v, nil
	case bool:
		if v {
			return "boolean:1", nil
		}
		return "boolean:0", nil
	case float32:
		return "double:" + formatDouble(float64(v)), nil
	case float64:
		return "double:" + formatDouble(v), nil
	}

	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return "integer:" + strconv.FormatInt(rv.Int(), 10), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if rv.Uint() > 1<<63-1 {
			return "", fmt.Errorf("%w: integer %d overflows int64", ErrSerialization, rv.Uint())
		}
		return "integer:" + strconv.FormatUint(rv.Uint(), 10), nil
	}

	return "", fmt.Errorf("%w: unsupported type %T", ErrSerialization, value)
}

// Unserialize decodes a serialized envelope. Integers decode to int64,
// doubles to float64, booleans to bool and "NULL:" to nil.
func Unserialize(payload string) (any, error) {
	valueType, value, ok := strings.Cut(payload, ":")
	if !ok {
		return nil, fmt.Errorf("%w: missing type separator", ErrUnserialization)
	}

	switch valueType {
	case "NULL":
		return nil, nil
	case "string":
		return value, nil
	case "boolean":
		return value != "" && value != "0", nil
	case "integer":
		return phpParseInt(value), nil
	case "double":
		return phpParseFloat(value), nil
	default:
		return nil, fmt.Errorf("%w: unsupported type [%s]", ErrUnserialization, valueType)
	}
}

// formatDouble mirrors PHP's var_export($float, true) (shortest round-trip,
// scientific when the decimal point is outside -3..17, always with a decimal
// point or exponent). Byte parity matters for deterministic DB ciphertexts.
func formatDouble(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NAN"
	case math.IsInf(f, 1):
		return "INF"
	case math.IsInf(f, -1):
		return "-INF"
	}

	sign := ""
	if math.Signbit(f) {
		sign = "-"
		f = math.Abs(f)
	}
	if f == 0 {
		return sign + "0.0"
	}

	raw := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, expPart, _ := strings.Cut(raw, "e")
	exp, _ := strconv.Atoi(expPart)
	digits := strings.Replace(mantissa, ".", "", 1)
	decpt := exp + 1

	if decpt <= -4 || decpt > 17 {
		mantissa = digits[:1] + "."
		if len(digits) > 1 {
			mantissa += digits[1:]
		} else {
			mantissa += "0"
		}
		expSign := "+"
		if exp < 0 {
			expSign = "-"
			exp = -exp
		}
		return sign + mantissa + "E" + expSign + strconv.Itoa(exp)
	}

	if decpt <= 0 {
		return sign + "0." + strings.Repeat("0", -decpt) + digits
	}
	if decpt >= len(digits) {
		return sign + digits + strings.Repeat("0", decpt-len(digits)) + ".0"
	}

	return sign + digits[:decpt] + "." + digits[decpt:]
}

// formatScalarFloat mirrors PHP's (string) cast (precision=14), including
// PHP's scientific style: "1.0E+16", "9.9E-5".
func formatScalarFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NAN"
	case math.IsInf(f, 1):
		return "INF"
	case math.IsInf(f, -1):
		return "-INF"
	}

	return normalizePHPScientific(strconv.FormatFloat(f, 'G', 14, 64))
}

// normalizePHPScientific turns Go's "1E+16"/"9.9E-05" into PHP's "1.0E+16"/"9.9E-5".
func normalizePHPScientific(s string) string {
	mantissa, exp, ok := strings.Cut(s, "E")
	if !ok {
		return s
	}
	if !strings.Contains(mantissa, ".") {
		mantissa += ".0"
	}
	digits := strings.TrimLeft(exp[1:], "0")
	if digits == "" {
		digits = "0"
	}
	return mantissa + "E" + exp[:1] + digits
}

// phpParseInt mirrors settype($value, 'integer'): non-numeric strings coerce to 0.
func phpParseInt(value string) int64 {
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		return n
	}
	if m := leadingNumber.FindString(value); m != "" {
		if f, err := strconv.ParseFloat(m, 64); err == nil {
			return int64(f)
		}
	}

	return 0
}

// phpParseFloat mirrors settype($value, 'double'), including special tokens.
func phpParseFloat(value string) float64 {
	switch value {
	case "INF":
		return math.Inf(1)
	case "-INF":
		return math.Inf(-1)
	case "NAN":
		return math.NaN()
	}
	if f, err := strconv.ParseFloat(value, 64); err == nil {
		return f
	}
	if m := leadingNumber.FindString(value); m != "" {
		if f, err := strconv.ParseFloat(m, 64); err == nil {
			return f
		}
	}

	return 0
}
