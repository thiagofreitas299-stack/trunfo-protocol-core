package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	ErrUnsafeUnicode = errors.New("jcs: disallowed invisible or bidirectional unicode character")
	ErrInvalidJSON   = errors.New("jcs: invalid JSON input")
	ErrNonFiniteNum  = errors.New("jcs: non-finite number not allowed in RFC 8785")
)

// ValidateUnicode rejects invisible format characters, bidirectional overrides/isolates,
// and disallowed control characters that can spoof signed JSON payloads.
func ValidateUnicode(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 sequence", ErrUnsafeUnicode)
	}
	for i, r := range s {
		if isUnsafeRune(r) {
			return fmt.Errorf("%w: U+%04X at byte offset %d", ErrUnsafeUnicode, r, i)
		}
	}
	return nil
}

func isUnsafeRune(r rune) bool {
	// Bidirectional control and isolate characters (Trojan Source / CVE-2021-42574)
	switch {
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x061C || r == 0x200E || r == 0x200F:
		return true
	// Zero-width and invisible format characters
	case r >= 0x200B && r <= 0x200D:
		return true
	case r == 0x2060 || r == 0xFEFF || r == 0x00AD || r == 0x034F || r == 0x180E:
		return true
	// Disallowed C0/C1 control characters (allow tab, LF, CR in JSON strings)
	case r < 0x20 && r != '\t' && r != '\n' && r != '\r':
		return true
	case r >= 0x7F && r <= 0x9F:
		return true
	// Any other Unicode Cf format character
	case unicode.Is(unicode.Cf, r):
		return true
	}
	return false
}

// Canonicalize marshals any Go value into RFC 8785 canonical JSON bytes,
// rejecting unsafe Unicode characters across all keys and string values.
func Canonicalize(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return CanonicalizeBytes(raw)
}

// CanonicalizeBytes parses raw JSON bytes and emits RFC 8785 canonical JSON.
func CanonicalizeBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing tokens", ErrInvalidJSON)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		if err := ValidateUnicode(x); err != nil {
			return err
		}
		writeJSONString(buf, x)
	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return ErrNonFiniteNum
		}
		if f == 0 {
			buf.WriteByte('0')
		} else {
			// ES6/RFC 8785 minimal round-trip representation for IEEE-754 float64
			buf.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
		}
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return ErrNonFiniteNum
		}
		if x == 0 {
			buf.WriteByte('0')
		} else {
			buf.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
		}
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			if err := ValidateUnicode(k); err != nil {
				return err
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported type %T", ErrInvalidJSON, v)
	}
	return nil
}

// lessUTF16 orders strings by UTF-16 code units as required by RFC 8785 Section 3.2.3.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	minLen := len(ua)
	if len(ub) < minLen {
		minLen = len(ub)
	}
	for i := 0; i < minLen; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeJSONString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, "\\u%04x", r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}
