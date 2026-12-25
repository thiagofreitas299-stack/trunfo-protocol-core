package jcs

import (
	"errors"
	"testing"
)

func TestCanonicalizeDeterministicKeyOrder(t *testing.T) {
	in1 := map[string]any{
		"z": 1,
		"a": "hello",
		"m": map[string]any{"b": true, "a": []any{3, 2, 1}},
	}
	in2 := map[string]any{
		"m": map[string]any{"a": []any{3, 2, 1}, "b": true},
		"a": "hello",
		"z": 1,
	}
	c1, err := Canonicalize(in1)
	if err != nil {
		t.Fatalf("Canonicalize in1 failed: %v", err)
	}
	c2, err := Canonicalize(in2)
	if err != nil {
		t.Fatalf("Canonicalize in2 failed: %v", err)
	}
	want := `{"a":"hello","m":{"a":[3,2,1],"b":true},"z":1}`
	if string(c1) != want || string(c2) != want {
		t.Fatalf("unexpected canonical output: c1=%s c2=%s want=%s", c1, c2, want)
	}
}

func TestRejectsInvisibleAndBidiUnicode(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{"zwsp", "ok\u200Bhidden"},
		{"bidi_rlo", "safe\u202Eevil"},
		{"bidi_lri", "safe\u2066evil"},
		{"bom", "\uFEFFprefix"},
		{"control_nul", "bad\u0000byte"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize(map[string]any{"msg": tc.text})
			if !errors.Is(err, ErrUnsafeUnicode) {
				t.Fatalf("expected ErrUnsafeUnicode for %s, got %v", tc.name, err)
			}
		})
	}
}
