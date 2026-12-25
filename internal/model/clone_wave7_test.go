package model

import "testing"

// R2-P3-034 out-of-scope item 2 (wave7-t2c): clone helpers preserve
// the nil/empty distinction — nil clones to nil, empty non-nil
// clones to empty non-nil (the correctedrule for nested collections).
func TestWave7CloneNilEmptyDistinction(t *testing.T) {
	if got := cloneStringSlice(nil); got != nil {
		t.Fatalf("cloneStringSlice(nil) = %v, want nil", got)
	}
	if got := cloneStringSlice([]string{}); got == nil || len(got) != 0 {
		t.Fatalf("cloneStringSlice(empty) = %v, want empty non-nil", got)
	}
	if got := cloneMapSlice(nil); got != nil {
		t.Fatalf("cloneMapSlice(nil) = %v, want nil", got)
	}
	if got := cloneMapSlice([]map[string]any{}); got == nil || len(got) != 0 {
		t.Fatalf("cloneMapSlice(empty) = %v, want empty non-nil", got)
	}
	if got := cloneAnyMap(nil); got != nil {
		t.Fatalf("cloneAnyMap(nil) = %v, want nil", got)
	}
	if got := cloneAnyMap(map[string]any{}); got == nil || len(got) != 0 {
		t.Fatalf("cloneAnyMap(empty) = %v, want empty non-nil", got)
	}
	// Non-empty clones remain independent copies.
	src := []string{"a"}
	out := cloneStringSlice(src)
	out[0] = "b"
	if src[0] != "a" {
		t.Fatal("cloneStringSlice shares backing array with source")
	}
}
