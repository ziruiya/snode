package diagnostics

import (
	"strings"
	"testing"
)

// F-N-05-22: deeply nested JSON must be rejected, not recurse to stack exhaustion.
func TestFixR2P2014RejectDuplicateJSONKeysDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	if err := rejectDuplicateJSONKeys([]byte(deep)); err == nil {
		t.Fatal("expected depth-limit error for 5000-deep nesting")
	}
	shallow := `{"a":[1,{"b":2}]}`
	if err := rejectDuplicateJSONKeys([]byte(shallow)); err != nil {
		t.Fatalf("shallow JSON rejected: %v", err)
	}
	dup := `{"a":1,"a":2}`
	if err := rejectDuplicateJSONKeys([]byte(dup)); err == nil {
		t.Fatal("duplicate key no longer detected")
	}
}
