package runid

import (
	"regexp"
	"testing"
)

func TestNew(t *testing.T) {
	format := regexp.MustCompile(`^go-\d{8}T\d{6}\.\d{6}Z-\d{6}$`)
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := New("go")
		if !format.MatchString(id) {
			t.Fatalf("run_id %q does not match {prefix}-{utc}-{counter}", id)
		}
		if seen[id] {
			t.Fatalf("run_id %q repeated", id)
		}
		seen[id] = true
	}
}
