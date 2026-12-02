package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "logs")
	in := Meta{RunID: "go-1", TestCase: "PACE-mse-set-at-6fff", Library: "gmrtd", Variant: "default"}
	if err := WriteJSON(dir, in.RunID, in); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "go-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out Meta
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %+v want %+v", out, in)
	}
}

func TestWriteJSONErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(filepath.Join(file, "sub"), "x", 1); err == nil {
		t.Fatal("a log directory under a file: want an error")
	}
	if err := WriteJSON(t.TempDir(), "x", make(chan int)); err == nil {
		t.Fatal("a value JSON cannot encode: want an error")
	}
}
