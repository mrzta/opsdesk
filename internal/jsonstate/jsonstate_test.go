package jsonstate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	var got map[string]int
	if there, err := ReadJSON(path, &got); there || err != nil {
		t.Error("a file that is not there:", there, err)
	}
	if err := WriteJSON(path, map[string]int{"a": 3}); err != nil {
		t.Fatal(err)
	}
	if there, err := ReadJSON(path, &got); !there || err != nil || got["a"] != 3 {
		t.Error(there, err, got)
	}
	if err := os.WriteFile(path, []byte("{not"), 0o600); err != nil {
		t.Fatal(err)
	}
	if there, err := ReadJSON(path, &got); !there || err == nil {
		t.Error("a damaged file:", there, err)
	}
	if found, _ := filepath.Glob(path + "*"); len(found) != 2 {
		t.Errorf("a damaged file is not kept, or something else is left: %v", found)
	}
}
