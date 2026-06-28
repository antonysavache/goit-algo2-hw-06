package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExtractIP(t *testing.T) {
	ip, ok := extractIP(`10.0.0.1 - - [01/Jan/2026] "GET / HTTP/1.1" 200`)
	if !ok || ip != "10.0.0.1" {
		t.Fatalf("expected valid IPv4, got %q, %v", ip, ok)
	}

	if _, ok := extractIP("invalid line without address"); ok {
		t.Fatal("expected invalid line to be ignored")
	}

	if _, ok := extractIP("999.0.0.1 invalid ip"); ok {
		t.Fatal("expected malformed IPv4 to be ignored")
	}
}

func TestCountingMethods(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	content := `10.0.0.1 - - [01/Jan/2026] "GET / HTTP/1.1" 200
invalid line
10.0.0.2 - - [01/Jan/2026] "GET /login HTTP/1.1" 200
10.0.0.1 - - [01/Jan/2026] "GET /profile HTTP/1.1" 200
999.999.999.999 malformed
10.0.0.3 - - [01/Jan/2026] "GET /api HTTP/1.1" 200
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	exact, err := CountUniqueExact(path)
	if err != nil {
		t.Fatal(err)
	}
	if exact != 3 {
		t.Fatalf("expected exact count 3, got %d", exact)
	}

	estimated, err := CountUniqueHyperLogLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if estimated < 2 || estimated > 4 {
		t.Fatalf("expected HLL estimate near 3, got %f", estimated)
	}
}
