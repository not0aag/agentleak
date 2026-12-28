package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSkipsBinaryFilesAndReportsCount(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 1 plain text file, 1 PNG image, 1 gzip archive, 1 BOM-less UTF-16 .txt file.
	if err := os.WriteFile(filepath.Join(dir, "clean.log"), []byte("nothing secret here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shot.png"), []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old.gz"), []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	noBOM := toUTF16(binary.LittleEndian, "token="+fakeToken()+"\n")
	if err := os.WriteFile(filepath.Join(dir, "nobom.txt"), []byte(noBOM), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{dir}, false, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("binary skips must not write to stderr, got %q", errOut.String())
	}
	if !strings.Contains(out.String(), "Scanned 1 files") {
		t.Fatalf("binary files must not be counted in Scanned N files: %q", out.String())
	}
	if !strings.Contains(out.String(), "Skipped 3 binary file(s)") {
		t.Fatalf("expected skipped binary count in report: %q", out.String())
	}

	// --json keeps its plain JSON array shape.
	out.Reset()
	errOut.Reset()
	code = runScanTo(home, []string{dir}, true, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0 for --json, got %d", code)
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
		t.Fatalf("--json must stay a valid JSON array: %v (out=%q)", err, out.String())
	}
	if len(leaks) != 0 {
		t.Fatalf("expected 0 leaks, got %d", len(leaks))
	}
}

func TestScanOnlyBinaryFileShowsZeroScanned(t *testing.T) {
	home := t.TempDir()
	img := filepath.Join(home, "image.png")
	if err := os.WriteFile(img, []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{img}, false, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(out.String(), "Scanned 0 files") {
		t.Fatalf("expected Scanned 0 files, got %q", out.String())
	}
	if !strings.Contains(out.String(), "Skipped 1 binary file(s)") {
		t.Fatalf("expected Skipped 1 binary file(s), got %q", out.String())
	}

	// ScanWithErrors also excludes skipped binary files from scanned and size.
	_, scanned, size, errs := ScanWithErrors([]File{{Agent: "custom", Path: img, Size: 16}})
	if scanned != 0 || size != 0 || len(errs) != 0 {
		t.Fatalf("ScanWithErrors = scanned:%d size:%d errs:%v; want 0, 0, nil", scanned, size, errs)
	}
}

func TestTextLogWithStrayNULIsScannedAndSafelyRedacted(t *testing.T) {
	tok := fakeToken()
	for _, ext := range []string{".jsonl", ".json", ".log", ".md", ".txt"} {
		t.Run(ext, func(t *testing.T) {
			home := t.TempDir()
			p := filepath.Join(home, "session"+ext)
			orig := []byte("{\"msg\":\"ok\x00\"}\n{\"token\":\"" + tok + "\"}\n")
			if err := os.WriteFile(p, orig, 0o600); err != nil {
				t.Fatal(err)
			}

			var out, errOut bytes.Buffer
			code := runScanTo(home, []string{p}, false, &out, &errOut)
			if code != 1 {
				t.Fatalf("expected exit 1 when secret follows stray NUL in %s, got %d (out=%q)", ext, code, out.String())
			}
			if !strings.Contains(out.String(), "Scanned 1 files") {
				t.Fatalf("expected Scanned 1 files, got %q", out.String())
			}
			if strings.Contains(out.String(), "Skipped") {
				t.Fatalf("text log with stray NUL should not be reported as skipped binary: %q", out.String())
			}

			n, err := RedactFile(p)
			if err != nil || n != 1 {
				t.Fatalf("RedactFile(%s) = %d, %v; want 1, nil", ext, n, err)
			}
			got, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			want := []byte("{\"msg\":\"ok\x00\"}\n{\"token\":\"[REDACTED:github-token]\"}\n")
			if !bytes.Equal(got, want) {
				t.Fatalf("redacted %s mismatch:\ngot:  %q\nwant: %q", ext, got, want)
			}
		})
	}
}
