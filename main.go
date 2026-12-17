// wfvulns downloads the Wordfence Intelligence v3 production vulnerability
// feed and writes a CSV with: cve, type, slug, first_affected_version, patched_versions.
//
// Usage:
//
//	export WORDFENCE_API_KEY=...
//	go run . -o vulns.csv
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const feedURL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"

type affectedRange struct {
	FromVersion   string `json:"from_version"`
	FromInclusive bool   `json:"from_inclusive"`
	ToVersion     string `json:"to_version"`
	ToInclusive   bool   `json:"to_inclusive"`
}

type software struct {
	Type            string                   `json:"type"`
	Slug            string                   `json:"slug"`
	AffectedVersion map[string]affectedRange `json:"affected_versions"`
	Patched         bool                     `json:"patched"`
	PatchedVersions []string                 `json:"patched_versions"`
}

type record struct {
	ID       string     `json:"id"`
	CVE      string     `json:"cve"` // may be null/empty
	Software []software `json:"software"`
}

func main() {
	out := flag.String("o", "vulns.csv", "output CSV path")
	timeout := flag.Duration("timeout", 10*time.Minute, "overall request timeout")
	flag.Parse()

	key := os.Getenv("WORDFENCE_API_KEY")
	if key == "" {
		fatalf("WORDFENCE_API_KEY is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		fatalf("build request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req) // transparently handles gzip
	if err != nil {
		fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		fatalf("unexpected status %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}

	// Write to a temp file and rename, so a failed run never leaves a truncated CSV.
	tmp := *out + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		fatalf("create output: %v", err)
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"cve", "type", "slug", "first_affected_version", "patched_versions"})

	rows, err := stream(resp.Body, w)
	w.Flush()
	if err == nil {
		err = w.Error()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		fatalf("process feed: %v", err)
	}
	if err := os.Rename(tmp, *out); err != nil {
		fatalf("rename output: %v", err)
	}
	fmt.Printf("wrote %d rows to %s\n", rows, *out)
}

// stream decodes the top-level JSON object one record at a time, so the
// (100+ MB) feed is never held in memory in full.
func stream(r io.Reader, w *csv.Writer) (int, error) {
	dec := json.NewDecoder(r)

	if tok, err := dec.Token(); err != nil {
		return 0, err
	} else if d, ok := tok.(json.Delim); !ok || d != '{' {
		return 0, fmt.Errorf("expected JSON object, got %v", tok)
	}

	rows := 0
	for dec.More() {
		if _, err := dec.Token(); err != nil { // record key (UUID)
			return rows, err
		}
		var rec record
		if err := dec.Decode(&rec); err != nil {
			return rows, err
		}
		for _, sw := range rec.Software {
			patched := strings.Join(sw.PatchedVersions, ";")

			// Stable order for the affected ranges.
			names := make([]string, 0, len(sw.AffectedVersion))
			for n := range sw.AffectedVersion {
				names = append(names, n)
			}
			sort.Strings(names)

			for _, n := range names {
				rg := sw.AffectedVersion[n]
				if err := w.Write([]string{rec.CVE, sw.Type, sw.Slug, rg.FromVersion, patched}); err != nil {
					return rows, err
				}
				rows++
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return rows, err
	}
	return rows, nil
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
