// wfvulns downloads the Wordfence Intelligence v3 production vulnerability
// feed and writes two CSV files:
//
//   - the complete list
//   - the records published or updated within the last N days
//
// Columns: cve, type, slug, first_affected_version, patched_versions, cvss.
//
// Usage:
//
//	export WORDFENCE_API_KEY=...
//	go run . -o vulns.csv -recent-o vulns-recent.csv -days 10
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
	"strconv"
	"strings"
	"time"
)

const (
	feedURL    = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"
	timeLayout = "2006-01-02 15:04:05" // feed timestamps, UTC
)

type affectedRange struct {
	FromVersion string `json:"from_version"`
}

type software struct {
	Type            string                   `json:"type"`
	Slug            string                   `json:"slug"`
	AffectedVersion map[string]affectedRange `json:"affected_versions"`
	PatchedVersions []string                 `json:"patched_versions"`
}

type cvss struct {
	Score *float64 `json:"score"` // may be absent/null
}

type record struct {
	CVE       string     `json:"cve"` // may be null/empty
	Published string     `json:"published"`
	Updated   string     `json:"updated"`
	CVSS      *cvss      `json:"cvss"` // may be absent/null
	Software  []software `json:"software"`
}

type row [6]string // cve, type, slug, first_affected_version, patched_versions, cvss

var header = []string{"cve", "type", "slug", "first_affected_version", "patched_versions", "cvss"}

// score formats the CVSS base score, or "" if the record has none.
func (r record) score() string {
	if r.CVSS == nil || r.CVSS.Score == nil {
		return ""
	}
	return strconv.FormatFloat(*r.CVSS.Score, 'f', -1, 64)
}

func main() {
	out := flag.String("o", "vulns.csv", "output path for the complete list")
	recentOut := flag.String("recent-o", "vulns-recent.csv", "output path for recently published/updated records")
	days := flag.Int("days", 10, "a record is recent if published or updated within this many days")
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

	cutoff := time.Now().UTC().Add(-time.Duration(*days) * 24 * time.Hour)
	all, recent, badDates, err := stream(resp.Body, cutoff)
	if err != nil {
		fatalf("process feed: %v", err)
	}
	if badDates > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d records had unparsable dates and were not counted as recent\n", badDates)
	}

	// Sorted output keeps daily diffs small and stable.
	sortRows(all)
	sortRows(recent)

	if err := writeCSV(*out, all); err != nil {
		fatalf("write %s: %v", *out, err)
	}
	if err := writeCSV(*recentOut, recent); err != nil {
		fatalf("write %s: %v", *recentOut, err)
	}
	fmt.Printf("wrote %d rows to %s and %d rows to %s\n", len(all), *out, len(recent), *recentOut)
}

// stream decodes the top-level JSON object one record at a time, so the
// (100+ MB) feed is never held in memory in full.
func stream(r io.Reader, cutoff time.Time) (all, recent []row, badDates int, err error) {
	dec := json.NewDecoder(r)

	tok, err := dec.Token()
	if err != nil {
		return nil, nil, 0, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil, 0, fmt.Errorf("expected JSON object, got %v", tok)
	}

	for dec.More() {
		if _, err := dec.Token(); err != nil { // record key (UUID)
			return nil, nil, 0, err
		}
		var rec record
		if err := dec.Decode(&rec); err != nil {
			return nil, nil, 0, err
		}

		isRecent, ok := recentEnough(rec, cutoff)
		if !ok {
			badDates++
		}

		for _, sw := range rec.Software {
			patched := strings.Join(sw.PatchedVersions, ";")
			for _, rg := range sw.AffectedVersion {
				rw := row{rec.CVE, sw.Type, sw.Slug, rg.FromVersion, patched, rec.score()}
				all = append(all, rw)
				if isRecent {
					recent = append(recent, rw)
				}
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, nil, 0, err
	}
	return all, recent, badDates, nil
}

// recentEnough reports whether the record was published or updated at or
// after cutoff. ok is false if a non-empty date could not be parsed.
func recentEnough(rec record, cutoff time.Time) (recent, ok bool) {
	ok = true
	for _, s := range []string{rec.Published, rec.Updated} {
		if s == "" {
			continue
		}
		t, err := time.Parse(timeLayout, s)
		if err != nil {
			ok = false
			continue
		}
		if !t.Before(cutoff) {
			recent = true
		}
	}
	return recent, ok
}

func sortRows(rows []row) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		for _, k := range []int{2, 0, 1, 3, 4, 5} { // slug, cve, type, first, patched, cvss
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return false
	})
}

// writeCSV writes to a temp file and renames it, so a failed run never leaves
// a truncated CSV behind.
func writeCSV(path string, rows []row) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	err = w.Write(header)
	for _, r := range rows {
		if err != nil {
			break
		}
		err = w.Write(r[:])
	}
	w.Flush()
	if err == nil {
		err = w.Error()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
