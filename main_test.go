package main

import (
	"strings"
	"testing"
	"time"
)

const sample = `{
  "a": {"cve": "CVE-1", "cvss": {"score": 7.5}, "published": "2026-01-01 00:00:00", "updated": "2026-12-15 10:00:00",
        "software": [{"type": "plugin", "slug": "foo",
          "affected_versions": {"1.0 - 1.2": {"from_version": "1.0"}},
          "patched_versions": ["1.3", "2.1"]}]},
  "b": {"cve": null, "published": "2020-01-01 00:00:00", "updated": "2020-01-02 00:00:00",
        "software": [{"type": "theme", "slug": "bar",
          "affected_versions": {"* - 5": {"from_version": "*"}},
          "patched_versions": []}]}
}`

func TestStream(t *testing.T) {
	cutoff := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	all, recent, bad, err := stream(strings.NewReader(sample), cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if bad != 0 {
		t.Fatalf("bad dates = %d", bad)
	}
	if len(all) != 2 || len(recent) != 1 {
		t.Fatalf("all=%d recent=%d", len(all), len(recent))
	}
	want := row{"CVE-1", "plugin", "foo", "1.0", "1.3;2.1", "7.5"}
	if recent[0] != want {
		t.Fatalf("recent[0] = %v, want %v", recent[0], want)
	}
	for _, r := range all {
		if r[2] == "bar" && (r[0] != "" || r[3] != "*" || r[4] != "" || r[5] != "") {
			t.Fatalf("bad row for bar: %v", r)
		}
	}
}
