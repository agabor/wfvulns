# wfvulns

Downloads the [Wordfence Intelligence](https://www.wordfence.com/threat-intel/vulnerabilities/) v3 production vulnerability feed and converts it to a flat CSV.

## Output

Two CSV files are produced, both committed to this repo:

- `vulns.csv` – the complete list
- `vulns-recent.csv` – only records published **or** updated in the last 10 days

Both have one row per affected version range:

| column | meaning |
|---|---|
| `cve` | CVE ID (empty if the record has none) |
| `type` | `plugin`, `theme` or `core` |
| `slug` | WordPress software slug |
| `first_affected_version` | `from_version` of the range (`*` = all versions up to the fix) |
| `patched_versions` | patched versions joined by `;` (empty if no patch exists) |

Rows are sorted, so daily diffs only show real changes. The feed is streamed record by record, so the 100+ MB response is never held in memory in full.

## Usage

Create a free API key in the Integrations section of your Wordfence.com account, then:

```sh
export WORDFENCE_API_KEY=...
go run . -o vulns.csv -recent-o vulns-recent.csv -days 10
```

Flags:

- `-o` output path for the complete list (default `vulns.csv`)
- `-recent-o` output path for recent records (default `vulns-recent.csv`)
- `-days` recency window in days (default `10`)
- `-timeout` overall request timeout (default `10m`)

## GitHub Actions

`.github/workflows/fetch.yml` runs daily at 03:17 UTC and can also be started manually from the **Actions** tab (**Run workflow**). It reads the API key from the repository secret `WF_API_KEY`, regenerates both CSV files and commits them to `main` if they changed. The repository must allow Actions to write contents (Settings → Actions → General → Workflow permissions); the workflow requests `contents: write` itself.

## Data license

The vulnerability data is provided by Wordfence/Defiant and MITRE under their terms. Read the [Wordfence Intelligence Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/) before redistributing it; they require a link to the vulnerability record and the copyright notice.
