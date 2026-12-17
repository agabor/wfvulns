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
| `cvss` | CVSS base score of the record (empty if unscored) |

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

## Updating vulnerable plugins on a server

`update-vulnerable.sh` compares the plugins installed in a WordPress site with `vulns-recent.csv` and updates affected ones with WP-CLI. Run it from a checkout of this repo on the server:

```sh
git pull -q
./update-vulnerable.sh --dry-run /var/www/html   # show what would change
./update-vulnerable.sh /var/www/html             # apply updates
./update-vulnerable.sh --min-cvss 7 /var/www/html  # only High and Critical
```

Options: `--dry-run`, `--csv FILE` (default: `vulns-recent.csv` next to the script), `--min-cvss N` (only act on vulnerabilities with CVSS >= N; default 0 = all; 4.0 = medium and up, 7.0 = high and up, 9.0 = critical only). Rows without a CVSS score are always included. Set `WP_CLI="wp --allow-root"` if you need extra WP-CLI arguments.

How it decides:

- A plugin is affected if its installed version is at or above `first_affected_version` (`*` = any) and a patched version above the installed one exists.
- It is updated with `wp plugin update <slug> --version=<v>` to the lowest patched version above the installed one; if several vulnerabilities apply, to the highest of those.
- Affected plugins with no patch are only reported as warnings.
- The CSV has no *last* affected version, so a plugin that is already past one patch branch but below another listed patched version may be updated unnecessarily.
- Only plugins hosted on WordPress.org can be updated to a specific version. Premium plugins (for example WP Rocket) will fail and are reported; the script exits with status 1 if any update fails.
- Take a backup or snapshot before running it unattended.

## Data license

The vulnerability data is provided by Wordfence/Defiant and MITRE under their terms. Read the [Wordfence Intelligence Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/) before redistributing it; they require a link to the vulnerability record and the copyright notice.
