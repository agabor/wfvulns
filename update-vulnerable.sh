#!/usr/bin/env bash
#
# Update installed WordPress plugins that are affected by a recently
# published/updated vulnerability listed in vulns-recent.csv.
#
# Usage:
#   ./update-vulnerable.sh [--dry-run] [--csv FILE] [--min-cvss N] /path/to/wordpress
#
# Environment:
#   WP_CLI   WP-CLI command to run (default: wp). Example: WP_CLI="wp --allow-root"
#
# --min-cvss N  only act on vulnerabilities with CVSS >= N (default 0 = all).
#               Rows with no CVSS score are always included.
#               Reference: 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0+ critical.
#
# A plugin is considered affected when its installed version is >= the
# first affected version ("*" = any version) and a patched version higher
# than the installed one exists. It is then updated to the lowest patched
# version above the installed one; if several vulnerabilities apply, to the
# highest of those targets. Plugins with no patch are only reported.
# Updates always include plugins under version control (--include-vcs).
#
# Exit status: 0 = ok, 1 = at least one update failed, 2 = usage/setup error.

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
csv="$script_dir/vulns-recent.csv"
dry_run=0
min_cvss=0
wp_path=""
WP_CLI=${WP_CLI:-wp}

usage() {
  sed -n '3,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --csv) [[ $# -ge 2 ]] || usage; csv=$2; shift ;;
    --min-cvss) [[ $# -ge 2 ]] || usage; min_cvss=$2; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown option: $1" >&2; usage ;;
    *) [[ -z "$wp_path" ]] || usage; wp_path=$1 ;;
  esac
  shift
done

[[ -n "$wp_path" ]] || usage
[[ -d "$wp_path" ]] || { echo "error: not a directory: $wp_path" >&2; exit 2; }
[[ "$min_cvss" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "error: --min-cvss must be a number" >&2; exit 2; }
[[ -f "$csv" ]] || { echo "error: CSV not found: $csv" >&2; exit 2; }

# shellcheck disable=SC2086 # WP_CLI may contain extra arguments
wp_cmd() { $WP_CLI --path="$wp_path" "$@"; }

# true if $1 < $2 (version order)
ver_lt() {
  [[ "$1" != "$2" ]] && [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]
}

skipped=0
declare -A installed target cves nopatch

plugins=$(wp_cmd plugin list --fields=name,version --format=csv)
while IFS=, read -r name version; do
  [[ "$name" == "name" || -z "$name" ]] && continue
  installed[$name]=$version
done <<<"$plugins"

while IFS=, read -r cve type slug first patched cvss; do
  [[ "$type" == "plugin" ]] || continue
  [[ -n "${installed[$slug]+x}" ]] || continue
  v=${installed[$slug]}

  # Below the severity threshold (rows without a score are kept).
  if [[ -n "$cvss" ]] && awk -v s="$cvss" -v m="$min_cvss" 'BEGIN { exit !(s < m) }'; then
    skipped=$((skipped + 1))
    continue
  fi

  # Not affected if the installed version is older than the first affected one.
  if [[ "$first" != "*" ]] && ver_lt "$v" "$first"; then
    continue
  fi

  if [[ -z "$patched" ]]; then
    nopatch[$slug]+="${nopatch[$slug]:+, }${cve:-no-CVE}"
    continue
  fi

  # Lowest patched version that is above the installed version.
  cand=""
  IFS=';' read -ra pv <<<"$patched"
  for p in "${pv[@]}"; do
    if ver_lt "$v" "$p" && { [[ -z "$cand" ]] || ver_lt "$p" "$cand"; }; then
      cand=$p
    fi
  done
  [[ -n "$cand" ]] || continue # already at or above every patched version

  if [[ -z "${target[$slug]+x}" ]] || ver_lt "${target[$slug]}" "$cand"; then
    target[$slug]=$cand
  fi
  cves[$slug]+="${cves[$slug]:+, }${cve:-no-CVE}"
done < <(tail -n +2 "$csv")

failed=0
# ${arr[*]+x} and ${!arr[@]+...} avoid "unbound variable" on empty associative arrays under set -u.
if [[ -z "${target[*]+x}" ]]; then
  echo "No installed plugins need updating."
fi

for slug in ${!target[@]+"${!target[@]}"}; do
  echo "$slug: ${installed[$slug]} -> ${target[$slug]} (${cves[$slug]})"
  if [[ $dry_run -eq 1 ]]; then
    continue
  fi
  if ! wp_cmd plugin update "$slug" --version="${target[$slug]}" --include-vcs; then
    echo "error: failed to update $slug" >&2
    failed=1
  fi
done

for slug in ${!nopatch[@]+"${!nopatch[@]}"}; do
  # Skip plugins already being updated to a patched version.
  [[ -n "${target[$slug]+x}" ]] && continue
  echo "WARNING: $slug ${installed[$slug]} is affected and has no patch (${nopatch[$slug]})"
done

if [[ $skipped -gt 0 ]]; then
  echo "Skipped $skipped vulnerability row(s) below CVSS $min_cvss."
fi

exit $failed
