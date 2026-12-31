#!/usr/bin/env bash
# Extract the CHANGELOG.md section for a release tag/version.
# Usage: scripts/release-notes.sh [v]X.Y.Z
# Prints the section body under ## [X.Y.Z] (heading omitted) so GoReleaser
# can append the Install footer from .goreleaser.yaml.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
changelog="${root}/CHANGELOG.md"

if [[ ! -f "$changelog" ]]; then
  echo "error: CHANGELOG.md not found at $changelog" >&2
  exit 1
fi

raw="${1:-${GITHUB_REF_NAME:-}}"
if [[ -z "$raw" ]]; then
  echo "usage: $0 <version|tag>   (e.g. 0.3.0 or v0.3.0)" >&2
  exit 1
fi

ver="${raw#v}"
ver="${ver#V}"
ver="${ver%%+*}"
base="${ver%%-*}"
if [[ ! "$base" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: invalid version $raw (want X.Y.Z)" >&2
  exit 1
fi

extract() {
  local want="$1"
  awk -v ver="$want" '
    BEGIN { hdr = "## [" ver "]" }
    /^## \[/ {
      if (found) { exit }
      if (index($0, hdr) == 1) { found = 1; next }
      next
    }
    found { print }
  ' "$changelog"
}

notes="$(extract "$ver")"
if [[ -z "${notes//[[:space:]]/}" && "$ver" != "$base" ]]; then
  # Snapshot tags like 0.3.0-SNAPSHOT-abc: use the X.Y.Z section.
  notes="$(extract "$base")"
fi

if [[ -z "${notes//[[:space:]]/}" ]]; then
  echo "error: no CHANGELOG section for [$ver] (tried [$base]) in $changelog" >&2
  exit 1
fi

# Drop leading blank lines; keep one trailing newline.
printf '%s\n' "$notes" | awk '
  NF { seen = 1 }
  seen { print }
'
