#!/usr/bin/env bash
# The release gate: `make test`, with the one exception a person can sign for in
# release-waivers.txt. With no entry for this version it is `make test` and its
# exit status, nothing else.
#
# Nothing here reads cargo's output: every decision is an exit status.
set -euo pipefail
die() { echo "::error::release-test: $*" >&2; exit 1; }

note=${WAIVER_NOTE:-${RUNNER_TEMP:-/tmp}/release-waiver.md}
rm -f -- "$note"

version=$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"(.*)".*/\1/')
[ -n "$version" ] || die 'no version in Cargo.toml'

# This version's entries. A line that is neither a comment nor five filled
# fields is an error, not something to skip past.
waivers=
if [ -f release-waivers.txt ]; then
  waivers=$(awk -F ' [|] ' -v v="$version" '
    /^[[:space:]]*(#|$)/ { next }
    NF != 5 || $1 !~ /^[A-Za-z0-9_:]+$/ || $2 == "" || $3 == "" || $4 == "" || $5 == "" {
      print "::error::release-test: release-waivers.txt line " NR " is not an entry" > "/dev/stderr"; exit 3
    }
    ($2 "") == (v "")
  ' release-waivers.txt) || die 'release-waivers.txt cannot be read'
fi

# The runner image exports HANZO_DATA_DIR=/data. With it set the CLI believes a
# daemon was chosen on purpose and drops its hermetic test isolation
# (src/commands/host.rs, hermetic_isolated), so the gate would read the runner's.
suite() { env -u HANZO_DATA_DIR make test "$@"; }

status=0
suite || status=$?
if [ "$status" = 0 ]; then
  [ -z "$waivers" ] || die "the suite passes, so the waiver for $version is stale: remove the waiver from release-waivers.txt"
  exit 0
fi
[ -n "$waivers" ] || exit "$status"

names=$(awk -F ' [|] ' '{ print $1 }' <<<"$waivers")
skips=
for name in $names; do skips="$skips --skip $name"; done
echo "release-test: the suite failed; $version has waivers, checking that they are the whole failure"
suite "TEST_ARGS=-- --exact$skips" || die 'the suite fails with the waived tests excluded: something else is broken'
for name in $names; do
  if suite "TEST_ARGS=-- --exact $name"; then
    die "the waived test $name passes on its own: remove the waiver from release-waivers.txt"
  fi
done

{
  echo '## This release ships with a known red gate'
  echo
  awk -F ' [|] ' '{ printf "- `%s` fails and is waived for %s. Approved by %s on %s. Reason: %s\n", $1, $2, $3, $4, $5 }' <<<"$waivers"
} >"$note"
echo '::warning::this release ships with a known red gate'
echo '################################################################'
cat "$note"
echo '################################################################'
