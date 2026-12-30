#!/usr/bin/env bash
# The release gate: `make test`, with the one exception a person can sign for in
# release-waivers.txt. With no entry for this version it is `make test` and its
# exit status, nothing else.
#
# Only the drift gate can be waived, and only for exactly the findings committed
# in release-waivers.findings: one more, or one fewer, fails the release.
#
# Nothing here reads cargo's output: every decision is an exit status or the
# findings file the gate writes.
set -euo pipefail
die() { echo "::error::release-test: $*" >&2; exit 1; }

waivable=the_live_server_contradicts_this_command_tree_in_neither_direction
expected=release-waivers.findings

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
# MAKEFLAGS and its kin can narrow or silence a suite from the environment.
suite() { env -u HANZO_DATA_DIR -u MAKEFLAGS -u GNUMAKEFLAGS -u MAKEFILES make test "$@"; }
# As the Makefile runs its tests.
hermetic() {
  env -u HANZO_DATA_DIR HANZO_HERMETIC_TEST=1 HANZO_TELEMETRY=0 \
    XDG_CACHE_HOME="$PWD/target/test-cache" "$@"
}

if [ -z "$waivers" ]; then
  suite
  exit
fi

while IFS= read -r entry; do
  name=${entry%% | *}
  [ "$name" = "$waivable" ] || die "$name cannot be waived: only $waivable can"
done <<<"$waivers"
[ -f "$expected" ] || die "$expected is missing: a waiver is for findings written down"

echo "release-test: $version waives $waivable; proving it is the whole failure and the expected one"
suite "TEST_ARGS=-- --exact --skip $waivable" || die 'the suite fails with the waived test excluded: something else is broken'
if hermetic cargo test --locked --test spec_drift -- --exact "$waivable"; then
  die "the waived test passes: remove the waiver from release-waivers.txt"
fi

# The findings themselves, from the gate this build made.
hermetic cargo build --quiet --locked --features maintainer --bin hanzo --bin driftgate ||
  die 'the drift gate does not build'
bin=${CARGO_TARGET_DIR:-target}/debug
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0
HOME="$work" "$bin/driftgate" --hanzo "$bin/hanzo" --findings "$work/findings" >"$work/report" || status=$?
[ "$status" = 1 ] || { cat "$work/report"; die "the drift gate exited $status, not with a ruling"; }
[ -s "$work/findings" ] || { cat "$work/report"; die 'the drift gate wrote no findings'; }
diff -u "$expected" "$work/findings" ||
  die "the drift gate found something other than $expected (- expected, + found)"

echo '::warning::this release ships with a known red gate'
echo '################################################################'
echo "$waivers"
echo "findings: $(wc -l <"$work/findings") lines, equal to $expected"
echo '################################################################'
