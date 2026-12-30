#!/bin/sh
# scripts/release-test.sh against a stub `make` and `cargo`: FAILS names the
# tests that are red, FOUND is what the stub drift gate finds. The stubs honour
# `--exact NAME` and `--skip NAME` as libtest does.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
cat > "$work/bin/run" <<'SH'
#!/bin/sh
# Red if a test in FAILS is neither skipped nor excluded by a name filter.
only= skipped= prev=
for a in "$@"; do
  case "$prev" in --skip) skipped="$skipped $a " ;; --exact) case "$a" in --*) ;; *) only=$a ;; esac ;; esac
  prev=$a
done
for t in $FAILS; do
  [ -z "$only" ] || [ "$only" = "$t" ] || continue
  case "$skipped" in *" $t "*) continue ;; esac
  exit 2
done
exit 0
SH
cat > "$work/bin/make" <<'SH'
#!/bin/sh
# A poisoned environment would hide every failure.
[ -z "${MAKEFLAGS:-}${GNUMAKEFLAGS:-}${MAKEFILES:-}" ] || exit 0
args=
for a in "$@"; do case "$a" in TEST_ARGS=*) args=${a#TEST_ARGS=} ;; esac; done
echo "make $*" >> "$LOG"
exec run $args
SH
cat > "$work/bin/cargo" <<'SH'
#!/bin/sh
case "$1" in
  test) echo "cargo $*" >> "$LOG"; exec run "$@" ;;
  build)
    mkdir -p "$CARGO_TARGET_DIR/debug"
    cat > "$CARGO_TARGET_DIR/debug/driftgate" <<'GATE'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = --findings ] && out=$2; shift; done
printf '%s\n' $FOUND > "$out"
exit 1
GATE
    chmod +x "$CARGO_TARGET_DIR/debug/driftgate" ;;
esac
SH
chmod +x "$work/bin/"*
printf '[package]\nversion = "8.6.7"\n' > "$work/Cargo.toml"
printf 'a\nb\n' > "$work/release-waivers.findings"
drift=the_live_server_contradicts_this_command_tree_in_neither_direction
entry="$drift | 8.6.7 | Owner | 2026-12-29 | known red"
found='a b'

# gate NAME WANT(pass|fail) FAILS [ENTRY]
gate() {
  printf '# comment\n\n%s\n' "${4:-}" > "$work/release-waivers.txt"
  : > "$work/calls"
  got=pass
  (cd "$work" && PATH="$work/bin:$PATH" FAILS="$3" FOUND="$found" LOG="$work/calls" \
    CARGO_TARGET_DIR="$work/target" bash "$root/scripts/release-test.sh") > "$work/log" 2>&1 || got=fail
  [ "$got" = "$2" ] || { echo "release-waivers: $1: wanted $2, got $got"; cat "$work/log"; exit 1; }
}
said() { grep -q "$1" "$work/log" || { echo "release-waivers: not said: $1"; cat "$work/log"; exit 1; }; }

gate 'green, no entry' pass ''
gate 'red, no entry' fail "$drift"
MAKEFLAGS=n GNUMAKEFLAGS=i MAKEFILES=/dev/null; export MAKEFLAGS GNUMAKEFLAGS MAKEFILES
gate 'make flags in the environment change nothing' fail "$drift"
unset MAKEFLAGS GNUMAKEFLAGS MAKEFILES
gate 'only the waived test is red, as written down' pass "$drift" "$entry"; said 'known red gate'
# An entry goes straight to the proof: no plain run of the whole suite first.
[ "$(grep -c '^make' "$work/calls")" = 1 ] || { echo 'release-waivers: the suite ran twice'; exit 1; }
grep -q -- "cargo test --locked --test spec_drift -- --exact $drift" "$work/calls"
found='a b c'; gate 'one finding more' fail "$drift" "$entry"; said '^+c'
found='a'; gate 'one finding fewer' fail "$drift" "$entry"; said '^-b'
found='a b'
gate 'entry for another version' fail "$drift" "$drift | 8.6.6 | Owner | 2026-12-29 | known red"
gate 'the waived test passes now' fail '' "$entry"; said 'remove the waiver'
gate 'another test is red' fail 'other' "$entry"
gate 'a second test is red' fail "$drift other" "$entry"; said 'something else is broken'
gate 'a name is not a prefix' fail "${drift}_two" "$entry"
gate 'no other test can be waived' fail 'other' 'other | 8.6.7 | Owner | 2026-12-29 | x'; said 'cannot be waived'
gate 'a malformed line' fail "$drift" "$drift | 8.6.7 | Owner"
gate 'a name with shell text' fail "$drift" 'drift;true | 8.6.7 | Owner | 2026-12-29 | x'
mv "$work/release-waivers.findings" "$work/kept"
gate 'no findings written down' fail "$drift" "$entry"; said 'is missing'
echo 'release-waivers: ok'
