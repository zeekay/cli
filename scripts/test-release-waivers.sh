#!/bin/sh
# scripts/release-test.sh against a stub `make`: FAILS names the tests that are
# red, and the stub honours `--exact NAME` and `--skip NAME` as libtest does.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
cat > "$work/bin/make" <<'SH'
#!/bin/sh
args=
for a in "$@"; do case "$a" in TEST_ARGS=*) args=${a#TEST_ARGS=} ;; esac; done
only= skipped= prev=
for a in $args; do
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
chmod +x "$work/bin/make"
printf '[package]\nversion = "8.6.7"\n' > "$work/Cargo.toml"
entry='drift | 8.6.7 | Owner | 2026-12-29 | known red'

# gate NAME WANT(pass|fail) FAILS [ENTRY]
gate() {
  printf '# comment\n\n%s\n' "${4:-}" > "$work/release-waivers.txt"
  : > "$work/note"
  got=pass
  (cd "$work" && PATH="$work/bin:$PATH" FAILS="$3" WAIVER_NOTE="$work/note" bash "$root/scripts/release-test.sh") > "$work/log" 2>&1 || got=fail
  [ "$got" = "$2" ] || { echo "release-waivers: $1: wanted $2, got $got"; cat "$work/log"; exit 1; }
}
noted() { grep -q 'known red gate' "$work/log" && grep -q 'Approved by Owner on 2026-12-29. Reason: known red' "$work/note"; }
silent() { [ ! -s "$work/note" ]; }

gate 'green, no entry' pass ''; silent
gate 'red, no entry' fail 'drift'; silent
gate 'only the waived test is red' pass 'drift' "$entry"; noted
gate 'entry for another version' fail 'drift' 'drift | 8.6.6 | Owner | 2026-12-29 | known red'; silent
gate 'the waived test passes now' fail '' "$entry"; grep -q 'remove the waiver' "$work/log"
gate 'waived name passes, another is red' fail 'other' "$entry"; silent
gate 'a second test is red' fail 'drift other' "$entry"; silent
gate 'a name is not a prefix' fail 'drift_two' "$entry"; silent
gate 'a malformed line' fail 'drift' 'drift | 8.6.7 | Owner'; silent
gate 'a name with shell text' fail 'drift' 'drift;true | 8.6.7 | Owner | 2026-12-29 | x'; silent
echo 'release-waivers: ok'
