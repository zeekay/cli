#!/usr/bin/env bash
# The publishing shell of .hanzo/workflows/release-matrix.yml against stubs: what
# happens to a release that is already public, and to a version npm already has.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v jq >/dev/null || { echo 'release-publish: skipped, no jq'; exit 0; }
workflow=.hanzo/workflows/release-matrix.yml
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cut_out() { # cut_out FIRST LAST: those lines of the workflow, unindented
  sed -n "/$1/,/$2/p" "$workflow" | sed 's/^          //'
}
cut_out '# upload:begin' '# upload:end' | sed 's/\${{ matrix.target.id }}/linux-amd64/g' >"$work/upload.sh"
cut_out '# npm:begin' '# npm:end' >"$work/npm.sh"
grep -q DELETE "$work/upload.sh" && grep -q 'npm publish' "$work/npm.sh"
tar=hanzo-linux-amd64.tar.gz
fail() { echo "release-publish: $*"; cat "$work/log"; exit 1; }

# upload DRAFT ASSET...: run a leg against a release holding those assets.
upload() {
  local draft=$1; shift
  printf '%s\n' "$@" | jq -R 'select(. != "") | {name: ., id: 7}' | jq -s --argjson d "$draft" '{draft: $d, assets: .}' >"$work/release.json"
  : >"$work/calls"
  (
    cd "$work" && : >"$tar" && : >"$tar.sha256"
    HOME=$work api=API uploads=UP id=1 auth=(-H x)
    call() { # call WANTED FILE ARGS...
      local out=$2
      case "$*" in
        *DELETE*) echo "delete" >>"$work/calls" ;;
        *releases/1/assets) jq .assets "$work/release.json" >"$out" ;;
        *) cp "$work/release.json" "$out" ;;
      esac
    }
    curl() {
      while [ $# -gt 0 ]; do case "$1" in *name=*) echo "upload ${1##*name=}" >>"$work/calls" ;; esac; shift; done
      printf 201
    }
    . "$work/upload.sh"
  ) >"$work/log" 2>&1 || fail "the upload step failed"
}
calls() { [ "$(tr '\n' ';' <"$work/calls")" = "$1" ] || fail "$2: calls were $(tr '\n' ';' <"$work/calls")"; }

upload true
calls "upload $tar;upload $tar.sha256;" 'a draft with nothing'
upload true "$tar" "$tar.sha256"
calls "delete;upload $tar;delete;upload $tar.sha256;" 'a draft with a leftover'
upload false "$tar" "$tar.sha256"
calls '' 'public with both files'
grep -q "kept the published linux-amd64 asset; this run's build is not uploaded" "$work/log" || fail 'not said'
upload false "$tar"
calls "delete;upload $tar;upload $tar.sha256;" 'public with one file missing'

# npm HAS PUBLISH_EXIT: HAS=yes when the registry has the version already.
npm_run() {
  : >"$work/calls"
  (
    HOME=$work name=@hanzo/cli v=8.6.7
    HAS=$1 PUBLISH=$2
    npm() {
      case "$1" in
        view) if [ "$HAS" = yes ] || [ -e "$work/sent" ]; then echo 8.6.7; fi ;;
        publish) echo publish >>"$work/calls"; if [ "$PUBLISH" = lands ]; then : >"$work/sent"; else echo 'npm error code E403' >&2; return 1; fi ;;
      esac
    }
    sleep() { :; }
    . "$work/npm.sh"
  ) >"$work/log" 2>&1
  local rc=$?
  rm -f "$work/sent"
  return $rc
}
npm_run no lands || fail 'npm: a new version did not publish'
calls 'publish;' 'npm: a new version'
npm_run yes lands || fail 'npm: a published version is red'
calls '' 'npm: a published version'
grep -q 'already has @hanzo/cli@8.6.7' "$work/log" || fail 'npm: not said'
if npm_run no refused; then fail 'npm: a refusal passed'; fi
echo 'release-publish: ok'
