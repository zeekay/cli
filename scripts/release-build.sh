#!/usr/bin/env bash
# release-build.sh RUST_TARGET test|build
#
# One leg of .hanzo/workflows/release-matrix.yml. It runs INSIDE hanzoai/ci's
# bin/rust-toolchain, whose compiler lives in a temporary directory only as long
# as this command does, so everything that needs rustc happens here:
#
#   1. fetch the locked dependencies, the one time the job's token is used;
#   2. add the target's standard library (the shared tool carries only the
#      runner's own);
#   3. run the gate (`test`, the linux-amd64 leg), then cross-build `hanzo`.
set -euo pipefail
die() { echo "::error::release-build: $*" >&2; exit 1; }
[ $# -eq 2 ] || die 'expected RUST_TARGET test|build'
target=$1 mode=$2
case "$mode" in test|build) ;; *) die "unknown mode: $mode" ;; esac
[ -n "${JOB_TOKEN:-}" ] || die 'JOB_TOKEN is empty; the workflow passes github.token in it'

# Named now, so a test that moves HOME still finds what was fetched here.
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_NET_GIT_FETCH_WITH_CLI=true

# The credential lives in this subshell's environment only: never in a URL, a
# file or $GITHUB_ENV, and no build script or test below inherits it.
token=$JOB_TOKEN
unset JOB_TOKEN
(
  header="Authorization: Basic $(printf 'x-access-token:%s' "$token" | base64 -w0)"
  echo "::add-mask::${header#Authorization: Basic }"
  export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2
  export GIT_CONFIG_KEY_0=http.https://git.hanzo.ai/hanzoai/.extraheader GIT_CONFIG_VALUE_0="$header"
  export GIT_CONFIG_KEY_1=http.https://factory.hanzo.ai/hanzoai/.extraheader GIT_CONFIG_VALUE_1="$header"

  # Ask for each locked git dependency by name first: cargo's own failure is a
  # page of nested causes that never says what to grant.
  urls=$(sed -n 's/^source = "git+\([^?#"]*\).*/\1/p' Cargo.lock | sort -u)
  for url in $urls; do
    git ls-remote "$url" HEAD >/dev/null ||
      die "this job's token cannot read $url (a locked dependency). Let hanzoai/cli's Actions token read it: org hanzoai, Settings, Actions, General"
  done
  cargo fetch --locked
)
unset token

host=$(rustc -vV | awk '$1=="host:" {print $2}')
if [ "$target" != "$host" ]; then
  # xz_hash entries of channel-rust-1.100.1.toml, 2026-11-27, the release
  # bin/rust-toolchain pins. Move them together.
  version=1.100.1
  case "$target" in
    aarch64-unknown-linux-gnu) sum=0d3133492cb063e54073458f05dc59d7ec05a944f6942f47854b6aef74b6ec26 ;;
    x86_64-pc-windows-gnu) sum=3a0f58898d137dd68c8cfc3533989914420d7f4135cde62fbefec2d9a83058d6 ;;
    x86_64-apple-darwin) sum=c3e882195d02fc6af0444a67e2929431f041d867ca1018a853acb61052108c4c ;;
    aarch64-apple-darwin) sum=8095a1b29a4ea8cc9233515a47aacc7708c2ff79a5b9b914242ce4dff1627b84 ;;
    *) die "no pinned standard library for $target" ;;
  esac
  [ "$(rustc -V | awk '{print $2}')" = "$version" ] || die "the compiler is not $version"
  sysroot=$(rustc --print sysroot)
  [ -w "$sysroot/lib/rustlib" ] || die "cannot add $target to a read-only toolchain at $sysroot"
  name=rust-std-$version-$target
  file=${RUNNER_TEMP:-/tmp}/$name.tar.xz
  curl -fsSL --proto '=https' --retry 3 "https://static.rust-lang.org/dist/2026-11-27/$name.tar.xz" -o "$file"
  printf '%s  %s\n' "$sum" "$file" | sha256sum -c -
  tar -xJf "$file" -C "$sysroot" --strip-components=2 "$name/rust-std-$target"
  rm -f "$file"
fi

if [ "$mode" = test ]; then make test; fi
cargo zigbuild --release --bin hanzo --locked --target "$target"
