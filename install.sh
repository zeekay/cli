#!/bin/sh
# Install a Hanzo native binary.
#
#   curl -fsSL https://raw.githubusercontent.com/hanzoai/cli/main/install.sh | sh
#
# Downloads the prebuilt release asset for THIS machine, verifies its sha256, and
# puts it on PATH. Nothing is built, and no package manager is involved. It
# refuses loudly on a platform we do not publish, because a script that
# half-works is worse than one that says why it cannot.
#
# This is the ONE implementation of "fetch a Hanzo binary". It defaults to the
# `hanzo` CLI, and hanzo.sh drives it once per tool by overriding three
# variables rather than carrying a second copy of platform detection, asset
# naming and checksum verification:
#
#   HANZO_INSTALL_REPO   owning repo            (default hanzoai/cli)
#   HANZO_INSTALL_BIN    binary + asset prefix  (default hanzo)
#   HANZO_INSTALL_ALIAS  second name, same build (default hanzo-cli; "" = none)
#   HANZO_INSTALL_VARIANT build flavour suffix  (default none; e.g. cuda-sm121 selects
#                        <BIN>-<os>-<arch>-cuda-sm121.tar.gz). The caller decides the
#                        flavour; this script only names the asset.
#   HANZO_INSTALL_PREFIX install dir            (default /usr/local/bin as root on Linux, else ~/.local/bin)
#   HANZO_INSTALL_MODE   auto | system | user   (default auto; --user / --system)
#   HANZO_VERSION        pin a tag              (default: highest stable semver)
#   HANZO_INSTALL_SIGNER the workflow that must have built the asset, for a tool
#                        whose releases are attested (e.g. .github/workflows/release.yml);
#                        such a tool is installed from vX.Y.Z tags only
#
#   HANZO_RELEASE_BASE_URL primary Factory release mirror (default https://hanzo.sh/releases;
#                        set to "none" to skip directly to the GitHub mirror)
#   HANZO_ALLOW_DOWNGRADE  set to 1 to allow downgrading a newer installed binary
#   HANZO_FORCE_REINSTALL  set to 1 to re-download even when already at the latest version
#
# The convention every published Hanzo binary follows, and the only thing this
# needs to know: the asset is <BIN>-<os>-<arch>[-<VARIANT>].tar.gz, it is accompanied by
# <asset>.sha256, and it unpacks to a single file named <BIN>.
set -eu

REPO="${HANZO_INSTALL_REPO:-hanzoai/cli}"
BIN="${HANZO_INSTALL_BIN:-hanzo}"
# The second name this same build installs under: what cloud's control binary
# delegates to. One build, two names — never two versions.
DELEGATE="${HANZO_INSTALL_ALIAS-hanzo-cli}"
SIGNER="${HANZO_INSTALL_SIGNER:-}"
VARIANT="${HANZO_INSTALL_VARIANT:-}"
STRICT="${HANZO_INSTALL_STRICT:-0}"
INSTALL_MODE="${HANZO_INSTALL_MODE:-auto}"
RELEASE_BASE="${HANZO_RELEASE_BASE_URL:-https://hanzo.sh/releases}"
ALLOW_DOWNGRADE="${HANZO_ALLOW_DOWNGRADE:-0}"
FORCE_REINSTALL="${HANZO_FORCE_REINSTALL:-0}"
PRINT_SYSTEMD_UNIT=0

DAEMON_USER="hanzo"
DAEMON_GROUP="hanzo"
DAEMON_UID="65500"
DAEMON_GID="65500"
DAEMON_SHELL="/usr/sbin/nologin"
SYSTEMD_DIR="${HANZO_SYSTEMD_DIR:-/etc/systemd/system}"
STATE_DIR="${HANZO_STATE_DIR:-/var/lib/hanzo}"
RUN_DIR="${HANZO_RUN_DIR:-/run/hanzo}"

die() { printf '\n%s: %s\n' "$BIN" "$1" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "need $1 on PATH"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --user)
      INSTALL_MODE="user"
      ;;
    --system)
      INSTALL_MODE="system"
      ;;
    --print-systemd-unit)
      PRINT_SYSTEMD_UNIT=1
      ;;
    -h|--help)
      printf 'Usage: %s [--system | --user] [--print-systemd-unit]\n' "$0"
      exit 0
      ;;
    *)
      die "unknown option '$1'"
      ;;
  esac
  shift
done

case "$INSTALL_MODE" in
  auto|system|user) ;;
  *) die "HANZO_INSTALL_MODE must be auto, system, or user" ;;
esac

render_hardened_systemd_unit() {
  _exec_bin="$1"
  case "$_exec_bin" in
    /*) ;;
    *) die "hardened system unit requires an absolute binary path, got '$_exec_bin'" ;;
  esac
  case "$_exec_bin" in
    /home|/home/*|*/home/*|/root|/root/*)
      die "refusing to generate hardened system unit with /home or /root path: $_exec_bin (use /usr/local/bin or pass --user)"
      ;;
  esac
  cat <<EOF
# Hardened systemd unit for hanzod (dedicated unprivileged system user).
[Unit]
Description=Hanzo Daemon (hanzod)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$DAEMON_USER
Group=$DAEMON_GROUP
ExecStart=$_exec_bin
WorkingDirectory=/var/lib/hanzo
StateDirectory=hanzo
RuntimeDirectory=hanzo
ProtectHome=true
ProtectSystem=strict
PrivateTmp=true
NoNewPrivileges=true
CapabilityBoundingSet=
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths=/var/lib/hanzo /run/hanzo
Environment="HANZO_DATA_DIR=/var/lib/hanzo"
Environment="HANZO_RUN_DIR=/run/hanzo"
Environment="HANZO_REMOTE_EXEC_REQUIRE_VM=1"
Environment="HANZO_RESEARCH_ALLOW_WORKSPACE=0"
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
}

if [ "$PRINT_SYSTEMD_UNIT" = 1 ]; then
  _print_prefix="${HANZO_INSTALL_PREFIX:-/usr/local/bin}"
  render_hardened_systemd_unit "$_print_prefix/hanzod"
  exit 0
fi

need curl
need tar
need awk

case "$STRICT" in 0|1) ;; *) die "HANZO_INSTALL_STRICT must be 0 or 1" ;; esac
# Check the verifier before downloading. Strict mode requires repository- and
# tag-bound provenance for every tool, including those without a pinned workflow.
unchecked=""
has_source_ref=0
if [ -n "$SIGNER" ] || [ "$STRICT" = 1 ]; then
  if ! command -v gh >/dev/null 2>&1; then
    unchecked="needs gh"
  elif ! gh auth status >/dev/null 2>&1; then
    unchecked="needs a signed-in gh"
  else
    gh_help="$(gh attestation verify --help 2>/dev/null || true)"
    if printf '%s' "$gh_help" | grep -q -- '--source-ref'; then
      has_source_ref=1
    fi
    if [ "$has_source_ref" = 0 ] && { [ "$STRICT" = 1 ] || [ -z "$SIGNER" ] || ! printf '%s' "$gh_help" | grep -q -- '--signer-workflow'; }; then
      unchecked="$(gh --version 2>/dev/null | head -1 || true) cannot check an attestation's tag"
    fi
  fi
  if [ "$STRICT" = 1 ] && [ -n "$unchecked" ]; then
    die "strict verification unavailable ($unchecked). Install or upgrade GitHub CLI: https://cli.github.com/ and run gh auth login. Nothing was installed."
  fi
fi

# A private repo answers 404 to an anonymous asset fetch, so carry a token when
# one is available. Public installs need none.
TOKEN="${HANZO_INSTALL_TOKEN:-${GH_TOKEN:-${GITHUB_TOKEN:-}}}"
if [ -z "$TOKEN" ] && command -v gh >/dev/null 2>&1; then
  TOKEN="$(gh auth token 2>/dev/null || true)"
fi
# Never interpolate the token into an argument list: unquoted substitution
# word-splits it into its own argv entry, and curl echoes argv on failure — which
# prints the token. Branch, and keep the header a single quoted argument.
# Whether to draw curl's own progress bar, decided once.
#
# A binary is tens of megabytes and `-s` draws nothing while it comes down, so
# a slow connection is indistinguishable from a hang — which is how somebody
# ends up pressing ctrl-c halfway through an install that was working.
#
# The bar goes to stderr. `curl hanzo.sh | sh` consumes stdout and leaves
# stderr on the terminal, so it is visible in exactly the case this is for.
# Where there is no terminal — CI, a log file, a pipe to tee — a bar is a few
# thousand carriage returns in the transcript, so it stays silent there and
# `-S` keeps errors reported either way.
if [ -t 2 ]; then DL='-#'; else DL='-sS'; fi

get() { # get <url> <dest>
  if [ -n "$TOKEN" ]; then
    curl -fL $DL -H "Authorization: Bearer $TOKEN" "$1" -o "$2"
  else
    curl -fL $DL "$1" -o "$2"
  fi
}
get_stdout() { # get_stdout <url>
  if [ -n "$TOKEN" ]; then
    curl -fsSL -H "Authorization: Bearer $TOKEN" "$1"
  else
    curl -fsSL "$1"
  fi
}

# Published targets: linux-{amd64,arm64}, darwin-{amd64,arm64}, windows-amd64.
os="$(uname -s)"
arch="$(uname -m)"
ext=""
case "$os" in
  Linux)  os=linux ;;
  Darwin) os=darwin ;;
  MINGW*|MSYS*|CYGWIN*|Windows_NT) os=windows; ext=".exe" ;;  # git-bash / msys2
  *) die "unsupported OS '$os'." ;;
esac
case "$arch" in
  x86_64|amd64)  arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture '$arch'." ;;
esac
target="${os}-${arch}"

euid="$(id -u 2>/dev/null || echo 1)"
if [ -n "${HANZO_INSTALL_PREFIX:-}" ]; then
  PREFIX="$HANZO_INSTALL_PREFIX"
elif [ "$os" = linux ] && [ "$INSTALL_MODE" != user ] && [ "$euid" = 0 ]; then
  PREFIX="/usr/local/bin"
else
  PREFIX="$HOME/.local/bin"
fi

# Validate RELEASE_BASE: allow only https:// (or "none"), and strip trailing '/'.
if [ -n "$RELEASE_BASE" ] && [ "$RELEASE_BASE" != "none" ]; then
  case "$RELEASE_BASE" in
    https://*) RELEASE_BASE="${RELEASE_BASE%/}" ;;
    *) die "HANZO_RELEASE_BASE_URL must start with https:// or be 'none', got '$RELEASE_BASE'" ;;
  esac
fi

# Validate REPO and BIN before interpolating into URLs or filenames.
case "$REPO" in
  *[!A-Za-z0-9_./-]*|*..*|/*|*/) die "invalid HANZO_INSTALL_REPO '$REPO'" ;;
  */*) ;;
  *) die "HANZO_INSTALL_REPO must be owner/repo, got '$REPO'" ;;
esac
case "$BIN" in
  ""|*[!A-Za-z0-9_.-]*|*..*) die "invalid HANZO_INSTALL_BIN '$BIN'" ;;
esac

TAG="${HANZO_VERSION:-}"
PINNED_TAG="$TAG"
# An attested tool ships from `vX.Y.Z` tags only: the form its release workflow
# runs on and its tag ruleset guards. Any other tag in its repository is one no
# release of it made, whatever assets it carries.
form='(rust-)?v'
[ -z "$SIGNER" ] || form='v'
if [ -n "$TAG" ]; then
  if [ -n "$SIGNER" ]; then
    printf '%s' "$TAG" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' \
      || die "$TAG is not a release tag of $REPO (vX.Y.Z)"
  else
    # Always reject path traversal / URL injection even when SIGNER is empty.
    printf '%s' "$TAG" | grep -Eq '^[A-Za-z0-9._-]+$' \
      || die "invalid HANZO_VERSION '$TAG'"
    case "$TAG" in *..*) die "invalid HANZO_VERSION '$TAG'" ;; esac
  fi
fi
tmp="$(mktemp -d)"
staged_bin=""
staged_alias=""
staged_unit=""
trap 'rm -rf "$tmp" ${staged_bin:+"$staged_bin"} ${staged_alias:+"$staged_alias"} ${staged_unit:+"$staged_unit"}' EXIT

case "$VARIANT" in
  *[!A-Za-z0-9_.-]*) die "HANZO_INSTALL_VARIANT may only contain letters, digits, '.', '_' and '-'" ;;
esac
asset="${BIN}-${target}${VARIANT:+-$VARIANT}.tar.gz"

# Compare two dotted semver triples X.Y.Z. Prints 1 if a > b, 0 if equal, -1 if a < b.
semver_cmp() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    split(a, pa, "."); split(b, pb, ".");
    for (i = 1; i <= 3; i++) {
      va = (pa[i] == "" ? 0 : pa[i] + 0);
      vb = (pb[i] == "" ? 0 : pb[i] + 0);
      if (va > vb) { print 1; exit }
      if (va < vb) { print -1; exit }
    }
    print 0
  }'
}

strip_tag_prefix() {
  printf '%s' "$1" | sed -E 's/^(rust-)?v//'
}

installed_semver() {
  [ -x "$1" ] || return 1
  # Ignore prerelease suffixes (e.g. 1.2.3-rc.1) so prereleases still upgrade cleanly to stable.
  _raw_v="$("$1" --version 2>/dev/null | head -1 \
    | tr ' ' '\n' | grep -m1 -E '^v?[0-9]+\.[0-9]+\.[0-9]+')" || return 1
  case "$_raw_v" in *-*) return 1 ;; esac
  printf '%s' "$_raw_v" | sed -E 's/^v//; s/[^0-9.].*$//'
}

# Check whether the Factory-native release channel hosts $asset for $1.
# Verifies SHA256SUMS has a 64-hex digest and exact literal filename match
# (supporting both text and GNU binary `*filename` formats).
has_factory() {
  [ -n "$RELEASE_BASE" ] && [ "$RELEASE_BASE" != "none" ] || return 1
  _fsums="$tmp/factory-SHA256SUMS"
  curl -fsSL --proto '=https' --proto-redir '=https' "$RELEASE_BASE/$REPO/$1/SHA256SUMS" -o "$_fsums" 2>/dev/null || return 1
  awk -v a="$asset" '
    $1 ~ /^[0-9a-fA-F]{64}$/ { f=$2; sub(/^\*/, "", f); if (f == a) found=1 }
    END { exit (found ? 0 : 1) }
  ' "$_fsums"
}

factory_latest_tag() {
  [ -n "$RELEASE_BASE" ] && [ "$RELEASE_BASE" != "none" ] || return 1
  _flf="$tmp/factory-latest.txt"
  curl -fsSL --proto '=https' --proto-redir '=https' "$RELEASE_BASE/$REPO/latest.txt" -o "$_flf" 2>/dev/null || return 1
  _ftag="$(head -1 "$_flf" | tr -d '\r\n ')"
  printf '%s' "$_ftag" | grep -Eq "^${form}(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\$" || return 1
  printf '%s' "$_ftag"
}

RELEASE_SOURCE="github"

# The tags come from git's ref advertisement, not the REST API. github.com serves
# it without the API's limit of 60 anonymous calls an hour per address, and
# listing releases through the API cost one call per 100 releases per tool: 8 of
# the 60 for one `curl hanzo.sh | sh`. Behind a shared NAT or on a CI runner the
# limit was spent before the installer ran, and nothing installed.
#
# /latest is not used either: it follows release chronology, which can select an
# older maintenance release over a higher version.
tags() {
  url="https://github.com/$REPO.git/info/refs?service=git-upload-pack"
  if [ -n "$TOKEN" ]; then
    curl -fsS --proto '=https' --proto-redir '=https' -H "Authorization: Basic $(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')" "$url"
  else
    curl -fsS --proto '=https' --proto-redir '=https' "$url"
  fi
}

# has <tag>: does the release at <tag> carry THIS machine's archive and its
# checksum? A release is not one object per product: MCP also publishes
# independent JavaScript versions in the same repository, and a release whose
# build for one target failed still went out with the others (hanzoai/cli
# v8.5.158 has no linux-amd64, hanzoai/mcp rust-v1.1.23 no darwin). Choosing it
# would end the install on a 404 when the release before it has this machine's
# build. A draft's assets answer 404 until it is published, so a draft is never
# chosen either.
has() {
  if [ -z "$TOKEN" ]; then
    curl -fs -I --proto '=https' --proto-redir '=https' -o /dev/null "https://github.com/$REPO/releases/download/$1/$asset.sha256" &&
      curl -fs -I --proto '=https' --proto-redir '=https' -o /dev/null "https://github.com/$REPO/releases/download/$1/$asset"
    return
  fi
  # A private release's download URL answers 404 even with a token; the API
  # names its assets.
  get_stdout "https://api.github.com/repos/$REPO/releases/tags/$1" > "$tmp/release.json" 2>/dev/null &&
    grep -qF "\"$asset\"" "$tmp/release.json" &&
    grep -qF "\"$asset.sha256\"" "$tmp/release.json"
}

# Under --strict or pinned GitHub workflow SIGNER, use GitHub Releases where
# Sigstore attestations live until Factory-native KMS detached signatures ship.
if [ "$STRICT" = 0 ] && [ -z "$SIGNER" ]; then
  if [ -z "$TAG" ]; then
    _factory_candidate="$(factory_latest_tag || true)"
    if [ -n "$_factory_candidate" ] && has_factory "$_factory_candidate"; then
      TAG="$_factory_candidate"
      RELEASE_SOURCE="factory"
    fi
  elif has_factory "$TAG"; then
    RELEASE_SOURCE="factory"
  fi
fi

if [ -z "$TAG" ]; then
  if ! tags > "$tmp/refs"; then
    if [ -n "$TOKEN" ]; then
      TOKEN=""
      tags > "$tmp/refs" || die "could not list the tags of $REPO"
    else
      die "could not list the tags of $REPO"
    fi
  fi
  # One ref per pkt-line, "<len><sha> refs/tags/<tag>", with NULs around the
  # capability list; a peeled "<tag>^{}" line fails the pattern.
  tr '\000' '\n' < "$tmp/refs" | awk -v form="$form" '
    $2 ~ ("^refs/tags/" form "(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$") {
      tag = substr($2, 11); version = tag; sub("^" form, "", version)
      print version "\t" tag
    }' | sort -t . -k1,1nr -k2,2nr -k3,3nr | awk '{ print $2 }' > "$tmp/tags"
  while read -r candidate; do
    if has "$candidate"; then TAG="$candidate"; break; fi
  done < "$tmp/tags"
  [ -n "$TAG" ] || die "no stable release of $REPO has a build for ${target}${VARIANT:+ ($VARIANT)}.
  If $REPO is private, set GH_TOKEN (or run \`gh auth login\`); or pin HANZO_VERSION=vX.Y.Z."
fi

# Anti-downgrade & up-to-date guard: never silently downgrade a newer installed
# binary when upgrading to the latest channel (explicit HANZO_VERSION pins and
# HANZO_ALLOW_DOWNGRADE=1 bypass this guard intentionally). Even when skipping
# download, continue through alias symlink repair, PATH warnings, and systemd setup.
SKIP_DOWNLOAD=0
if [ -z "$PINNED_TAG" ] && [ -x "$PREFIX/$BIN$ext" ]; then
  _cur_ver="$(installed_semver "$PREFIX/$BIN$ext" || true)"
  _new_ver="$(strip_tag_prefix "$TAG")"
  if [ -n "$_cur_ver" ] && [ -n "$_new_ver" ]; then
    _cmp="$(semver_cmp "$_cur_ver" "$_new_ver")"
    if [ "$_cmp" = "1" ] && [ "$ALLOW_DOWNGRADE" != "1" ]; then
      printf '%s: WARNING already newer (installed %s > published %s on %s) — keeping installed build (set HANZO_ALLOW_DOWNGRADE=1 or HANZO_VERSION=%s to downgrade)\n' \
        "$BIN" "$_cur_ver" "$_new_ver" "$RELEASE_SOURCE" "$TAG"
      SKIP_DOWNLOAD=1
    elif [ "$_cmp" = "0" ] && [ "$FORCE_REINSTALL" != "1" ]; then
      printf '%s: already up to date (%s via %s)\n' "$BIN" "$TAG" "$RELEASE_SOURCE"
      SKIP_DOWNLOAD=1
    fi
  fi
fi

if [ "$RELEASE_SOURCE" = "factory" ]; then
  base="$RELEASE_BASE/$REPO/$TAG"
else
  base="https://github.com/$REPO/releases/download/$TAG"
fi

# A private release's browser download URL is not fetchable with a token; assets
# must come from the API by id, with an octet-stream Accept.
fetch() { # fetch <asset-name> <dest>
  if [ "$RELEASE_SOURCE" = "factory" ]; then
    curl -fL --proto '=https' --proto-redir '=https' $DL "$base/$1" -o "$2"
    return
  fi
  if [ -z "$TOKEN" ]; then
    get "$base/$1" "$2"
    return
  fi
  # A private release's browser URL is not token-fetchable; assets come from the
  # API by id, with an octet-stream Accept.
  # Pull the asset id out of the release JSON. GitHub pretty-prints, so collapse
  # the newlines FIRST — otherwise each asset object spans many lines and the
  # "id" never lands on the same record as the "name" we matched.
  id="$(get_stdout "https://api.github.com/repos/$REPO/releases/tags/$TAG" \
      | tr -d '\n' | tr '{' '\n' \
      | grep -F "\"$1\"" \
      | sed -n 's/.*"id": *\([0-9][0-9]*\).*/\1/p' | head -1)"
  [ -n "$id" ] || return 1
  curl -fL $DL -H "Authorization: Bearer $TOKEN" -H "Accept: application/octet-stream" \
    "https://api.github.com/repos/$REPO/releases/assets/$id" -o "$2"
}

if [ "$SKIP_DOWNLOAD" = 0 ]; then
  printf '%s: %s %s%s\n' "$BIN" "$TAG" "$target" "${VARIANT:+ ($VARIANT)}"
  fetch "$asset" "$tmp/$asset" \
    || die "no published build for ${target}${VARIANT:+ ($VARIANT)} at $TAG."
  fetch "$asset.sha256" "$tmp/$asset.sha256" \
    || die "release $TAG has no checksum for $target — refusing to install unverified"

  # Verify BEFORE unpacking: an unverified binary is not installed, ever.
  ( cd "$tmp" && \
    if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$asset.sha256";
    elif command -v shasum   >/dev/null 2>&1; then shasum -a 256 -c "$asset.sha256";
    else die "need sha256sum or shasum to verify the download"; fi ) >/dev/null \
    || die "checksum MISMATCH for $asset — refusing to install"

  # PROVENANCE, for a tool whose releases are attested. The checksum above came
  # from the same release as the archive, so it proves the bytes arrived whole and
  # nothing about where they came from. The attestation does: Sigstore's record
  # that THIS repository's $SIGNER, run for THIS tag, built exactly these bytes.
  # gh carries the verification, so it is checked when a signed-in gh that can
  # verify an attestation's tag is here, and a verification that ran and failed
  # refuses the install, with gh's reason. Otherwise it is not checked, and the
  # line says why and how to check it — never a silent pass.
  if [ -n "$SIGNER" ] || [ "$STRICT" = 1 ]; then
    if [ -z "$unchecked" ]; then
      set -- gh attestation verify "$tmp/$asset" --repo "$REPO"
      if [ "$has_source_ref" = 1 ]; then set -- "$@" --source-ref "refs/tags/$TAG"; fi
      if [ -n "$SIGNER" ]; then set -- "$@" --signer-workflow "$REPO/$SIGNER"; fi
      "$@" > "$tmp/provenance" 2>&1 \
        || { sed 's/^/  /' "$tmp/provenance" >&2
             die "$asset has no matching provenance for $REPO at $TAG — refusing to install"; }
      if [ -n "$SIGNER" ] && [ "$has_source_ref" = 1 ]; then
          printf '%s: provenance: %s/%s built %s at %s\n' "$BIN" "$REPO" "$SIGNER" "$asset" "$TAG"
      elif [ -n "$SIGNER" ]; then
          printf '%s: provenance: %s/%s built %s\n' "$BIN" "$REPO" "$SIGNER" "$asset"
      else
          printf '%s: provenance: verified %s from %s at %s\n' "$BIN" "$asset" "$REPO" "$TAG"
      fi
    else
      printf '%s: provenance not checked (%s): gh attestation verify %s --repo %s --signer-workflow %s/%s --source-ref refs/tags/%s\n' \
        "$BIN" "$unchecked" "$asset" "$REPO" "$REPO" "$SIGNER" "$TAG"
      printf '%s: provenance: upgrade GitHub CLI at https://cli.github.com/, run gh auth login, then rerun this installer.\n' "$BIN"
    fi
  fi

  tar -xzf "$tmp/$asset" -C "$tmp"
  [ -f "$tmp/$BIN$ext" ] || die "archive did not contain '$BIN$ext'"

  mkdir -p "$PREFIX"
  # Stage inside $PREFIX, chmod +x, then atomically rename into place. Never
  # overwrite a live binary in place: on macOS, mutating a mapped executable's
  # vnode triggers kernel OS_REASON_CODESIGNING kills on running launch agents
  # (such as `hanzo beat` and `hanzo link`).
  staged_bin="$PREFIX/.${BIN}${ext}.tmp.$$"
  rm -f "$staged_bin"
  cp "$tmp/$BIN$ext" "$staged_bin"
  chmod 755 "$staged_bin"
  mv -f "$staged_bin" "$PREFIX/$BIN$ext"
  staged_bin=""

  printf '%s: installed %s\n' "$BIN" "$PREFIX/$BIN$ext"
fi

# The SAME build under a second name. cloud's control binary hands every verb it
# does not own to `hanzo-cli` (it resolves that name before `hanzo`), so the two
# names must never be two versions: install one and not the other, or upgrade one
# and not the other, and a user types `hanzo`, gets delegated, and runs an old
# build with no version anywhere on screen. That is not theoretical — a stale
# twin served ~150 commands that no longer existed, silently.
#
# A symlink makes the skew impossible rather than merely unlikely; where links
# are not available (Windows) a copy still matches by version. A caller that
# wants no second name passes HANZO_INSTALL_ALIAS=''.
if [ -n "$DELEGATE" ]; then
  staged_alias="$PREFIX/.${DELEGATE}${ext}.tmp.$$"
  rm -f "$staged_alias"
  if ln -s "$BIN$ext" "$staged_alias" 2>/dev/null && mv -f "$staged_alias" "$PREFIX/$DELEGATE$ext" 2>/dev/null; then
    staged_alias=""
  else
    rm -f "$staged_alias"
    cp "$PREFIX/$BIN$ext" "$staged_alias" && chmod 755 "$staged_alias" && mv -f "$staged_alias" "$PREFIX/$DELEGATE$ext"
    staged_alias=""
  fi
  [ -e "$PREFIX/$DELEGATE$ext" ] \
    || die "could not install the second name $PREFIX/$DELEGATE$ext — a half-install is not an install"
  printf '%s: installed %s (the same build, second name)\n' "$BIN" "$PREFIX/$DELEGATE$ext"
fi

# Retire only the symlink this installer used to create for the CLI. A real
# network-node executable (or a link to hanzod) is never removed.
if [ "$BIN" = hanzo ] && [ "$DELEGATE" = hanzo-cli ] && [ -L "$PREFIX/hanzo-node$ext" ]; then
  old_target=$(readlink "$PREFIX/hanzo-node$ext" || true)
  case "$old_target" in
    "hanzo$ext"|"$PREFIX/hanzo$ext") rm "$PREFIX/hanzo-node$ext" ;;
  esac
fi

# Whatever PATH says, name the copy that would ACTUALLY run. An earlier entry
# wins, and that precedence is exactly how a stale install hides: the user
# upgrades here and keeps running something else, and re-running the installer
# never fixes it because it keeps writing to a directory that never wins.
found="$(command -v "$BIN" 2>/dev/null || true)"
if [ -n "$found" ] && [ "$found" != "$PREFIX/$BIN$ext" ]; then
  printf '%s: WARNING %s comes first on PATH and will run instead of the\n' "$BIN" "$found"
  printf '       build just installed at %s. Remove it, or put %s first.\n' "$PREFIX/$BIN$ext" "$PREFIX"
fi
case ":$PATH:" in
  *":$PREFIX:"*) ;;
  *) printf '%s: %s is not on PATH — add it:\n  export PATH="%s:$PATH"\n' "$BIN" "$PREFIX" "$PREFIX" ;;
esac
# `hanzo auth login` is the one way to sign in.
if [ "$BIN" = hanzo ]; then printf 'hanzo: next → hanzo auth login\n'; fi

group_exists() {
  if command -v getent >/dev/null 2>&1; then
    getent group "$1" >/dev/null 2>&1
  else
    grep -q "^$1:" /etc/group 2>/dev/null
  fi
}

user_exists() {
  if command -v getent >/dev/null 2>&1; then
    getent passwd "$1" >/dev/null 2>&1
  else
    id -u "$1" >/dev/null 2>&1
  fi
}

ensure_hanzod_system_user() {
  if ! group_exists "$DAEMON_GROUP"; then
    if command -v groupadd >/dev/null 2>&1; then
      groupadd -g "$DAEMON_GID" -r "$DAEMON_GROUP"
    elif command -v addgroup >/dev/null 2>&1; then
      addgroup -g "$DAEMON_GID" -S "$DAEMON_GROUP"
    else
      die "need groupadd or addgroup to create system group '$DAEMON_GROUP'"
    fi
  fi
  if ! user_exists "$DAEMON_USER"; then
    if command -v useradd >/dev/null 2>&1; then
      useradd -r -u "$DAEMON_UID" -g "$DAEMON_GID" -d /var/lib/hanzo -s "$DAEMON_SHELL" -M -c "Hanzo Daemon" "$DAEMON_USER"
    elif command -v adduser >/dev/null 2>&1; then
      adduser -S -D -H -u "$DAEMON_UID" -G "$DAEMON_GROUP" -h /var/lib/hanzo -s "$DAEMON_SHELL" "$DAEMON_USER"
    else
      die "need useradd or adduser to create system user '$DAEMON_USER'"
    fi
  fi
  mkdir -p "$STATE_DIR" "$RUN_DIR"
  chown "${DAEMON_UID}:${DAEMON_GID}" "$STATE_DIR" "$RUN_DIR"
  chmod 750 "$STATE_DIR" "$RUN_DIR"
}

render_user_systemd_unit() {
  _exec_bin="$1"
  cat <<EOF
# User-level fallback systemd unit for hanzod.
[Unit]
Description=Hanzo Daemon (hanzod, user fallback)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$_exec_bin
NoNewPrivileges=true
PrivateTmp=true
Environment="HANZO_REMOTE_EXEC_REQUIRE_VM=1"
Environment="HANZO_RESEARCH_ALLOW_WORKSPACE=0"
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF
}

setup_hanzod_systemd() {
  if [ "$INSTALL_MODE" = user ]; then
    printf '%s: WARNING --user fallback installs without dedicated system user %s (%s:%s) isolation; re-run without --user under sudo for hardened %s/hanzo.service\n' \
      "$BIN" "$DAEMON_USER" "$DAEMON_UID" "$DAEMON_GID" "$SYSTEMD_DIR" >&2
    _user_unit_dir="${HANZO_USER_SYSTEMD_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user}"
    mkdir -p "$_user_unit_dir"
    staged_unit="$_user_unit_dir/.hanzo.service.tmp.$$"
    rm -f "$staged_unit"
    render_user_systemd_unit "$PREFIX/$BIN$ext" > "$staged_unit"
    chmod 644 "$staged_unit"
    mv -f "$staged_unit" "$_user_unit_dir/hanzo.service"
    staged_unit=""
    printf '%s: installed user systemd unit %s/hanzo.service\n' "$BIN" "$_user_unit_dir"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl --user daemon-reload >/dev/null 2>&1 || true
      systemctl --user enable hanzo.service >/dev/null 2>&1 || true
    fi
    return 0
  fi

  if [ "$euid" -ne 0 ]; then
    if [ "$INSTALL_MODE" = system ]; then
      die "system install (--system) requires root/sudo to create system user $DAEMON_USER ($DAEMON_UID:$DAEMON_GID) and write $SYSTEMD_DIR/hanzo.service"
    fi
    printf '%s: WARNING non-root install cannot create system user %s (%s:%s) or write %s/hanzo.service; re-run with sudo for hardened system isolation, or pass --user for user-level fallback\n' \
      "$BIN" "$DAEMON_USER" "$DAEMON_UID" "$DAEMON_GID" "$SYSTEMD_DIR" >&2
    return 0
  fi

  _unit_body="$(render_hardened_systemd_unit "$PREFIX/$BIN$ext")"
  ensure_hanzod_system_user
  mkdir -p "$SYSTEMD_DIR"
  staged_unit="$SYSTEMD_DIR/.hanzo.service.tmp.$$"
  rm -f "$staged_unit"
  printf '%s\n' "$_unit_body" > "$staged_unit"
  chmod 644 "$staged_unit"
  mv -f "$staged_unit" "$SYSTEMD_DIR/hanzo.service"
  staged_unit=""
  printf '%s: installed hardened systemd unit %s/hanzo.service (user=%s %s:%s)\n' \
    "$BIN" "$SYSTEMD_DIR" "$DAEMON_USER" "$DAEMON_UID" "$DAEMON_GID"

  if command -v systemctl >/dev/null 2>&1 && { [ -d /run/systemd/system ] || [ "${HANZO_SYSTEMD_FORCE_RELOAD:-0}" = 1 ]; }; then
    systemctl daemon-reload
    systemctl enable hanzo.service
    systemctl restart hanzo.service
  fi
}

if [ "$os" = linux ] && { [ "$BIN" = hanzod ] || [ "${HANZO_INSTALL_SYSTEMD:-0}" = 1 ]; }; then
  setup_hanzod_systemd
elif [ "$INSTALL_MODE" = user ]; then
  printf '%s: WARNING --user mode installs without dedicated system user %s (%s:%s) isolation\n' \
    "$BIN" "$DAEMON_USER" "$DAEMON_UID" "$DAEMON_GID" >&2
fi
