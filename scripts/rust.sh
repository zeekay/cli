# Rust on a build machine, sourced: `. scripts/rust.sh`, then
# `rustup toolchain install stable`.
#
# A compiler downloaded from rust-lang.org or llvm.org needs zlib. A build
# machine made from Nix has it only in its store, where they do not look.
command -v rustup >/dev/null || curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
zlib=$(find /nix/store -maxdepth 3 -name libz.so.1 -print -quit 2>/dev/null || true)
[ -z "$zlib" ] || export LD_LIBRARY_PATH="${zlib%/*}"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "${CARGO_HOME:-$HOME/.cargo}/bin" >> "$GITHUB_PATH"
  [ -z "$zlib" ] || echo "LD_LIBRARY_PATH=$LD_LIBRARY_PATH" >> "$GITHUB_ENV"
fi
