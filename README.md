<p align="center"><img src=".github/hero.svg" alt="hanzo" width="880"></p>

# hanzo — AI engineer in your terminal

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/zeekay/cli&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/zeekay/cli&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/zeekay/cli&ref=main&action=deploy)

The Hanzo CLI. One binary to code with an AI agent, sign in, and drive every product of
the [Hanzo cloud](https://hanzo.ai) from the terminal — plus run the network. Written in
Rust: a single static binary, rustls TLS, no runtime, no daemon.

```bash
hanzo "add pagination to the /v1/orders endpoint and write the tests"
```

## Install

```bash
curl -fsSL https://hanzo.sh | sh
```

One install line, and it is the same one every Hanzo surface prints. It resolves the
release asset for your platform (linux · macOS on amd64 · arm64, Windows on amd64),
verifies its sha256, and puts `hanzo` in `~/.local/bin` — along with `hanzo-mcp` (the
MCP server), `hanzo-dev`, `hanzo-gen`, and `hanzo-zet`. The short names `dev`,
`gen`, `mcp`, and `zt` remain available. Re-run to upgrade.

These are prebuilt native binaries; the installer does not compile crates. Node and
Bot have public source but no downloadable native releases yet, so they are not
included. `hanzo-node` is reserved for the network node, not an alias for the CLI.

A provenance warning means the tool installed but its provenance was not verified.
Use `curl -fsSL https://hanzo.sh | sh -s -- --strict` to require provenance verification
before installation (requires a current, authenticated GitHub CLI and release
attestations). Checksums are required in either mode.

Run `hanzo doctor` to check executable paths, versions, authentication and GPU
runtimes. `--offline` skips network checks; `--verify` downloads current releases
and compares installed bytes against checksummed, provenance-verified artifacts.

`hanzo.sh` drives this repo's `install.sh`, which is the one implementation of
"fetch a Hanzo binary". To install only the CLI: `curl -fsSL https://hanzo.sh | sh -s -- hanzo`.

That is the only install method. Contributors hacking on the CLI itself build from
source (Rust toolchain):

```bash
git clone https://github.com/hanzoai/cli && cd cli
cargo install --path .
```

## Quick start

```bash
# Sign in — interactive picker: Hanzo (OIDC) · OpenAI · Anthropic · paste a key
hanzo auth login

# Bare `hanzo` IS an AI engineer in your terminal — an interactive coding session,
# linked to your cloud (mission-control) when you're signed in.
hanzo

# Or run a task headless
hanzo "fix the failing test in api/handlers.go"

# Who am I, and what's left in the tank
hanzo auth show
hanzo usage summary
hanzo billing balance
```

A group name on its own is not a command — `hanzo usage` and `hanzo auth` print their
subcommands and stop. A first word the CLI does not recognise is read as the task.
`hanzo login` is the one top-level exception, from 8.5.157: it is `hanzo auth login`
under the name people type first. Builds before it (npm 8.5.156, brew 1.9.57) read
`hanzo login` as a task, so `hanzo auth login` is the form every channel answers.

## Coding — `hanzo dev`

`hanzo dev` is the one launcher. It wraps a local coding agent as a session-aware,
resumable, portable object: the Hanzo MCP toolset is attached and a signed-in session
streams live to mission-control. Auto-approve is on by default; the repo's own
`.mcp.json` is trust-gated off unless you opt in.

Plain `hanzo dev` runs our own Hanzo Dev agent — `curl -fsSL https://hanzo.sh | sh`
installs it. Another tool is a flag: `--claude`, `--codex`, `--cursor` (`--agent`) or
`--agy`. A third-party tool talks straight to the account it is already signed in to;
`--metered` runs it on Hanzo's metered models instead. Hanzo Dev's account is Hanzo's, so
it uses the cloud when you are signed in.

```bash
hanzo dev "port this module to async"       # our own agent, headless on that task
hanzo dev --claude "fix the failing test"   # Claude Code, on your own Claude account
hanzo dev --claude -- -c                    # args after `--` go to the tool
hanzo dev --codex --metered "…"             # Codex on Hanzo's metered models
hanzo dev --model enso-ultra "refactor the auth middleware"
hanzo dev --resume <session-id>             # continue a prior session
hanzo dev --ask "…"                         # confirm each action (alias: --safe)
hanzo dev --no-link "…"                     # keep it local, don't stream to cloud
```

`hanzo --cloud "task"` executes remotely in a Hanzo sandbox and returns a session
ID. Add `--watch` to follow progress; closing the terminal leaves the cloud run
working. `hanzo --cloud` lists runs, and `hanzo --teleport SESSION_ID` fetches a
finished run's branch. See [Cloud coding sessions](CLOUD-SESSIONS.md) for setup,
follow-ups, and the supported workflow.

`hanzo code` also serves the code index (`search`, `index`, `context`, `file`,
`tree`, `ask`). Its task form forwards to `hanzo dev`; `hanzo code --cloud` uses
the same remote execution path.

Enso and Zen models (`enso`, `enso-flash`, `enso-pro`, `enso-ultra`, `zen6`, …) are Hanzo's own
family; the gateway is the sole authority on the model catalog.

## Commands

The CLI is a resource-noun tree — `hanzo <resource> <command>`. Cloud capabilities
beyond the hand-written resources appear as first-class **generated product
subcommands** (`hanzo <product> <resource…> <verb>`, typed from the OpenAPI specs) —
the one interface to `api.hanzo.ai/v1`. There is no `hanzo api` verb and no raw-path
escape.

### Identity & billing

Multi-identity, like `gh auth switch` — hold many principals at once and switch
between them; a second login never clobbers the first.

```bash
hanzo auth login [--provider hanzo|openai|anthropic] [--token -] [--account owner/name|email] [--choose]
hanzo auth show                 # the active identity
hanzo auth list                 # every identity, active one marked
hanzo auth use [owner/name]     # switch active identity
hanzo auth token                # the active short-lived access token
hanzo auth link list            # AI provider accounts signed in on your machines
hanzo auth logout [identity] [--all]
hanzo usage summary             # your own footprint over a window
hanzo usage samples             # per-provider: one linked account's own plan
hanzo billing balance | topup
hanzo provider connect|verify|disconnect <provider>  # add / re-check / drop a connector (e.g. cloudflare)
hanzo connection list|rm [id]                        # your connectors across providers, and forget one
```

Holding more than one identity, `auth login` asks hanzo.id for its account chooser
(the accounts signed in on that browser, and "Use another account") instead of
continuing as the browser's latest session; `--account` names the account and
`--choose` shows the chooser regardless. The account you choose becomes active;
one hanzo.id answered with on its own is added beside the active identity, and
the output says which identity the terminal uses. `auth logout` revokes the
session at IAM and signs the browser out of hanzo.id too, so the next sign-in
asks again.

Secrets arrive on **stdin only**, never argv (`--token -`) — nothing lands in
shell history, `ps`, or CI logs. Credentials live in the OS keychain (macOS /
Windows) or an owner-only `0600` file otherwise.

### Cloud

```bash
hanzo agent run <ref>                    # run one of your org's agents, keep the run
hanzo compute clusters create|list|rm    # the compute you rent, and BYO clusters
hanzo compute clusters pools create|rm|scale   # node pools on a cluster
hanzo compute fleet get                  # everything you bring: BYO machines + clusters (DO / AWS / GCP)
hanzo engine serve <model>               # serve a model locally on an OpenAI-compatible endpoint
hanzo up [--link <cluster>]     # local k3s in a microVM; writes ~/.kube/hanzo.yaml
hanzo host serve [service]      # the Hanzo Cloud API from this machine (was `hanzo up`)
```

`engine serve` needs the Hanzo engine binary on PATH (or `HANZO_ENGINE_BIN`); it is not
part of this install and the command says so when it is missing.

### Graph

Your org's statements with their sources and two times: `--as-of` is when a thing was
so, `--as-known` is how much the graph had heard. The model is at
[docs.hanzo.ai/docs/openapi/graph](https://docs.hanzo.ai/docs/openapi/graph).

```bash
hanzo graph create --assertions '{"entity":"acme/svc/api","relation":"owner","value":"acme/team/core","names":true,"at":"2026-09-01T00:00:00Z","source":"wiki/api"}'
hanzo graph get --entity acme/svc/api --as-known 2026-09-15T00:00:00Z    # every version, oldest first
hanzo graph search --q 'billing owner'
hanzo graph resolve --entity acme/svc/api --relation owner --as-of 2026-09-01T00:00:00Z --as-known 2026-09-15T00:00:00Z
hanzo graph neighbors --seeds acme/svc/api --relation depends --depth 2 --as-of 2026-09-01T00:00:00Z
hanzo graph path --from acme/svc/api --to acme/team/core --direction both
hanzo graph diff --entity acme/svc/api --from 2026-08-01T00:00:00Z --to 2026-09-01T00:00:00Z
hanzo graph communities --as-of 2026-09-01T00:00:00Z
hanzo graph answer --question 'Which teams own the billing services?'
hanzo graph vocabulary                                                    # relations, schema, the rule
hanzo graph extract --source wiki/api --text "$(cat page.md)"             # what it states, recording nothing
hanzo graph ingest --source wiki/api --at 2026-09-01T00:00:00Z --text "$(cat page.md)"
hanzo graph erase --entity acme/person/42 --reason 'DSR-1187'            # org admin only
```

### Network & wallet

```bash
hanzo network list|current|use <name>|add <name> …   # sovereign L1: network_id == chain_id
hanzo wallet show|address|create [--local]|import|use|list   # PQ cloud custody (KMS/MPC) or local keychain
```

### Fabric & fleet — hanzo.network

```bash
hanzo chain …                   # run/join the L1 chain node (hanzod); `fabric` is a deprecated alias
hanzo runner …                  # provide this machine as a CI runner
hanzo link                      # link this machine: org network, fleet, a shell the console drives
hanzo link host [name host:port] [--install]   # host services on Hanzo ZT; a name publishes it first
hanzo link dial <service> <port> [--install]   # a local port onto a service on Hanzo ZT
hanzo link status | rm <name>   # what is up here; unpublish
```

`hanzo-cli` is not a second program: the installer writes it as a symlink to this same
binary, because cloud's Go control binary resolves that name first and delegates to it.
One build, two names, so the two can never be different versions.

### Build & ship

```bash
hanzo init [template]           # scaffold a new project
hanzo build [path] -t <ref> --push  # an image built by BuildKit in its own microVM; -o <file> for an OCI archive
hanzo share <port|host:port|url># public https://<token>.share.hanzo.ai URL on the zero-trust fabric
hanzo scan <path>               # find exposed secrets before you commit (non-zero on a find)
hanzo mcp                       # every tool your org can call, in one list
```

## Configuration

- `hanzo config list | get <key> | set <key> <value>` — non-secret local settings,
  stored at `~/.config/hanzo/config.toml` (network selection, active identity index,
  custom networks). Never holds token material.
- `~/.hanzo/settings.json` — coding-agent defaults: `model`, `smallFastModel`,
  `autoApprove`, `mcp`, `contextWindow`. Every key is optional; an explicit CLI flag
  or process env always wins.

Global flags valid on any subcommand: `--config <file>`, `--verbose`.

## Build from source

```bash
cargo build            # build gate
cargo test             # full suite: unit tests + shipped-binary tests (assert_cmd)
cargo clippy --bin hanzo
```

`tests/cli.rs` runs the real binary with real argv and exit codes; state is isolated
behind `--config <tempdir>`. The live auth flow is gated on `HANZO_E2E_TOKEN` (a real
`hanzo.id` bearer) and honestly skips when absent.

## Contributing

Issues and PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © Hanzo AI

## Support

- Docs: https://docs.hanzo.ai
- Issues: https://github.com/hanzoai/cli/issues
- Email: support@hanzo.ai

## Hanzo — the Open AI Cloud

Open source · every language · on-chain settlement. [hanzo.ai](https://hanzo.ai) · [docs.hanzo.ai](https://docs.hanzo.ai)

**SDKs in every language** — [Python](https://github.com/hanzoai/python-sdk) (flagship) · [TypeScript](https://github.com/hanzo-js/sdk) · [Go](https://github.com/hanzo-go/sdk) · [Rust](https://crates.io/crates/hanzo-client) · [C++](https://github.com/hanzo-cpp/sdk) · [Swift](https://github.com/hanzo-swift/sdk) · [Kotlin](https://github.com/hanzo-kt/sdk) · [umbrella](https://github.com/hanzoai/sdk)
