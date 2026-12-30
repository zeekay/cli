<p align="center"><img src=".github/hero.svg" alt="hanzo" width="880"></p>

# hanzo — AI engineer in your terminal

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/cli&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/cli&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/cli&ref=main&action=deploy)

The Hanzo CLI. One binary to code with an AI agent, sign in, and drive every product of
the [Hanzo cloud](https://hanzo.ai) from the terminal — plus run the network. Written in
Rust: a single static binary, rustls TLS, no runtime, no daemon.

```bash
hanzo "add pagination to the /v1/orders endpoint and write the tests"
```

## Install

```bash
curl -fsSL https://hanzo.sh | sh
npm i -g hanzo
```

One install line on Unix (`curl -fsSL https://hanzo.sh | sh`) or cross-platform via npm (`npm i -g hanzo`, including Windows). It resolves the
release asset for your platform (linux · macOS on amd64 · arm64, Windows on amd64),
verifies its sha256, and puts `hanzo` in `~/.local/bin` (or `@hanzo/cli/bin`) — and lazily fetches companion tools (`hanzo-mcp`, `hanzo-engine`, `hanzo-node`, `hanzo-vm`, `hanzo-zet`, `hanzo-gen`) on demand. `hanzo` is the one command you type, and the installer brings what it runs. The short names `gen`, `mcp`, and `zt` remain available. Re-run to upgrade.

These are prebuilt native binaries; the installer does not compile crates. Node and
Bot have public source but no downloadable native releases yet, so they are not
included. `hanzo-node` is reserved for the network node, not an alias for the CLI.

A provenance warning means the tool installed but its provenance was not verified.
Use `curl -fsSL https://hanzo.sh | sh -s -- --strict` to require provenance verification
before installation (requires a current, authenticated GitHub CLI and release
attestations). Checksums are required in either mode.

`hanzo upgrade [tool…]` brings every Hanzo tool and installed agent to its current release. It never replaces a newer `hanzo` with an older release unless `HANZO_VERSION` names that release or `HANZO_ALLOW_DOWNGRADE=1` is set. Windows always takes the latest release (`HANZO_VERSION` does not select one there), and only `HANZO_ALLOW_DOWNGRADE=1` overrides the guard.

Run `hanzo doctor` to check executable paths, versions, authentication, GPU
runtimes, local kubeconfig validity (`~/.hanzo/kube.yml`), default port
conflicts (`8080`, `9090`, `1234`, `8000`), and stale runtime sockets.
`--offline` skips network checks; `--verify` downloads current releases and
compares installed bytes against checksummed, provenance-verified artifacts.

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
hanzo auth whoami
hanzo usage summary
hanzo billing balance
```

A group name on its own is not a command — `hanzo usage` and `hanzo auth` print their
subcommands and stop. A first word the CLI does not recognise is read as the task. Sign
in with `hanzo auth login`; there is no shorter spelling. A word that is no verb of its
group is refused in one line that names the verb to use and lists the group's verbs.

## Coding — `hanzo dev`

`hanzo dev` is the one launcher. It wraps a local coding agent as a session-aware,
resumable, portable object: the Hanzo MCP toolset is attached and a signed-in session
streams live to mission-control. Auto-approve is on by default; the repo's own
`.mcp.json` is trust-gated off unless you opt in.

Plain `hanzo dev` (the same as bare `hanzo`) runs Hanzo's own agent — `curl -fsSL https://hanzo.sh | sh`
installs it. Another tool is a flag: `--claude`, `--codex`, `--cursor` (`--agent`) or
`--agy`. A third-party tool talks straight to the account it is already signed in to;
`--metered` runs it on Hanzo's metered models instead. Hanzo's own agent uses Hanzo's account, so
it uses the cloud when you are signed in.

In a terminal it opens the full interface: the conversation, live output, diffs,
approvals, `/model`, `/resume` and the rest of the slash commands. With a task on the
command line it answers and exits.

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

Enso and Zen models (`enso-auto`, the default, then `enso-flash`, `enso-pro`, `enso-max`,
`enso-ultra`, and `zen6`, …) are Hanzo's own family; the gateway is the sole authority on
the model catalog.

### Inspect and withdraw corrections

Run these commands at the root of the project where you used `hanzo dev --learn`.

```bash
hanzo weights corrections
hanzo weights corrections --scope personal --json
hanzo weights corrections --show-text
hanzo weights corrections --shadow
hanzo weights revoke <correction-id> [--scope personal] [--engine-url <url>]
```

The default list shows metadata for project corrections recorded locally.
Use `--show-text` to include redacted instructions. Named user and organization
records stay outside this local interface. The shadow report returns aggregate
counts from opted-in workflows, without prompts or decisions.

Revocation requires the full ID in the same scope. It appends a withdrawal
record, excludes the linked evidence from future compilation and blocks reuse
of affected revisions. If the active revision depends on it, the command also
rolls back that scope to its baseline. If the Engine is unreachable, the
withdrawal still persists. Reconnect and run
`hanzo weights rollback base --scope project --engine-url <url>` (or use
`--scope personal`) before resuming inference. The log and historical artifacts
remain on disk.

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
hanzo auth login [--provider hanzo|openai|anthropic] [--token -] [--account owner/name|email] [--ttl 8h]
hanzo auth whoami [--json]      # the active identity
hanzo auth list [--json]        # every identity, active one marked
hanzo auth switch [owner/name]  # make an identity the active one, everywhere
hanzo auth token [--ttl 15m]    # the active access token, or a new one that ends sooner
hanzo auth link list            # AI provider accounts signed in on your machines
hanzo auth logout [identity] [--all]
hanzo usage summary             # your own footprint over a window
hanzo usage samples             # per-provider: one linked account's own plan
hanzo billing balance | topup
hanzo provider connect|verify|disconnect <provider>  # add / re-check / drop a connector (e.g. cloudflare)
hanzo connection list|rm [id]                        # your connectors across providers, and forget one
```

`auth login` asks hanzo.ai for its account chooser every time (the accounts
signed in on that browser, and "Use another account") instead of continuing as
the browser's latest session; `--account` names the account instead. The
account you choose becomes active, and the output says which identity the
terminal uses. `auth logout` revokes the
session at IAM and signs the browser out of hanzo.ai too, so the next sign-in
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
hanzo up [--link <cluster>]     # local k3s in a microVM; writes ~/.hanzo/kube.yml
hanzo host serve [service]      # the Hanzo Cloud API from this machine (was `hanzo up`)
```

`engine serve` needs the Hanzo engine binary on PATH (or `HANZO_ENGINE_BIN`); it is not
part of this install and the command says so when it is missing.

### Local microVMs

`hanzo up plan` checks the local runtime without booting it. On Linux and Apple
Silicon the default is a managed guest for k3s and Cloud. Pods inside that guest
share its kernel. Customer workloads that need separate guest kernels still need
a qualified per-pod runtime in the cluster.

| Command | Scope |
| --- | --- |
| `hanzo vm --help` | Show the local lifecycle and companion commands without installing anything. |
| `hanzo vm status --json` | Inspect the local runtime. |
| `hanzo sandbox exec --vm -- uname -m` | Run one command in a disposable Linux guest. Project `vm.json` is ignored and guest networking is off. |
| `hanzo sandbox exec --vm --allow-net -- COMMAND` | Enable networking for this guest. |
| `hanzo vm run --help` | Show advanced guest options, including explicit mounts. |

Linux ARM64 launches require a companion whose `hanzo-vm capabilities`
reports `exclusive_guest_cid` as true. This includes local builds and checkpoint
creation. The original 2.0.2 release lacks this capability. Install the corrected
companion first. A running older guest must be replaced before it can benefit
from the change.

A host k3s listener on port 6443 blocks the default launch. The CLI leaves that
cluster alone. Selecting host k3s with `--native` or `HANZO_RUNTIME=native` also
requires `--allow-runc` on each invocation, including a rollback to a native
blueprint. Inspect the intended backend with `hanzo up --native plan --json`.
This acknowledgement grants no Kubernetes permissions. Cluster admission and
namespace approval still apply.

> Enabling runc runs this workload on the host kernel. A container escape gives the workload control of the node and every tenant on it. Enable it only for system components that cannot run in a microVM, in a namespace approved by a SuperAdmin.

The default Cloud tag is resolved to a platform digest at deployment time.
For a repeatable image across separate launches, pass a digest with `--cloud`.
`--strict-registry` restricts the registry and artifact sources.

### Creative media & Hyperframe graphics

`hanzo frame` drives the Hyperframe graphic compositor (`POST /v1/frame/generations` and `POST /v1/frame/edits`): it strips copy/diff instructions from the diffusion prompt so `iro` (`qwen-image`, `qwen-image-edit`, `z-image-turbo`, `flux-3`) renders a strictly text-free background, detects the terminal/panel surface, and composites crisp `@hanzo/font` (`Zen` + `Zen Mono`) typography and interactive UI layers on top.

```bash
hanzo frame generations --model iro --prompt 'A white canvas with a soft dot-grid, one dark rounded terminal showing a small diff, thin black contour lines flowing out of it, monochrome, with open space on the left for "Describe the change. Dev ships it."'
hanzo frame edits --background-b64 "$BG_B64" --layout split-right --theme glass --headline "Ship it." --accent "Zero drift."
hanzo images generations --data '{"model":"iro","prompt":"minimal monochrome architectural contours on a white dot-grid"}'
hanzo videos generations --data '{"model":"koma","prompt":"slow camera push across monochrome contour lines"}'
```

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

### Fabric, Zero-Trust & Kubernetes — `hanzo link` & `hanzo k8s`

```bash
hanzo k8s                       # ZT tunnel status (:26443 + :5433), nodes & workloads in -n hanzo
hanzo k8s get pods -n hanzo     # any kubectl command over the native Zero-Trust tunnel (alias: hanzo kubectl)
hanzo k8s logs cloud --tail=50  # tail deployment logs in -n hanzo
hanzo k8s restart cloud         # rollout restart + status in -n hanzo
hanzo k8s helm list             # run helm against the ZT-tunneled cluster (defaults to -n hanzo)
hanzo k8s tunnel                # ensure k8s.hanzo (:26443) and hanzo-sql (:5433) tunnels are up
hanzo k8s zt                    # inspect Hanzo ZT identity, published services, and active tunnels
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
hanzo init NAME --template rust # scaffold a new project
hanzo init --learn .            # enable Gen memory in an existing trusted project
hanzo build [path] -t <ref> --push  # an image built by BuildKit in its own microVM; -o <file> for an OCI archive
hanzo factory status            # the Factory's runners, its queue, the latest run of each repository
hanzo factory runs [--repo owner/name]   # recent runs; `cancel` / `rerun` owner/name RUN act on one
hanzo factory build -t <ref>    # build the pushed commit on the Factory's runners; prints image@digest
hanzo factory watch <build-id> # reconnect to an accepted image build after disconnecting
hanzo share <port|host:port|url># public https://<token>.share.hanzo.ai URL on the zero-trust fabric
hanzo scan <path>               # find exposed secrets before you commit (non-zero on a find)
hanzo mcp                       # every tool your org can call, in one list
```

### Continuous Learning Alpha (`hanzo learn`)

Manage local HMEM 2.0 stores or the Hanzo Cloud `/v1/learning` control plane (default-off, explicit opt-in consent, Immutable Safety Boundary, AES-256-GCM `.hmempkg` checkpoints, and one-click rollback). When `--remote` or `--api-base` is passed, `hanzo learn` automatically forwards your active `hanzo auth` IAM bearer token via `HANZO_API_TOKEN`.

```bash
hanzo learn --remote status --json
hanzo learn --remote consent --opt-in --scope project --scope semantic --rsi-alpha
hanzo learn --remote skills list --json
hanzo learn --remote export --output state.hmempkg
hanzo learn --remote rollback --version 1
hanzo learn --remote reset --confirm
hanzo learn budget --probe
```

### Local project memory for Zen 7

From a trusted checkout, run `hanzo init --learn .`. This enables project learning
and extracts source facts into `.hanzo/memory/facts.jsonl`. Repeating the command
adds new facts and skips identical ones. Deleted or changed declarations can leave
older facts behind. Review memory before compiling.

```sh
hanzo init --learn . --all-sources --dependency vendor/widget
hanzo init --learn . --compile
hanzo weights status
```

The default scan covers up to 500 files and 512 facts per root. `--all-sources`
removes those two limits. The scanner extracts selected declarations and invariants
from supported Rust, Python, Go, JS/TS and C/C++ sources up to 512 KiB. It skips
symlinks and standard dependency and build directories. Use repeated `--dependency`
flags for trusted local dependency trees inside the project. No packages are fetched.
The scanner uses its own exclusions and secret filters. Git ignore patterns alone
do not protect sensitive code.

`--compile` requests a single resident Engine compilation. A pending revision
means there is no qualified update yet. Check the revision and evaluate it before
activation. Indexing alone does not change the base model.

For a fresh headless turn with indexed project facts, use a trusted local Engine.

```sh
hanzo gen exec --api http://127.0.0.1:36900 -m zen7 --no-tools "Where is the retry policy defined?"
hanzo gen exec --skip-project-memory --api http://127.0.0.1:36900 -m zen7 --no-tools "Where is the retry policy defined?"
```

Fresh local headless sessions automatically recall up to 24 ranked facts and
recent verified pitfalls from an enabled project. Empty projects work as usual.
Use `--skip-project-memory` to skip recall for one invocation or `--project-memory`
to require a nonempty index. Automatic headless recall requires loopback HTTP.
Set `HANZO_LOCAL_ENGINE_TOKEN` for an authenticated local Engine.
Skipping recall leaves saved data and any active Engine weights intact. For a
blind baseline also isolate the workspace, use clean weights and avoid tools
that can read memory files.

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
`hanzo.ai` bearer) and honestly skips when absent.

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
