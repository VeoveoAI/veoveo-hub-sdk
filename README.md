# veoveo-hub-sdk

The Rust SDK for Veoveo MCP servers and clients. A server built on it registers itself
with the Hub, verifies the identity the Hub forwards with each request, checks
permissions from one requirement table, serves its documents and contract declaration,
runs durable Tasks that wait on outside providers without holding a worker, records
their usage and publishes resource changes. Its MCP surface is written once in
typed Rust. The SDK builds on [veoveo-core](https://github.com/VeoveoAI/veoveo-core),
which holds the protocol-independent platform, and on rmcp, the official MCP Rust SDK.

## Crates

| Crate | Purpose |
|---|---|
| `veoveo-hub-sdk` | The library: the [hosted MCP server contract](crates/veoveo-hub-sdk/DESIGN.md), hosting, forwarded identity, [registration](crates/veoveo-hub-sdk/src/registration/DESIGN.md), [calls to other servers](crates/veoveo-hub-sdk/DESIGN.md#calls-to-other-servers), [MCP Apps](crates/veoveo-hub-sdk/src/apps/DESIGN.md), the MCP Tasks adapter, [Task work](crates/veoveo-hub-sdk/DESIGN.md#task-work) with steps, operations and usage, and the MCP audit vocabulary |
| `veoveo-hub-sdk-fixture` | The [Observatory test server](crates/veoveo-hub-sdk-fixture/DESIGN.md), Ledger and Relay for calls between servers, Foundry and its fake provider Kiln for operations and usage, and the tool-input fixtures servers use in their tests |
| `veoveo-hub-sdk-cli` | The [Veoveo CLI](crates/veoveo-hub-sdk-cli/DESIGN.md) `veoveo`, with Hub MCP, Factory and native Lore commands |

Resources and tools are authored as typed declarations. `ResourceRead` binds an
address to its content, `ToolCall` binds input to a single output, and collection
routes use Core's `Collection`, `Pager` and immutable `Page<C>`. The shared route
builder supplies descriptors, authorization requirements, dispatch and schemas from
those associations. Thin attributes generate ordinary trait implementations.
The previous conformance crate, certification commands and per-rule owner profiles
have been removed. Dynamic authorization, transport and database behavior remain
ordinary implementation tests.

Manual proof assets remain for [resource authorization](proofs/authorization/README.md)
and [repository details](proofs/repository_grants/README.md), within their recorded
source/refinement boundaries. The stale `internal_auth` proof package was removed
with the Work Context cleanup; its [pinned history](https://github.com/VeoveoAI/veoveo-hub-sdk/tree/a85b72d37bb8e8a90c5c46ed6f1984aae7da9250/proofs/internal_auth)
remains available. No current complete issuer/verifier or Skills proof is claimed,
and the broad verification campaign remains paused.


## Install the CLI

From the SDK checkout with its pinned Rust toolchain, install the single native binary:

```sh
cargo install --locked --path crates/veoveo-hub-sdk-cli
veoveo --hub https://veoveo.example.com --interactive login
veoveo whoami
veoveo status
veoveo capabilities factory
veoveo factory list
veoveo lore repositories
```

Use your installation's public origin for the first sign-in. Subsequent commands
use the single saved Hub for the selected profile. Set `--hub` or `VEOVEO_CLI_HUB`
when you have multiple Hubs for that profile. `--hub` takes precedence.

Save named connection defaults when you work with multiple installations.

```sh
veoveo context set work --hub https://veoveo.example.com --profile local
veoveo context use work
veoveo context show
veoveo doctor
veoveo --context work capabilities console__status --schema
```

`context list` and `context remove <name>` manage the local list. Contexts hold
connection defaults. Each connection flag overrides its environment variable
and each environment variable overrides the saved default. `--context` or
`VEOVEO_CLI_CONTEXT` selects a context for one invocation. Sign-in stores grants
by Hub origin and profile. The Computer's runtime continues to supply its own
connection.

The SDK checkout supplies the build flags and the dependency patches for embedded Lore.
Builds need the platform's C toolchain and CMake when building AWS-LC from source.
The embedded client runs without a separate Lore executable.

`veoveo lore repositories` lists accessible repositories through the Hub catalog
on a standalone client and the Repo MCP tool in a Computer. `veoveo lore clone`
and `veoveo lore push` transfer files and revisions through native gRPC. A standalone
client tunnels gRPC through the selected Hub's WebSocket and reuses its Lore sign-in
after approval. A Computer reaches the same Lore service through its managed native
connection and reuses its owner's runtime credentials.
See the [native transport sequence](crates/veoveo-hub-sdk-cli/DESIGN.md#native-transport-through-hub).

```sh
veoveo --interactive lore login
veoveo lore clone demo
cd demo
veoveo lore status
veoveo lore branch create preview
veoveo lore stage .
veoveo lore commit -m "Update demo"
veoveo lore push
veoveo factory status
veoveo factory logs
```

Use `veoveo lore stage --offline .` when working without a connection. New
clones prepare the metadata needed for local staging. `veoveo lore stage .` in
a remote checkout can read metadata from the configured Lore deployment.

Set `VEOVEO_CLI_LORE_TIMINGS=1` to include native connection and sign-in phase
durations on stderr.

Use `veoveo lore push --wait` when the branch serves a Factory instance under an
existing watch. It waits for the exact pushed revision to serve. A plain `lore push`
works for any native repository. Use `veoveo factory watch` explicitly to start
watching the current repository.
Use `veoveo factory select <server> --current` to explicitly select its branch.
`lore activity` and `lore access <repository>` read the caller's MCP tools.
Run `veoveo computer status` inside a managed Computer. The
[Console Computer tool](https://github.com/VeoveoAI/veoveo-mcp-console/blob/main/crates/veoveo-mcp-console/DESIGN.md#the-computer-tool)
requires the Computers profile. A standalone profile may discover the tool
and still be refused when it calls it. Only `computer restart` requests a restart.

Agents can verify existing Hub and Lore sign-ins and inspect a working tree without
opening a browser or waiting for approval. In a Computer the runtime supplies
the sign-ins.

```sh
veoveo --non-interactive --json login
veoveo --non-interactive --json --timeout 90 doctor --all
veoveo --non-interactive --json doctor --all --repository demo
veoveo --non-interactive --json lore login
veoveo --json lore status
veoveo --json factory list
```

`doctor` checks the effective Hub connection and MCP discovery. `doctor --all`
uses the same native Lore sign-in and transport as ordinary repository commands,
checks whether the current or named repository is visible to that identity,
and reports failed or skipped checks with elapsed time and suggested actions.
It never requests a new human approval. Without a remote checkout, pass
`--repository` to include this check. Use `veoveo --json tools` to inspect
specific MCP tool names. To verify file transfer, clone into an empty directory
and compare the revision and file contents with the expected result.
`--timeout <seconds>` (or `VEOVEO_CLI_TIMEOUT`) accepts 1 through 86400 seconds.
The default for `doctor --all` is 90 seconds. Other unattended commands get
10 minutes, or one hour for native Lore work. Individual operations can have
shorter limits. On a timed-out write, inspect its Task or repository
state before retrying. A native push reports an acknowledged `push` receipt in
JSON. A Factory wait failure retains that receipt. A partially acknowledged push
reports `partialPush` on failure.

Redirected input or output and `--json` default to noninteractive. An agent can
also set `VEOVEO_CLI_NON_INTERACTIVE=true`. Missing sign-ins exit with a
`sign_in_required` error and the command to sign in. Lore uses terminal approval instructions when running in a
Computer and keeps the Computer's managed owner credentials for its work.

On macOS, noninteractive Lore commands run with Keychain prompts disabled. If a
stored Lore sign-in needs approval, run `veoveo --interactive lore login` and
allow Keychain access when prompted. An ad hoc rebuild can require that approval
again. See the [CLI distribution design](crates/veoveo-hub-sdk-cli/DESIGN.md#distribution)
for signing release builds.

Generate a shell completion script with `veoveo completions zsh`, `veoveo
completions bash`, `veoveo completions fish`, or `veoveo completions powershell`.

Installation operators can inspect desired pins offline. For live checks use the
[installer from the installation checkout](https://github.com/VeoveoAI/veoveo-template-installation/blob/main/installer/README.md)
with support for diagnostic JSON. The preflight example allows for 50 GiB of
additional writes. Substitute the expected peak for the work you plan to run.

```sh
veoveo installation versions --repository /path/to/installation
veoveo installation doctor --repository /path/to/installation --private /path/to/private
veoveo --json installation preflight --repository /path/to/installation --private /path/to/private --peak-bytes 53687091200
veoveo installation plan --repository /path/to/installation --private /path/to/private
veoveo installation verify --repository /path/to/installation --private /path/to/private --json
```

`installation apply`, `installation recover --step <step>`, and `installation
identity-check` delegate to `veoveo-installer`. Use `--installer` or
`VEOVEO_INSTALLER` to select it. Delegated commands require `--private` or
`VEOVEO_INSTALLER_PRIVATE`. Offline `installation versions` reads the public
component lock directly. A plan exits 0 when state matches, 2 for differences,
3 for unreadable state, 4 when both occur, and 1 when planning fails. Review
the diagnostic checks and the human-readable plan before making changes.

If a host outage leaves an always-on platform sandbox stopped, check
`installation doctor` and review `installation plan --step <step>`. When
the stop was unintended, `installation recover --step <step> --start-stopped`
starts matching stopped sandboxes and refuses other changes. Use `veoveo doctor`
afterward to verify MCP discovery. Its report identifies missing providers by
server, surface and reason even when other providers return tools successfully.

Projects that use only the CLI package's Rust library can declare it with
`default-features = false` to exclude the executable and native Lore dependency.

## Qualify an installed CLI

The ignored installed CLI integration tests exercise caller diagnostics, repository
access and exact native clone contents, as well as operator installation doctor,
preflight and scoped plan. They accept independent binary and revision references
and reuse the selected caller's existing sign-in, including managed Computers.

Three additional explicitly opted-in tests use a disposable private watched fixture
for exact Lore-to-Factory publication, reader push denial and restricted repository
access. Follow the [qualification guide](crates/veoveo-hub-sdk-cli/tests/installed_qualification/README.md)
for fixture preparation, the five commands, input requirements, and sanitized
evidence.

## Features

| Feature of `veoveo-hub-sdk` | Gives | Pulls in |
|---|---|---|
| `contract` | Declarations and wire types a server shares with its consumers: identity, registration and authorization declarations, typed tool calls and resource reads, the token exchange, Hub metadata, document and contract declarations, MCP audit details, usage kinds and Task cost | veoveo-types, the audit envelope, the usage ledger's types, Serde and Schemars |
| `client` | Typed calls, Task handles and typed resource reads and waits through a Hub profile | rmcp's client and Streamable HTTP client transport, tokio and reqwest; no rmcp server or macros |
| `client-credentials` | `client` plus a caller's own client-credentials bearer, discovered from the profile's metadata and requested with an assertion signed by the caller's key | core's OAuth client and its JWT signing |
| `server` (default) | Everything a hosted server runs, including `ctx.client()` calls to other servers for the current caller, and `TaskWorker` with `ctx.step`, `ctx.operation`, `ctx.wait` and `ctx.usage` | rmcp, tokio, axum, reqwest, core's Task runtime and usage ledger |
| `testing` | `server` plus an in-process Hub and a mesh of in-process servers for server tests | tower |

A server's own `contract` feature depends on this crate's `contract` feature, so a
consumer of the server's types never compiles the runtime.

## Use

Depend on the SDK by Git revision, the same way components depend on veoveo-core:

```toml
[dependencies]
veoveo-hub-sdk = { git = "https://github.com/VeoveoAI/veoveo-hub-sdk", rev = "<revision>" }

[features]
contract = ["veoveo-hub-sdk/contract"]
```

A new server starts from
[veoveo-template-mcp-rust](https://github.com/VeoveoAI/veoveo-template-mcp-rust).
Follow the [server authoring guide](docs/SERVER_AUTHORING.md) for the exact roles
of traits, attributes, typestate builders, paging and deployment registration,
including which wire fields belong to MCP and which belong to Veoveo.

## Checks

Docker is a recommended option for running component checks.

```sh
docker build --target check .
```

The `check` stage runs rustfmt, clippy with warnings denied, cargo-deny, cargo-hack on
every feature of every crate and the nextest `ci` profile. The operations tests start
private PostgreSQL 19.0 clusters through core's store fixture, from the packages the dev
image installs. It runs the same way on macOS and Linux.

Run the corresponding test groups locally in separate Cargo invocations to keep
the SDK test parser and embedded Lore's compression library in separate binaries.
See the [CLI build and test design](crates/veoveo-hub-sdk-cli/DESIGN.md#build-and-test).

```sh
cargo test --locked --workspace --exclude veoveo-hub-sdk-cli --features veoveo-hub-sdk/testing
cargo test --locked -p veoveo-hub-sdk-cli
```

## Development environment

```sh
docker build --target dev -t veoveo-hub-sdk:dev .
docker run -d --name vv-sdk-rust --cap-drop ALL veoveo-hub-sdk:dev sleep infinity
```

The environment runs as its non-root user with every capability dropped and holds no
GitHub credential.

## License

Apache-2.0. See [LICENSE](LICENSE).
