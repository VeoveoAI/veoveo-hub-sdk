# Veoveo CLI Design

`veoveo` is the terminal client for a Veoveo installation. Its MCP commands use
the SDK's `HubClient`. MCP is the daily interface to installation capabilities.
The CLI forwards calls with the caller's grants and presents the results. The
Hub and its providers own access, workflow and execution. Native `lore`
working-tree commands use the pinned Lore Rust library to operate on local and
remote repositories. The CLI acts as one of the installation's OAuth clients: it lists the tools, resources,
prompts and skills that caller sees, shows a skill, reads a resource, calls a tool and waits for a Task-backed
tool to end. Its `ask` command lets a chat model work on a request with the caller's
tools, and every call the model makes reaches the Hub as an ordinary call from that
caller. A person signs in with `login` through their browser, and the other commands then
act as that person with the stored grant, which the CLI renews by itself. The use-case
tests drive the same modules against a running installation.

For each command, the [owning contract](../veoveo-hub-sdk/DESIGN.md#domain-contract-ownership)
determines what counts as success. A native push receipt identifies a
revision. Only the selected Factory instance's serving state establishes
that deployment succeeded. If that check fails, retain the receipt and
report the missing evidence. A local checkout cannot supply it.

A Task handle proves submission. The Task owner determines completion.
A terminal failure makes `call` fail even after a successful submission.
Keep the acknowledged ID for reconciliation with `tasks get`. A successful
status read reports the owner's state, including failure. Check that repeated
status reads neither resubmit the request nor cancel it. If the owner cannot
be reached, preserve the ID and report the outcome as unknown.

## Standards And Protocols

| Standard or protocol | Supported profile |
|---|---|
| Model Context Protocol | version `2026-07-28` with the Discover lifecycle, through the SDK's `HubClient`; `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` and `skills/list` read every page within the SDK catalog's bounds; `skills/get` of the MCP Skills extension; `resources/read` and `tools/call`; a Task-backed call waits for the Task's status through `subscriptions/listen`; `tasks/get` and `tasks/cancel` of a Task by its identifier; the client answers no `input_required`, elicitation or sampling request |
| MCP Streamable HTTP | the rmcp 3.12.1 client transport, from the `VeoveoAI/rust-sdk` fork the workspace pins, with the caller's access token as a Bearer credential |
| OAuth 2.0 client credentials, RFC 6749 section 4.4 | the SDK's `ClientCredentialsBearer`: the caller's token for the profile's MCP endpoint, requested with `resource`, RFC 8707, set to that endpoint and the configured scope |
| Protected resource metadata, RFC 9728, and authorization server metadata, RFC 8414 | the bearer finds the authorization server in the profile endpoint's metadata and the token endpoint in that server's metadata; `login` also reads the authorization and revocation endpoints and requires `S256` in `code_challenge_methods_supported` |
| OAuth 2.0 authorization code grant, RFC 6749 section 4.1, with PKCE, RFC 7636 | `login` as a public client: an `S256` challenge of a 32-byte random verifier, a 32-byte random `state`, `scope` from `--scope` and `resource`, RFC 8707, set to the profile's protected resource; the code exchange repeats `redirect_uri` and `resource` and sends no scope, which Hub refuses there |
| OAuth 2.0 for Native Apps, RFC 8252 | the loopback redirect of section 7.3: plain HTTP to an IP literal, section 8.3, on the registered port, since Hub matches a redirect URI exactly; the system browser opens the authorization endpoint |
| Refresh tokens, RFC 6749 section 6 | the stored grant renews with `grant_type=refresh_token`, `client_id` and `resource` and no scope, which Hub refuses on refresh; a rotated refresh token replaces the spent one, and a response without one leaves the current one in force |
| Token revocation, RFC 7009 | `logout` revokes the refresh token with `token_type_hint=refresh_token` when the metadata names a revocation endpoint |
| JWT client authentication, RFC 7523 | an ML-DSA-87 `client_assertion` (RFC 9964) signed with the caller's private key, whose key ID is the key's RFC 7638 thumbprint |
| RFC 6570 URI Templates | the use-case tests address an event by expanding the template Time advertises with core's `ResourceTemplateUri` |
| Chat Completions API, OpenAI-compatible | an adapter the CLI owns, not a Veoveo contract: non-streaming `POST {base}/chat/completions` with each MCP tool as a `function` whose `parameters` is its input schema as the Hub publishes it, `tool_choice` `auto` and `max_tokens`; qualified with the Hugging Face Inference Providers router |
| JSON Schema 2020-12 | tool input schemas pass to the model unchanged, in the profile [the server contract](../veoveo-hub-sdk/DESIGN.md#schemas-and-types) publishes, where every typed argument declares one `type` |
| dotenv files | `--env-file` reads one `NAME=value` line for the model token; quoting, `export` and interpolation are outside the profile |

## Commands

| Command | Does |
|---|---|
| `context list`, `show`, `use`, `set`, `remove` | Inspect and edit named local connection defaults. |
| `whoami` | Reports the verified caller from Console's own Factory inventory. |
| `status`, `doctor [--all] [--repository <name-or-id>]` | Show the current caller and Factory routes, or inspect local connection settings and MCP discovery. `--all` also verifies native Lore identity, transport and applicable repository access. |
| `capabilities [filter]` | Lists caller-visible MCP tool names and descriptions, optionally filtered by name or description. With `--schema`, an exact tool name selects its input schema. |
| `completions <shell>` | Generates a completion script from the CLI's command tree. |
| `login` | Signs the person in through their browser and stores the grant |
| `logout` | Revokes the stored grant's refresh token at the Hub and deletes the grant |
| `tools` | Lists the caller's tools with their annotations and input schemas |
| `resources` | Lists the caller's resources and resource templates |
| `prompts` | Lists the caller's prompts |
| `skills` | Lists the caller's skills (MCP Skills, SEP-2640) by the address of each skill's `SKILL.md`, with its description |
| `skill <uri>` | Prints one skill's entry: its frontmatter and the manifest of its files with their digests and sizes; `read` reads each file |
| `read <uri>` | Reads one resource and prints the result |
| `call <tool> [arguments]` | Calls one tool with a JSON object of arguments and prints its result with the result's `_meta`, such as the Task a write started for its caller (`io.modelcontextprotocol/related-task`), which `tasks get` follows; a Task-backed tool runs to its end within `--timeout-seconds`; an error result exits with a failure status |
| `ask <request>` | Lets a chat model work on the request with the caller's tools and prints each step and the answer |
| `tasks get <task-id>` | Reads a Task by its identifier through `tasks/get` and prints its status, its status message and, once it ended, its result or error; an identifier the Hub refuses, such as another person's Task or an unknown one, prints the refusal and exits with a failure status |
| `tasks cancel <task-id>` | Requests the Task's cancellation through `tasks/cancel`, then prints its status as `tasks get` does; a refused identifier is printed and fails the same way |

## Local Contexts

`context set <name> --hub <origin> [--profile <profile>] [--lore-remote <url>]` saves
nonsecret defaults. Names are ASCII letters, digits, hyphens or underscores. `context use
<name>` selects an existing context, `context show [name]` shows a context, and `context
remove <name>` removes it and clears the selection if it was active. Context changes are
local and are saved atomically in `contexts.json` beside the default grant directory.
They never touch a grant or contact a Hub. The file holds only names, canonical public Hub
origins, profiles, optional native Lore server bases and the selected name.

For each connection field the corresponding flag takes precedence over its environment
variable, then the selected context supplies a default. `--context` takes precedence over
`VEOVEO_CLI_CONTEXT`, which takes precedence over `context use`. A stored Hub grant can
only be used at its saved origin and profile, and the single-grant lookup still applies
when no origin is configured. A runtime bearer or explicit caller key uses the runtime's
existing connection settings and does not use stored contexts. A different explicit Hub
origin also drops the context's Lore remote default. A native working tree's
recorded remote governs its native operations. Offline native operations do not require
Hub credentials.

Global flags name the Hub and the caller. `--hub` names the Hub's public origin, which
tokens and assertions name.
With a caller key or a runtime bearer, the default remains `http://vv-hub.internal:8080`.
`--keys`
is the directory holding the caller's ML-DSA-87 key `<caller>.pem`, and `--caller` the
OAuth client to act as (default `acceptance-member`). `--connect` sends requests for the
origin's host to another socket address while each request keeps the origin's name, so
a host reaches a local installation's published edge:

```sh
veoveo --connect 127.0.0.1:8080 --keys state/callers tools
veoveo --connect 127.0.0.1:8080 --keys state/callers --caller acceptance-admin \
  ask --env-file .env "Generate an image of a red circle with the fake text-to-image model."
```

`--profile` (default `local`) names the Hub profile whose MCP endpoint,
`{hub}/mcp/{profile}`, the caller uses.

`--bearer-env HUB_TOKEN` (or `VEOVEO_CLI_BEARER_ENV=HUB_TOKEN`) uses the
existing bearer in that variable through `StaticBearer`. It accepts native opaque
credential references and requires no caller key, caller ID or scope. It conflicts
with `--keys`; issuance and renewal belong to the caller's trusted runtime. So with a
bearer from the environment, `logout` and `ask` refuse before they contact
anything, each saying that it does not apply and naming the variable: the runtime
signs the caller in, renews and revokes the credential and runs its own agent, so the
CLI has no grant to store or revoke and no chat model. With a runtime credential, `login` verifies the existing session. See [In A Computer](#in-a-computer).

With neither `--keys` nor `--bearer-env`, a Hub-backed command acts as the person
whose grant `login` stored for the selected origin and `--profile`. When no origin
is configured, it uses the single origin with a saved grant for that profile, even
if the grant has expired. First sign-in and profiles with more than one saved
origin require an explicit Hub origin. The internal service default is reserved
for caller keys and runtime bearers. `--grants` (or
`VEOVEO_CLI_GRANT_DIRECTORY`) names the directory of grants, by default
`$XDG_CONFIG_HOME/veoveo-hub-sdk-cli/grants`, or `~/.config/veoveo-hub-sdk-cli/grants`
when `XDG_CONFIG_HOME` names no absolute directory. `login` and `logout` act on that
directory whatever `--keys` says:

```sh
veoveo --hub https://veoveo.example.com --interactive login
veoveo factory list
veoveo --non-interactive --json factory list
```

`--json` prints JSON: the listing, the call result, a Task's `tasks/get` answer or its
refusal, `{"refused": {"code", "message"}}` with the JSON-RPC error, or the whole `ask`
transcript. Failures that have no result use `{"status": 1, "error": {"code", "message"}}`
and exit nonzero. The error is printed once on stdout in JSON mode. Every
global flag but `--scope` and `--json` also reads a `VEOVEO_CLI_*` environment
variable (`VEOVEO_CLI_HUB`, `VEOVEO_CLI_CONNECT`, `VEOVEO_CLI_KEY_DIRECTORY`,
`VEOVEO_CLI_GRANT_DIRECTORY`, `VEOVEO_CLI_BEARER_ENV`, `VEOVEO_CLI_CALLER` and
`VEOVEO_CLI_PROFILE`), as do `login`'s `--client` and `--redirect-uri` and `ask`'s
`--model-url` and `--model`.

Command errors return status 1, while invalid command-line arguments return 2. JSON
usage errors contain a single `usage_error` result and omit raw argument values.
Help and version requests print normally and succeed. Agent commands never start
an interactive approval or prompt for input.

## Installation Operations

`installation versions` reads the repository's public `component-lock.json` through
the Core installation contract and reports the desired pins. `installation doctor`
checks operator connectivity and authenticated access, and `installation preflight
[--peak-bytes <bytes>]` also checks node readiness, registry, BuildKit, and capacity
using the operator's estimate of peak additional build space. `installation plan`
(`status`, `drift` or `verify`) delegates to the operator's `veoveo-installer plan`.
A plan exits 0 for matching state, 2 for differences, 3 for unreadable state, 4 for
both, and 1 when it cannot start. A failed comparison alone does not establish drift.
`installation apply` explicitly calls `apply`. `installation recover` calls `apply`
only for its required `--step` arguments to reconcile those steps.
`recover --step <step> --start-stopped` restricts apply to starting existing
stopped platform sandboxes with matching configuration. The installer rejects
other changes in that mode. Ordinary apply and recover leave stops in place.
Doctor and preflight include a separate gateway readiness check for each
declared platform sandbox, with one-based step and sandbox positions. A
terminated runtime or stopped sandbox directs the operator to review the
scoped plan before deliberately starting it. The CLI rejects invalid positions
and does not forward gateway messages in JSON.
`installation identity-check` delegates to `identity hub --check`.

The operator supplies an installer with `--installer` or `VEOVEO_INSTALLER`, or the
CLI finds `veoveo-installer` on PATH. Delegated commands require the operator's
private directory through `--private` or `VEOVEO_INSTALLER_PRIVATE`. The CLI passes
the repository, private directory, and any repeated `--step` values as process arguments.
Offline `versions` reads only the public lock. The child receives no terminal input.
Human output preserves installer evidence. For read-only plan, doctor and preflight,
JSON mode requests the installer's bounded, typed `--json` result and validates its
action, exit status and outcome before reporting it. The document has `action`,
`status`, `outcome`, `checks` (fixed `name` and `code`, `elapsedMs`, optional step
or node index, route and numeric measurements), and optional `counts` (matching,
differences, unreadable). Step comparisons and aggregate counts must agree. A
malformed or unknown result fails without forwarding raw child output. The CLI
adds its own local next-action text and never processes installer credentials or
applies a change itself. See the installer's owning design for the live checks.

## Lore and Factory commands

The `veoveo-hub-sdk-cli` package builds one executable on macOS, Linux and Windows,
named `veoveo` (`veoveo.exe` on Windows). The package, public OAuth client identifier, User-Agent and stored Hub
grant paths retain their existing names. On Windows the browser opens through the system handler. Hub grants keep the existing XDG or home directory when set, and otherwise use the user’s local application data directory. The SDK library remains independent of Lore
and Console. The binary installs the Hub and Lore TLS profiles before using those APIs.

| Command | Behavior |
|---|---|
| `lore repositories` | Lists accessible repositories through `GET /lore/repositories` from a standalone client. A Computer uses `repo__list_files` with empty arguments through its existing MCP profile. |
| `lore create <name>`, `lore share <repository>` | Creates or shares a repository with the Hub Console tool and the caller’s existing grant. Sharing takes the person’s sign-in email or a group name. Reject obvious principal identifiers locally with a correction that omits the supplied identity. The Hub resolves the recipient and checks authority. |
| `lore login`, `lore logout` | Uses Lore’s native login and logout. A working tree supplies its native remote. Outside one, logout uses an explicit issuer or the explicitly configured Hub’s /oauth issuer. Logout removes all identities for that issuer unless `--user` selects one. |
| `lore clone <url-or-repository> [directory]` | Clones an explicit secure native URL or resolves a repository ID or exact unambiguous name from the Hub catalog and appends its ID to the configured Lore server URL. An exact 32-digit hexadecimal ID can be used without consulting the catalog. A materialized clone uses Lore's offline preparation to cache the metadata needed to stage and commit locally. |
| `lore init [directory]` | Creates an offline repository and its ordinary working tree. An explicit `--remote <repository-url>` creates a native repository there and sets it as the working tree’s remote. |
| `lore status`, `lore stage`, `lore commit`, `lore diff`, `lore history` | Runs native Lore repository operations in the current working tree or a tree named by `--repository-path`. Status and directory staging scan for files written outside Lore unless `--no-scan` is given. `lore stage` uses the checkout's approved native connection for any required metadata. Use `lore stage --offline` to stage from local data. Repositories with no remote stage locally. |
| `lore branch list`, `create`, `switch` | Lists local or remote branches, creates and enters a new branch from the current working tree, or switches using Lore’s safeguards for pending changes. |
| `lore link add <path> <repository-id> <source-path> --pin <revision>` | Stages a native link in the checkout. Supply the exact repository ID on its approved remote, an explicit source path (`/` for the root) and a full revision. Lore verifies the target and reports the staged link. Automatic branch creation is disabled. Commit and push remain separate. |
| `lore push`, `lore sync` | Publishes or synchronizes an ordinary working tree through its native Lore remote. |
| `lore activity`, `lore access` | Reads pushes with Repo's `activity` tool and repository grants with Console's `repository_access` tool. |
| `factory list`, `status`, `logs`, `watch`, `select` | Dispatches to the matching existing Console tool through the caller’s MCP profile and permissions. |
| `computer status`, `computer restart` | Calls Console's `computer` tool on the selected profile. Hub admits bearer requests through its configured Computer profile. A refused tool result identifies the selected profile and points to the signed-in owner's status page. The CLI keeps provider details private and never retries with a different profile. A restart requires the explicit restart command. |

Link creation uses the checkout's ordinary native connection. A missing pin, a
different Hub or a refused target stops the command. A timeout leaves the
outcome uncertain. Inspect native status before retrying. Use online status
for a new link because its metadata may be absent from the offline store.
Lore requires mounts of one repository in a parent revision to use disjoint
source paths and share one branch, revision and branching mode. A root mount
already covers every source path. Help and the JSON recovery hint describe these
constraints. The hint does not diagnose a particular conflict from the native
status or expose native traces. Only Lore checks the pins. Verify that a
second folder at a different pin fails without changing the first, then
mount it at the original pin. Check that a permitted link reports its exact
repository and revision, that an invalid pin or Hub mismatch leaves the tree
untouched, and that staging creates no Factory selection.

Factory status and logs can infer repository and branch from a native checkout, and
watch can infer its repository. Explicit identifiers take precedence. `factory select
<server> --current` expressly selects the checkout's branch. `lore diff -U` (also
`--unified`) sets the patch's context line count. `lore push --wait`
publishes through native Lore and then observes the Factory through Console for the
exact repository, branch and revision the native push reported. A newer applied
revision cannot satisfy that wait. The wait uses bounded backoff, includes the push
receipt in JSON, and reports matching failures or a timeout. No command implicitly
changes a repository's watch or route selection.

For both wait commands, use the same monotonic deadline for inventory reads
and backoff. Shorten a long sleep near the deadline to leave time for a
fresh Console answer. Keep the initial polling interval as a lower bound
so a slow or silent deployment cannot cause a burst of requests. Check a
matching serving pair appearing late, a stale pair throughout the wait and
expiry before another read fits. A deadline never proves success or failure
of the deployment.

`factory select` sends the caller's choice once through Console. Confirm it
only when the successful receipt names the requested server and branch.
Clearing a selection requires an explicit null branch in the receipt.
A missing, mismatched or error result leaves the outcome unknown. Direct
the caller to inspect `routes` with `veoveo --json factory list` in the
same profile before another change. Never replay the write, display
provider error text or infer a selection from a running instance. Exercise
both choices, omitted fields, another server or branch and a failed reply
containing a matching receipt.

After an interrupted wait, `factory wait <repository> <branch> --revision <program>`
observes the acknowledged revision without publishing again. Both commands accept
`--link <name> --linked-revision <content>` as a pair. Match the exact branch,
link and program in Console's Factory inventory. Require that runner's
`servingLinkedRevision` alongside its `servingRevision`. A matching applied
revision, another runner or a superseding push cannot end the wait successfully.
A branch can report `links_failed` while another runner is still building or
already serving. For a linked wait, only a failure in `linkFailures` for the
requested link and program revision can end the wait on that evidence.
Report the link and revision without copying a provider's error body. Check
that missing, stale and sibling failures leave the wait pending, the exact
pair succeeds despite a failed sibling, and the failed link is refused.
Standalone waits still report a branch failure. Neither wait changes a watch.
A standalone wait cannot select a link. Treat missing evidence as unresolved
and reject duplicate matches. Exercise these cases with conflicting records
and a successful control. An interrupted wait preserves the original receipt.
Classify a standalone `factory wait` timeout as a retryable read. The caller
can observe the same selection again. A `lore push --wait` can write and
keeps the separate receipt and reconciliation rules for publication.

An error result from Console or a missing Factory inventory leaves serving
status unknown. Distinguish this observation failure from a reported build
failure. Offer another read of the same selection and keep any acknowledged
push non-retryable. Do not infer a cause from provider text or replay the
operation. Check an error result carrying private text, malformed inventory,
an explicit refusal and recovery with the same receipt.

`VEOVEO_LORE_REMOTE` names the runtime's approved native server in a Computer.
Standalone clients discover the selected Hub's server. `--lore-remote` can confirm
that target or name an explicit loopback test endpoint. Hub repository discovery
identifies repository IDs, names and access levels. It grants no additional
permissions. Directory selection derives a local name from the repository only
when that name is a single safe path component.

Agent invocations use `--non-interactive` (also `VEOVEO_CLI_NON_INTERACTIVE=true`).
Redirected stdin or stdout or `--json` selects noninteractive behavior by default.
Explicit `--interactive` enables human approval in those contexts.
Hub login verifies an existing credential with a bounded MCP listing. Lore login verifies a
managed credential with a bounded native repository listing at the configured remote.
A standalone Lore login checks the native token store and verifies a matching session with
a native listing. A listing can confirm a sign-in even when the caller holds no repositories.
With no verified sign-in, a noninteractive command returns a nonzero status and a JSON
error when requested. It starts no browser or device grant. `--reauthenticate` asks for
a fresh human-approved native Lore device flow.

### Diagnostics and automation

`doctor` keeps the inexpensive connection and MCP discovery check. Both modes
report the count and the Hub's typed server, surface and reason for each missing
provider. A partial catalog remains usable through `tools` and fails the discovery
check in both modes. A route in `status` describes selection only.
`doctor --all`
reports connection selection, authenticated Hub discovery, capability availability,
working-tree binding, native Lore sign-in and native repository visibility as separate
checks with elapsed milliseconds, outcome and next action. The repository is the
current remote-attached checkout when present, or an explicit `--repository` name
or ID. An absent checkout, a local-only checkout, and an inapplicable repository
check are reported as skipped. A failed prerequisite skips only dependent checks;
other applicable checks still run. A failed check causes a nonzero exit. The native
check uses the same approved route and credential reuse as `lore login` and an actual
native repository listing. It always runs without interaction, never changes the
working tree, starts an approval flow or tries an alternate recipient, and reports
only diagnostic metadata rather than identities, credentials or repository contents.
This also disables platform credential-approval UI during the local checkout check,
even when invoked with `--interactive` from a terminal.

`--timeout <seconds>` (also `VEOVEO_CLI_TIMEOUT`) caps the invocation's work,
including connection setup, discovery, and waiting. Existing narrower command
limits remain in effect. Unattended remote work has a finite default limit when
no explicit invocation limit is supplied. Native work runs in the existing worker
boundary or a one-shot child of the same executable where a bounded native call
cannot otherwise be interrupted. A worker deadline terminates and reaps that
worker, without replaying any request. The deadline does not imply that a remote
operation or a local write has rolled back. Timeout errors for writes and calls of
unknown effect say that the outcome is unknown and require reconciliation before
retry. Acknowledged Task identifiers and native push receipts are retained where
available. The CLI does not manufacture a receipt from the intended revision.
Factory waiting respects both its specific limit and the remaining invocation
budget, and reports the successful push receipt even if waiting fails. A worker
that has already written its complete JSON document before interruption retains
that result; a stopped worker with no complete document produces an uncertain
outcome. Task IDs observed before a result are also included in successful or
failed `call` and `ask` JSON when present. Human and machine error reports give
safe OAuth codes and model HTTP status, without the provider's error body.

Machine-readable failures produce one JSON document, with the existing status and
error code, an actionable message/next action and retryability when applicable.
Transport failures and refused requests use safe error categories in JSON; never
include raw authorization responses, credential values or URLs carrying tokens.
A successful native push reports `push` with the repository, branch name and last
revision acknowledged by native Lore; the same object accompanies `push --wait`.
A partial acknowledgement is reported separately on failure and cannot be treated
as completion of the full push. Existing successful result shapes are preserved.

### Native transport through Hub

A standalone CLI uses the selected Hub's public HTTPS origin for native Lore.
An authenticated discovery request returns the private endpoint, issuer and a
strong ETag in a no-store response. Each WebSocket upgrade presents the same Hub
bearer and the discovered ETag. The Hub opens name-verified TLS with HTTP/2 to
its one private Lore deployment. See the [Hub's native transport design](https://github.com/VeoveoAI/veoveo-hub/blob/main/crates/veoveo-hub/DESIGN.md#native-transport-through-the-public-origin).

```mermaid
sequenceDiagram
    participant N as Embedded Lore in veoveo child
    participant C as veoveo parent
    participant H as Selected Hub public HTTPS origin
    participant L as Private Lore gRPC endpoint

    C->>H: GET /lore/transport with Hub bearer
    H-->>C: Native endpoint, OIDC issuer and strong ETag
    C->>H: WSS /lore/transport with Hub bearer, If-Match and lore-grpc
    H->>L: Verify the fixed private endpoint over TLS and negotiate h2
    H-->>C: 101 Switching Protocols
    N->>C: Native HTTP/2 stream through a private local socket
    C->>H: HTTP/2 bytes in binary WebSocket messages
    H->>L: Native gRPC bytes, including native Lore credentials
    L-->>H: gRPC result or native permission refusal
    H-->>C: HTTP/2 bytes in binary WebSocket messages
    C-->>N: Native gRPC response through the local socket
```

The Hub bearer admits the transport. Lore authenticates each native request and
decides repository permissions. The child uses Lore's supported
`LORE_UDS_SOCKET` connector. The parent owns the socket and closes the forwards
when the child exits.

A checkout records its private repository URL and the public Hub origin it came
through. Before forwarding, the CLI checks both against independent Hub
selection and discovery. It also checks the advertised native OIDC and
token-exchange issuers before using native credentials. The child holds the
verified environment connection through the native command so Lore can reuse it.
Cached sign-in checks use the verified native issuer to find the stored identity,
then verify that identity with Lore. Issuer verification and sign-in verification
each have a bounded deadline. Failures identify the phase and expose safe HTTP status or protocol
categories. Set `VEOVEO_CLI_LORE_TIMINGS=1` to print phase timing and subsequent
connection admission diagnostics to stderr. These diagnostics omit credentials,
request URLs and response bodies. Offline commands stay local. A Computer uses
its runtime's existing native connection.

In a standalone CLI, `veoveo lore repositories` is an HTTPS
`GET /lore/repositories` with the Hub bearer. It lists the repository IDs,
names and access levels the Hub derives from the caller's grants. Clone by name
can use this catalog to resolve the repository ID. File and revision operations
use the native gRPC transport above.

Native Lore authentication uses the remote’s announced OAuth device flow and stores its
credentials through Lore’s own secure store, separate from the Hub MCP grant. The CLI
passes the configured opaque credential reference in a Computer through Lore’s usual
environment-based credential inputs. `lore login --no-browser` prints approval
instructions to stderr for a user to open. Inside a Computer, approval is shown as terminal instructions. A direct device sign-in
does not replace the managed owner’s credentials. Only the exact configured native Lore
authority can receive the opaque managed reference. Other native operations report a
refused credential instead of starting an interactive login. Offline commands require no Hub
session. Native output in JSON is a status and the selected public Lore events, using the
library’s event formats. Human output shows paths, status, diff text and revision data.
Native library failure produces a nonzero process status. The client operates on ordinary
working trees in-process using the public Lore API and links the fork’s native transport.
Virtual mounts and their background service are outside the command surface.

On macOS, native calls under the CLI's noninteractive policy disable file-based
Keychain prompts in the process running Lore, including the transport worker.
The policy applies through native shutdown and preserves a previously disabled
Keychain interaction state. If Lore cannot read a saved credential, noninteractive
`lore login` reports `sign_in_required`, with instructions to approve access from an
interactive invocation. Explicit interactive mode allows a user to answer Keychain
prompts. Lore owns all credential reads and writes.

The Computer follows Repo's opaque `nextCursor` through all repository pages,
including empty intermediate pages, before resolving names. An unreadable
page, repeated token or result beyond the SDK catalog page or item budget
fails resolution. Report incomplete activity to the reader. A duplicate on a later page still
requires an ID. Activity displays each provider continuation verbatim.
Check later-page selection, duplicate names, cursor loops and the last page.

## In A Computer

Every Computer mounts the CLI and runs it as its owner, exactly as OpenCode reaches the
Hub. The installation's Computer template sets `VEOVEO_CLI_HUB` to the Hub's public
origin, `VEOVEO_CLI_PROFILE=computer` and
`VEOVEO_CLI_BEARER_ENV=COMPUTER_HUB_REFERENCE`, so `tools`, `resources`, `prompts`,
`skills`, `skill`, `read`, `call` and `tasks` need no flag: each request goes to `{hub}/mcp/computer` with the
`COMPUTER_HUB_REFERENCE` placeholder as its bearer, which the sandbox's proxy replaces
with the owner's Hub token. The Computer's policy admits that endpoint, with that
credential, for the CLI's mounted binary as it does for OpenCode, and never the model
endpoint. `login` verifies the existing Hub session, while `logout` and `ask` require a standalone session: the Computer
signs its owner in and renews the token, and its agent is OpenCode. Which tools the
CLI sees and may call is decided by the Hub for the owner, as for OpenCode.

`veoveo lore repositories` calls `repo__list_files` through `/mcp/computer`.
Clone by name uses that listing to resolve the repository ID. Clone and push
then use embedded Lore over the Computer's managed native gRPC connection to
the same Lore service that standalone clients reach through the Hub's WebSocket.
`veoveo lore login` verifies and reuses the owner's runtime credentials for the
configured Lore remote. These commands run without a separate Lore executable.

## Client And Token

With `--keys`, the CLI reads the caller's key with the SDK's `caller_signer` and builds
one `HubClient` with a `ClientCredentialsBearer`; with the stored grant, the bearer is the
grant's own (see [Sign-In And Stored Grant](#sign-in-and-stored-grant)). Every request carries the bearer's
current token, and the bearer requests a new one once a third of the token's lifetime
remains or the Hub stops admitting it. Calls by tool name use a connection per
server the name namespaces; listings, reads and Task reads and cancellations by
identifier use one connection for the caller's profile-wide requests. Catalog listings,
including `skills`, print the entries the Hub returned and report its authorized
server-level discovery failures on standard error, even when they arrive on a later
page. `skills --json` keeps its array of entries on standard output. For
`tools`, `resources`, `prompts` and `skills`, opt into `--coverage` to receive
a JSON object with `items` (the existing JSON value), `complete` and the
Hub's `discovery` metadata. Merge all pages and both resource surfaces.
An empty complete result and a partial result remain distinguishable even
with standard error redirected. Grant-based
omissions are silent. Token and assertion values never reach
output or `Debug` formatting.

## Sign-In And Stored Grant

`login` signs in as a public client that the installation registers with the
`authorization_code_pkce` and `refresh_token` grants, auth method `none` and a loopback
redirect. `--client` (default `veoveo-hub-sdk-cli`) and `--redirect-uri` (default
`http://127.0.0.1:3211/callback`) name that registration. The defaults are the CLI's
own registration in the installation template, for the person's `local` profile; an
installation that registers another client names it with these flags. Hub matches a
redirect URI exactly, port included, so the port is fixed, and 3211 stays clear of
OpenCode's 3210, below every platform's ephemeral range, so no other socket is given it.
The CLI listens on the redirect's address first, before it reads the Hub's metadata,
and only then opens the authorization endpoint with the platform's opener (`open` on
macOS, `xdg-open` elsewhere). `sign_in::sign_in_on` runs a sign-in on a listener its
caller already bound to the redirect's address and keeps, as the sign-in tests do, so
a port the kernel assigned is never released before the sign-in listens on it. `--no-browser` prints the address instead, which a
person opens in a browser that reaches the Hub and the listener. The listener answers
every request: one for another path or with another `state` gets an error page and is
ignored, so a stale tab or a stray request can neither end nor take over the sign-in.
A response with this sign-in's `state` ends the wait, with its code or its OAuth
error; `--timeout-seconds` (default 300) bounds it.

The grant is one JSON file per Hub origin and profile,
`<grants>/<scheme>_<host>_<port>_<profile>.json`. It holds the tokens, their expiry
times, the client, the protected resource, and the token and revocation endpoints, so
renewal needs no discovery. The directory is created with mode 0700 and the file with
mode 0600; the CLI refuses nonregular grant files, a grant file that other users can read,
and one that names another Hub or profile. Origin discovery considers only protected,
canonical files whose origin and profile match their filename. It reads local files
without renewing credentials or contacting a Hub. Every write goes to a new file in the same directory that is
synced and then renamed over the grant, so a reader sees the whole previous grant or
the whole new one.

The grant's bearer serves the access token until a third of its lifetime remains or the
Hub stops admitting it, then renews it. A renewal holds the grant's lock, an exclusive
file lock on `<grants>/.<scheme>_<host>_<port>_<profile>.lock`, so one process renews at a time; a
process waits up to 60 seconds for another to finish. Under the lock it reads the grant
again: when another process has renewed it, or the person signed in again, it takes that
access token and never sends the refresh token it held, which that process spent.

A renewal keeps the sign-in through everything but the Hub's own refusal. The stored grant
keeps its refresh token until a successor replaces it or the Hub refuses it:

- **Never received.** A request that never connected, or one a gateway answered for a Hub
  that was down, reached no token endpoint, so the refresh token is still good. A gateway's
  answer is not the token endpoint's: that one always answers in RFC 6749's JSON.
- **Answer lost.** A request that may have reached the token endpoint and got no usable
  answer is sent again with the same refresh token after 0.2, 0.5 and 1 second, each
  attempt bounded to 3 seconds. Hub answers a spent refresh token presented again within
  its successor's delivery window, five seconds by default, with that same successor, so a
  lost answer arrives on a repeat. The window is Hub's setting, not part of its metadata;
  the repeats fit its default.
- **Still no answer.** The grant keeps the refresh token, and the next renewal sends it
  again. If the Hub had spent it, that repeat comes after the window, and the Hub revokes
  the family as a replay and refuses: the sign-in ends then, as the Hub decides, never
  because the CLI gave up a token that was still good.
- **Refused.** An RFC 6749 error from the token endpoint, other than `server_error`, ends
  the sign-in: the stored grant drops its refresh token, so no process sends it again.
  `server_error` is the Hub saying it cannot judge now, and counts as no answer.

While a renewal gets no answer, the bearer serves its held access token as long as it is
unexpired, so a renewal due at two thirds of the token's lifetime has the remaining third
to succeed, and tries again 5 seconds later. A process that ends mid-renewal leaves the
grant with its refresh token, which the next renewal sends as above.

Errors a new sign-in resolves name the selected Hub origin and include an explicit
`--interactive login` command for it, with `--profile` for profiles other than `local`.
An ended session can require `--reauthenticate` when the Hub has rejected a token the
CLI still holds. A renewal that got no
answer says the sign-in keeps its refresh token and renews again; its bearer serves at the
next request once the Hub answers, and a bearer whose sign-in ended serves again once the
person signs in, since every renewal reads the stored grant first.
`logout` revokes the refresh token at the Hub when the grant names a revocation
endpoint and deletes the grant whether or not the Hub confirms; it says when the Hub did
not. A later `login` replaces the grant without revoking its predecessor, whose
refresh token stays valid at the Hub until it expires; `logout` first revokes it.

Tokens, codes and verifiers travel only in request bodies, never on the command line,
in the authorization address or in the CLI's output, and their `Debug` forms are
redacted. The OAuth requests follow no redirect, so a code, verifier or refresh token
reaches only the endpoint the metadata names. Every request the CLI sends, to the Hub
and to the model endpoint, carries the User-Agent `veoveo-hub-sdk-cli/<version>`.

`tests/sign_in.rs` runs the sign-in against a local fake authorization server that
keeps Hub's rules: exact redirect matching, S256 verification, single-use codes, no
scope on the code exchange or refresh, rotation, the same successor for a spent refresh
token presented again within the delivery window, and revocation of the family when one
returns after it. It checks the stored grant's mode and atomic replacement, a stray
callback, a refused sign-in, renewal, two processes renewing at once, a process holding a
spent refresh token, a lost answer recovered by a repeat, a repeat after the window, a
gateway answering for a Hub that is down while the held token serves, a refused renewal,
an unreachable token endpoint, `logout`'s revocation and the binary's own
`login --no-browser` and `logout`.

## Ask

`ask` sends the model a system message that names the installation's tools as the way
to act and states the current UTC time, then the request. Each turn is one completion.
Refresh the caller's tool list for every completion. A partial list still offers
usable tools, with an explicit warning in that turn's instructions. Before each
dispatch check that the current descriptor still matches the one offered.
A removed, renamed, changed or unoffered tool returns a refusal to the model,
without invoking it. Never replay a previous call on a catalog change.
The Hub still authenticates, selects and authorizes every invocation.
The model's tool calls in a turn run in order, each through the Hub as the caller,
and their results return to the model as JSON holding `isError`, the text and resource
links of the content and the `structuredContent`. The loop stops when the model answers
without a tool call, when it runs out of output tokens, or after `--max-turns` turns
(default 16). An argument string that is not a JSON object, a refusal and a failed Task
each return to the model as an error result, so the model can correct itself.

A completion may take 300 seconds. The endpoint gets three attempts when it answers 502,
503 or 504, times out or refuses the connection, with 2 and 4 seconds between them. The
model token comes from the variable `--model-token-env` names (default `HF_TOKEN`) or
from `--env-file`, and the CLI sends it only to the model endpoint. The default model is
`XiaomiMiMo/MiMo-V2.6-Pro-RL:novita` through `https://router.huggingface.co/v1`.

## Distribution

The `cli` target of the repository's `Dockerfile` builds an image that holds only
`/usr/local/bin/veoveo`, compiled in the `dev` stage's Debian trixie. An
installation does not copy the binary into another image: it mounts this image
read-only into the workloads that use it, as a Kubernetes image volume, where the
binary runs on the C library of the image it is mounted into, a glibc at least as new
as Debian trixie's. A developer installs it with Cargo from a revision of
this repository.

For a macOS release distribution, maintainers may sign each release with a stable
signing identity and signing identifier so macOS can recognize upgrades as the same
CLI. An ad hoc signature identifies a specific build, so macOS can ask a user to
approve Keychain access again after reinstalling or rebuilding. See [Apple's code
signing requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements).

## Build And Test

The Docker check runs the SDK and fixture tests in a separate Cargo invocation
from the CLI tests. SDK test features link the PostgreSQL parser `pg_query`.
Embedded Lore links `lz4-sys`. Both libraries bundle xxHash and export its C
symbols, so a combined Cargo test invocation can cause duplicate symbols at link
time. Package selection keeps both dependency graphs intact. The Docker gate
runs both groups with the same nextest CI profile and saves both JUnit reports.

## Installed CLI Qualification

The [installed scenarios](tests/installed_qualification/README.md) run against a
separately installed `veoveo`. Each matches an independently supplied binary
SHA-256, inherits the caller's context, closes stdin and requests noninteractive
JSON. Commands have deadlines and output limits. The driver rejects incomplete
or malformed JSON. It records stage times, exit status, byte counts, checked
results, binary identities, repository and revision IDs, aggregate file hashes
and the fixture's marker. Raw command output, personal identities, private paths
and credentials stay out of the report.

The two read-only scenarios run independently.

- The user checks Hub admission, MCP discovery and native access, compares
  `lore access` with the corresponding MCP result and clones into a fresh
  directory. The repository, branch, head and file contents must match an
  independent reference before and after running full diagnostics in the clone.
  The manifest excludes `.lore` and rejects symlinks and special files. It orders
  regular files by path components. Each record contains the four-byte UTF-8
  path length, path with `/` separators, eight-byte file length and raw 32-byte
  SHA-256 of the file. Lengths are big-endian. The manifest is the SHA-256 of
  the concatenated records. Limits are 10,000 files, 20,000 entries and 200 MiB.
- The operator verifies the installer digest, runs installation doctor and
  preflight with an explicit peak estimate, and compares one plan step with
  its expected one-based position in `installation.toml` and expected outcome.
  The installer owns all infrastructure access.

Three scenarios require separate opt-ins and a private watched test repository.
The driver never creates a repository, changes a grant, watch or route, runs
checkout code or applies an installation plan.

1. The owner supplies the repository ID, server slug, marker tool and current
   `main` head. The driver verifies the caller, sole writer, watch, route,
   serving revision and initial tool response. Twice it changes only the
   regular root file `qualification-marker.txt` to a fresh `cliqproof-` marker,
   stages and commits it, then calls `lore push --wait`. Each receipt must
   identify the exact repository, branch and local commit. The wait result must
   report that revision as applied and serving, with a ready sandbox and no
   failure. Its Factory inventory instance status carries no repository watch
   field. If the watch field is present it must match the verified watch.
   Independent MCP calls to `console__status` and the marker tool must confirm
   the applied revision, ready sandbox, serving revision and new marker. The
   full `console__status` result must also report the exact healthy repository
   watch. Factory inventory checks before and after each push establish the
   unchanged watch and caller route. Read-only observations can be retried
   briefly. A push is never replayed. On a wait failure the report preserves
   the acknowledged receipt and any `push_completed` outcome.
2. A second caller must have a direct reader grant and the matching native
   identity. Both writing scenarios require the selected fixture server and a
   regular `openshell/run` with execute permission on Unix. The reader target
   defaults to `main`. An explicit `VEOVEO_QUALIFY_READER_TARGET=new-branch`
   selects a separate test of remote branch creation. The driver first lists
   native remote branches from the clone and requires only active `main` at
   the supplied revision. It creates a fresh `cliqproof-reader-` branch offline
   at the same head. Neither target falls back to the other. The reader commits
   a local marker, confirms the new local head and rechecks the main fixture
   authority before attempting one push. The new-branch test additionally
   requires the push event to identify the exact repository, new branch and
   local revision with `alreadyPushed` false. Evidence records the signed native
   status from the CLI’s fixed diagnostic when present, and the presence of
   complete and partial push receipts, before evaluating the refusal. Only
   native authorization refusal (status 17 without either receipt) qualifies.
   For any returned push result the driver independently clones main again to
   check the original head, marker and file manifest, even when the refusal
   assertion fails. The new-branch test also verifies that the authenticated
   remote branch inventory remains exactly the original main entry.
   Reconciliation cannot turn an unexpected status into a permission denial.
   The write is never retried.
3. After the owner removes the grant outside the driver, the same authenticated
   caller must see the repository disappear from the catalog and receive
   matching denials through the CLI and the underlying MCP tool.

The live tests are ignored by default. Deterministic tests check the manifest,
fixture authority, receipts, serving results, markers and error classification.

## Use-Case Tests

`tests/use_cases.rs` gives a chat model a request a person would make and checks what
the installation did, never the model's wording:

| Test | Request | Outcome checked |
|---|---|---|
| `a_member_schedules_an_event_that_time_then_serves` | the member creates a named event for tomorrow and asks for the time in Tokyo | the model answered, a successful `time__create_event` holds the name, and the address that Time's advertised `time://events/{event_id}` template gives the event serves the same `eventId` and name |
| `an_admin_generates_an_image_that_artifact_stores` | the admin generates an image with the fake text-to-image model | a successful `media__run` names an artifact, and Artifact holds it as `image/png` |
| `a_member_cannot_run_a_billed_generation` | the member asks for the same image | no `media__run` call succeeded |

The tests are ignored by default because they need a running installation with its
fake media provider, the callers' keys and a model endpoint. Each takes about 30
seconds with the default model:

```sh
VEOVEO_CLI_KEY_DIRECTORY=<keys> VEOVEO_CLI_CONNECT=127.0.0.1:8080 HF_TOKEN=<token> \
  cargo nextest run -p veoveo-hub-sdk-cli --test use_cases --run-ignored only
```

`VEOVEO_CLI_HUB`, `VEOVEO_CLI_MODEL` and `VEOVEO_CLI_MODEL_URL` select another
installation, model or endpoint.
