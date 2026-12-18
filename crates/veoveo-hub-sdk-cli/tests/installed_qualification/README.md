# Qualify an installed CLI

The ignored `installed_qualification` integration tests run a separately installed
`veoveo` with closed stdin, noninteractive JSON and bounded commands. They use the
selected context and its existing sign-in, including a Computer's managed identity.
Set `VEOVEO_QUALIFY_CLI_SHA256` to the SHA-256 from the independently qualified
release artifact. Optionally set `VEOVEO_QUALIFY_CLI` to the installed executable
path (the default is `veoveo` on PATH). Select the expected native route with
`VEOVEO_QUALIFY_ROUTE=hub` or `managed` (defaults to managed for the Computer profile).
Use the approved SDK checkout for the driver. On Bash or Zsh, set inputs with
`export VEOVEO_QUALIFY_CLI_SHA256="$release_sha256"`. On PowerShell use
`$env:VEOVEO_QUALIFY_CLI_SHA256 = $releaseSha256`. The following Cargo commands
work in either shell. Supply the actual values privately for each scenario and
run the selected command individually. Do not set write opt-ins globally.

## User read-only

Supply `VEOVEO_QUALIFY_REPOSITORY_ID` (32 hexadecimal digits),
`VEOVEO_QUALIFY_REVISION` and `VEOVEO_QUALIFY_MANIFEST_SHA256` (64 digits each).
`VEOVEO_QUALIFY_REPOSITORY` optionally supplies an independently known exact name
for clone and access discovery (default ID). `VEOVEO_QUALIFY_BRANCH` defaults to
`main`. Compute the expected manifest from an independent checkout by sorting
ordinary UTF-8 files by path components, excluding any `.lore` component. Hash the
concatenation of each file's big-endian four-byte path byte length, UTF-8 path with
`/` separators, eight-byte file byte length and raw 32-byte SHA-256. The scenario
supports up to 10,000 user files, 20,000 entries and 200 MiB. It checks the clone's
head and manifest again after full diagnostics.

```sh
cargo test --locked -p veoveo-hub-sdk-cli --test installed_qualification installed_user_read_only -- --ignored --exact --nocapture
```

## Operator read-only

Supply `VEOVEO_QUALIFY_INSTALLATION_REPOSITORY`,
`VEOVEO_QUALIFY_INSTALLATION_PRIVATE`, `VEOVEO_QUALIFY_INSTALLER_SHA256` (the
independently qualified installer artifact), `VEOVEO_QUALIFY_PEAK_BYTES` (a
positive estimated build peak), `VEOVEO_QUALIFY_PLAN_STEP` and
`VEOVEO_QUALIFY_PLAN_POSITION` (the step's one-based position in `installation.toml`).
Use the optional `VEOVEO_QUALIFY_INSTALLER` path, otherwise the selected
`VEOVEO_INSTALLER` or installed `veoveo-installer`. The expected plan exit defaults
to 0. Set `VEOVEO_QUALIFY_PLAN_EXIT` to 2, 3 or 4 to check a known alternative
outcome. Optionally set `VEOVEO_QUALIFY_OPERATOR_ROUTE` to `configured` or
`kubernetes_portforward` to verify the expected route. No apply is performed.

```sh
cargo test --locked -p veoveo-hub-sdk-cli --test installed_qualification installed_operator_read_only -- --ignored --exact --nocapture
```

## Private publication fixture

The remaining scenarios are for a **disposable private watched repository**. Prepare
it independently using the Rust MCP server template and its own unique server
slug and read permission. For example, use `cliqproof` and
`cliqproof.marker.read`. The regular root file
`qualification-marker.txt` contains a trimmed harmless ASCII string beginning
`cliqproof-`, at most 128 bytes, using letters, digits, hyphens and underscores.
The `cliqproof-` prefix is the marker convention shared by all these fixtures.
The no-argument read tool `<server>__marker` (for example `cliqproof__marker`) returns structured
`{marker, revision}`, compiling the marker from that file and obtaining the exact
revision from Factory's `VEOVEO_REVISION`. Keep `openshell/run` executable and use
the normal Factory registration and build lifecycle. Compile the fixture and
verify the initial watched `main` revision, route and served tool independently.
The current owner is the only writer. A second signed-in person can have a
direct reader grant. Exclude concurrent changes while qualifying this fixture.
The driver verifies authority and uses the existing watch and route.

### Owner publication

Set these inputs for the owner run.

- `VEOVEO_QUALIFY_ALLOW_PUBLICATION=1`
- `VEOVEO_QUALIFY_PUBLISH_REPOSITORY_ID`
- `VEOVEO_QUALIFY_PUBLISH_BASE_REVISION` (independently verified main head)
- `VEOVEO_QUALIFY_PUBLISH_SERVER` (exact fixture slug, for example `cliqproof`)
- `VEOVEO_QUALIFY_PUBLISH_TOOL` (`<server>__marker`, for example `cliqproof__marker`)

```sh
cargo test --locked -p veoveo-hub-sdk-cli --test installed_qualification installed_publication -- --ignored --exact --nocapture
```

Two distinct marker commits must each produce an exact native push receipt,
serve the new revision in Factory, return the correct marker and revision through
independent MCP calls, and retain their watch and caller route. Failed or timed-out
pushes are never retried. Capture receipts and reconcile the real remote head
before starting another run.

### Native reader denial

Use the second caller's already authenticated context and direct reader grant.
Set these inputs for the reader run.

- `VEOVEO_QUALIFY_ALLOW_READER_PUSH=1`
- `VEOVEO_QUALIFY_READER_REPOSITORY_ID` (same fixture)
- `VEOVEO_QUALIFY_READER_REVISION` (current independently verified head)
- `VEOVEO_QUALIFY_READER_SERVER` (same exact fixture server slug)
- `VEOVEO_QUALIFY_READER_CALLER` (expected second caller's principal, private)
- `VEOVEO_QUALIFY_READER_TARGET` (optional, `main` by default)

```sh
cargo test --locked -p veoveo-hub-sdk-cli --test installed_qualification installed_reader_cannot_push -- --ignored --exact --nocapture
```

For a separately approved attempt to create a new remote branch, explicitly set
`VEOVEO_QUALIFY_READER_TARGET=new-branch` and run the same ignored test.

```sh
VEOVEO_QUALIFY_READER_TARGET=new-branch cargo test --locked -p veoveo-hub-sdk-cli --test installed_qualification installed_reader_cannot_push -- --ignored --exact --nocapture
```

The driver requires the native remote branch list to contain only active `main`
at the expected head. It creates a unique local branch offline at that same
head. The first push checks permission to create a remote branch before
uploading revisions. The two targets are independent. The driver never switches
targets after a failure.

Both targets verify the reader role and fixture before locally committing a
marker and attempting one native push. The new-branch target also requires the
push event to identify the exact repository, generated branch and local commit
with `alreadyPushed=false`. The report retains the signed native status
from the CLI’s fixed diagnostic and whether either push receipt is present.
Only native status 17 without a receipt qualifies. A fresh main clone must
retain the expected head, marker, executable run file and original ordinary
file manifest, even when the returned push result fails the refusal check.
The new-branch target also requires the native remote inventory to remain
unchanged. Reconciliation does not retry a write or establish a permission
denial for an unexpected status. In particular, native status `-1` on an
existing-main attempt indicates an internal error and leaves the authorization
refusal unproved.

### Restricted repository access

The owner removes the temporary reader grant externally. Use the same authenticated
second caller with `VEOVEO_QUALIFY_ALLOW_RESTRICTED=1`,
`VEOVEO_QUALIFY_READER_REPOSITORY_ID` and `VEOVEO_QUALIFY_READER_CALLER`.

```sh
cargo test --locked -p veoveo-hub-sdk-cli --test installed_qualification installed_restricted_repository_read -- --ignored --exact --nocapture
```

The fixture must disappear from the healthy caller catalog. Both the convenience
CLI and direct MCP repository-access reads must be refused while the caller's
session remains authenticated. Each scenario reports a sanitized JSON execution
trace. The driver creates no repositories, watches, routes or grants.

## Routine use

For routine checkout and installation work use `veoveo doctor --all`, `tools`,
`lore clone`, `lore status`, `lore stage .`, `lore commit`, `lore push --wait` and
`factory status`. For plan-only operator work use `veoveo installation doctor`,
`installation preflight --peak-bytes <bytes>` and `installation plan --step <step>`
with the existing installer. The installer can establish its verified in-process
gateway route, so these commands need no separately managed gateway forward when
that route is available. Keep separately required registry forwarding, source and
image digest guards, local build disk checks and concrete workload listener/process
checks. The CLI reports these operations' own outcomes. Qualify installed command
behavior and build/release invariants through their respective independent checks.
