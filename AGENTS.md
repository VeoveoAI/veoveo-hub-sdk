# Agent Instructions

These rules apply to veoveo-hub-sdk.

- Apply the [platform feature review](https://github.com/VeoveoAI/veoveo-docs/blob/main/AGENTS.md#feature-review)
  and check [contract ownership](crates/veoveo-hub-sdk/DESIGN.md#domain-contract-ownership) before design changes.
- The design is in [crates/veoveo-hub-sdk/DESIGN.md](crates/veoveo-hub-sdk/DESIGN.md), the
  [registration protocol](crates/veoveo-hub-sdk/src/registration/DESIGN.md), the other
  crates' and modules' `DESIGN.md` and [docs/CONVENTIONS.md](docs/CONVENTIONS.md). Change
  the design in the same change as the code.
- Use upstream runtimes and libraries unmodified and adapt through supported
  configuration. The rmcp fork pin in `Cargo.toml` records why it exists and when it
  goes.
- Every name, identifier, format, wire field and protocol element follows a published
  standard, [veoveo-core's conventions](https://github.com/VeoveoAI/veoveo-core/blob/0e4f26ab0f15b27509bdf6a3796df2f8041cbfb0/docs/CONVENTIONS.md) or this repository's
  [MCP conventions](docs/CONVENTIONS.md). Extend a standard only through its own
  extension mechanism.
- Prefer strong types: typed structs, enums and domain identifiers over raw strings and
  JSON wherever the shape is known.
- The SDK names no specific server or domain. Server-owned scopes, resources, Tasks,
  audit classes and tests belong in the server's repository.
  Check enum variants, route helpers, metadata, capability inference and
  fixtures for the same boundary. Exercise a new domain publication outside
  the SDK with shared dependencies pinned. A file declaration alone cannot
  advertise a script host.
- The `contract` feature carries declarations and wire types only.
  `tests/contract_boundary.rs` fails when it pulls in rmcp, tokio, axum, reqwest or sqlx;
  gate the dependencies themselves, not only the modules.
- The SDK owns no schema and no queries on core's tables. Its only queries are the
  knowledge module's ready-made search and the vector writes of its `index`, which run
  over a table the server names, in the server's own schema, under the server's own
  read rule. Tests that need a database
  run on a private cluster from core's store fixture, with PostgreSQL 19.0 from the dev
  image.
- A server reaches core state only through this SDK and core's runtime API, never in its
  own SQL. Every server runs `testing::assert_sql_confined` in its tests. When a server
  needs something the API lacks, add it to core or the SDK for every server instead of
  querying core's tables.
- Keep test logic in Rust and tool behavior in each tool's own configuration. Do not add
  a task runner or shell scripts that hold test logic.
- `Cargo.toml` states the oldest compatible version of each dependency, such as
  `serde_json = "1.0.157"`, and the committed `Cargo.lock` holds the exact version every
  build uses, so a dependency moves only when its lockfile entry is updated. Libraries
  and programs alike state minimums, so a repository takes a dependency's fix by updating
  its own lockfile, whatever the libraries it uses require. When raising a
  minimum or updating a lockfile entry, verify the latest stable release at its source.
  veoveo-core is pinned to one revision for every core crate.
- Docker can run the component checks with `docker build --target check .`. Choose checks
  and platforms to suit the task. The `check`
  and `cli-build` stages keep Cargo's registry, its Git checkouts and the workspace
  `target/` in BuildKit cache mounts, so consecutive checks reuse compiled crates. These
  caches live only in the build host's BuildKit, are built by the operator from our own
  repositories, and are never used by factory builds, which share no writable cache.
- Commit small, coherent changes. Commits carry no AI or tool attribution.
