# Smash

Smash is a bounded red-teaming and breach-testing workspace. Its evidence commands re-evaluate recorded fixtures and bundles; they do not provide a general security certification.

## Prerequisites

- Rust **1.88.0** or newer, including Cargo. Install it with [rustup](https://rustup.rs/) if needed.
- The normal workspace build and in-process fixtures need no target credentials or network service.
- The authenticated-retry and revoked-invite Linux providers additionally require unprivileged Linux with Landlock and seccomp, plus `/usr/bin/python3`.

Private temporary fixture directories are created beneath the system temporary directory. Set `SMASH_TMPDIR` to choose a different parent directory.

## Build and install

From the repository root:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo install --path smash-cli --locked
```

The installed executable is named `smash`. To run it without installing:

```sh
cargo run -p smash-cli --bin smash --locked -- help
```

## Commands

Run `smash help` for the authoritative command and option list. The available command groups are:

- `recon` and `verify`: read-only repository reconnaissance and campaign verification.
- `effect-demo` and `effect-verify`: the in-memory stage-5 effect fixture and offline bundle verification.
- `repro`, `repro-verify`, `repro-resume`, and `repro-rerun`: the typed authenticated-retry fixture and its evidence lifecycle.
- `http-discover`, `http-repro`, and `http-verify`: bounded loopback HTTP discovery/reproduction and bundle verification.
- `http-investigate`, `http-investigate-resume`, and `http-investigate-verify`: recorded HTTP investigation sessions.
- `workflow-repro` and `workflow-verify`: the opt-in revoked-invite workflow fixture and offline verification.

For example, offline verification reads an existing bundle and does not execute the target again:

```sh
smash repro-verify --bundle /path/to/reproduction-bundle --json
smash workflow-verify --bundle /path/to/workflow-bundle --json
smash http-verify --bundle /path/to/http-bundle.json --json
```

Execution commands such as `repro`, `http-repro`, and `workflow-repro` require their typed policies and explicit fixture opt-ins shown by `smash help`. Run only against fixtures and systems you are authorized to test.

## Tests

Run all workspace unit and integration tests:

```sh
cargo test --workspace --locked
```

The `smash-capstone` integration tests exercise the seeded broken/fixed fixtures:

```sh
cargo test -p smash-capstone --locked
```

## Optional Stormlock target pack

`smash-stormgate` is excluded from the normal workspace because it links a separate `realfield-core` checkout. Its Cargo path dependency expects that checkout at `../stormlock` beside this repository. Adjust that path dependency for a different layout, follow the workspace-membership instructions in `smash-stormgate/Cargo.toml`, and set `STORMLOCK_PATH` to the same checkout when recording provenance:

```sh
STORMLOCK_PATH=/path/to/stormlock cargo run -p smash-stormgate
smash-stormgate verify smash-runs/RUN_ID.json
```

Offline bundle verification does not contact Stormlock.
