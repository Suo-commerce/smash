# Fault corpus

`corpus.json` binds deliberately faulty fixtures and their expected oracle observations.
A **defect pair** has a seeded `fault` that the oracle must detect and a clean `twin`
that must remain clean. An **infrastructure fault** is a broken harness, control, or
record whose positive-looking result must be rejected.

Expected results are recorded observations of the current oracles. They use each
oracle's own result vocabulary rather than a common mapping.

The two Landlock/seccomp-dependent pairs are `pending`: they require that host support
and are not run by this work order. Pending entries are reported `not_run`, never as
detections.

Run from the repository root:

```sh
cargo run -p smash-capstone --bin smash-selfcheck -- \
  --catalog catalog --corpus faults/corpus.json
```

Add `--json` for deterministic machine-readable output. Exit code `0` means every
entry ran and matched; `1` means at least one observation missed its expectation;
`2` means there were no misses but an entry was not run, or usage, I/O, catalog, or
corpus validation failed. The committed corpus exits `2` because two entries are pending.

Every fault here was written by the project against fixtures it owns. Findings about
third-party software never belong in this file.
