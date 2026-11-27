# Continuous integration

Three GitHub Actions workflows in `.github/workflows/` run on every pull request and on
pushes to `carthago-dev` and `main`. They need no secrets, read the repository with
`contents: read` only, and pin every action to a commit.

## Toolchains

- **Go:** the version in `backend/go.mod`, with `GOTOOLCHAIN=local` so nothing newer is
  fetched.
- **Rust:** `stable`, as the README asks. The repository has no `rust-toolchain` file; add
  one to hold CI and developers on the same release.
- **Tools:** govulncheck, gosec and cargo-audit are installed at the versions named at the
  top of each workflow.

## Jobs

| Workflow | Job | What it runs |
| --- | --- | --- |
| Go | gofmt, go vet | `gofmt -l .`, `go mod verify`, `go vet ./...` |
| Go | unit tests | `go build ./...`, `go test -count=1 ./...` |
| Go | race detector | `go test -race -count=1 -timeout 30m ./...` |
| Go | govulncheck | `govulncheck ./...` |
| Go | gosec | `gosec -exclude-generated ./...` |
| Rust | rustfmt | `cargo fmt --all -- --check` |
| Rust | clippy | `cargo clippy --all-targets -- -D warnings`: the portable crates on Linux, then the whole workspace for `x86_64-pc-windows-gnu` |
| Rust | tests (Linux) | `cargo test --workspace` without the Windows-only crates. It includes the SDK runtime and both C ABIs against a test gateway (session, reconnect, admission, fail-closed), the header check (`abi-check`, which needs a C and a C++ compiler) and the frame-cost regression tests |
| Rust | cargo audit | `cargo audit` on `client/Cargo.lock` |
| Rust | build and tests (Windows) | on `windows-latest`: `cargo build --workspace --all-targets`, `cargo test --workspace` |
| Integration | protocol vectors | `gen-testvectors` changes nothing in `proto/testvectors/`; Go and Rust both pass the same golden vectors, including the scan challenge answers (`selfcheck.json`) |
| Integration | database migrations | the migration and upgrade tests of `backend/internal/store` |
| Integration | state across a gateway restart | evidence, the shadow pool, the TLS pin and dashboard accounts after a reopen; live sessions recovered and given a deadline; the gateway binary stopped with SIGTERM and with SIGKILL under live sessions and started again on the same data directory; retention and backup |
| Integration | load smoke with a restart under load | `tools/carthago-load.sh` with 500 simulated clients, the gateway restarted once; must print `RESULT: PASS`. A check that the path works, not a measurement |
| Integration | gateway, simulated clients and game-server SDK | `tools/carthago-e2e.sh`, `tools/carthago-oracle-check.sh` and `tools/carthago-sdk-check.sh` (the release libraries' exports, the C and C++ examples and, with Mono, the C# bindings against the gateway, across a gateway restart) |
| Integration | Counter-Strike 1.6 bridge | `TestCSMatchesThroughTheBridge` with the Rust bridge built |
| Integration | carthago-demo -exit | `go run ./cmd/carthago-demo -exit` must print `RESULT: PASS` |

All Go commands run in `backend/` and all cargo commands in `client/`, with `--locked`.
The jobs that name single tests go through `.github/scripts/go-named-tests.sh`, which fails
when a named test no longer exists: `go test -run` alone passes when nothing matches.

## Not covered

No job exists for these, because the repository has no test for them that a hosted runner
can run:

- **The real client's scans and attestation against a gateway.** `carthago-core` and
  `carthago-sentinel` build on Linux without their Windows parts: no scan jobs, no TPM, a
  software device key. `tools/carthago-sdk-check.sh` runs that client against the gateway
  (session, reconnect, kick) at trust level 0. Scans and attestation need Windows:
  `tools/carthago-e2e.ps1` and `tools/carthago-sample.ps1` need a Windows machine;
  `tools/carthago-sample-check.sh` and `tools/carthago-cs16-check.sh` need Wine and MinGW.
- **The Unity package in Unity and the Unreal plugin at all.** The C# bindings run under
  Mono in `tools/carthago-sdk-check.sh` when `mcs` and `mono` are installed (the hosted
  runner step installs them); nothing runs the Unity editor, and the Unreal plugin is not
  compiled anywhere.
- **Protocol schema checks.** `buf lint`, `buf breaking`, and a check that `backend/gen`
  matches `proto/`.
- **TPM attestation on real hardware** (`tools/carthago-tpm-spike.ps1`) and the C++ sample
  in `sdk/native/sample` (CMake, Windows).
- **Load measurements.** The load job is a smoke test on a shared runner. Capacity figures
  come from `tools/carthago-load.sh` on a machine named in the report
  ([`load-testing.md`](load-testing.md)).

## gosec findings

The gosec job fails on any finding. A finding is either fixed or its line carries
`// #nosec <rule> -- <reason>`, with the reason written for that line; a statement that
spans several lines has the comment on the line before it. No rule is excluded for the
whole tree and no directory is skipped, so new code is checked in full. `gosec` prints
how many lines are annotated (`Nosec`) with every run; a new annotation is reviewed like
any other change, and one without a reason is not accepted.
