# YARA Rule Scanning

Carthago Watchdog supports optional, studio-supplied YARA rule scanning inside the client
SDK (`carthago-scan`), feeding structured findings through the existing sealed heartbeat
pipeline to the gateway (`analyzer` and `pipeline`).

## Scope and Privacy Boundary

YARA scanning is strictly restricted to the game process itself:

- **Allowed targets:** loader-listed non-system modules of the game process and committed,
  readable, executable non-image memory regions of the game process.
- **Forbidden targets:** unrelated processes, browser profiles (Chrome, Edge, Firefox,
  Brave, Opera, Chromium), user document directories (`Documents`, `Desktop`, `Downloads`),
  and arbitrary filesystem paths.
- **Wire privacy:** findings carry only the matched rule name (at most 47 bytes), the
  module base file name (never a directory path), the base address and match offset, and
  an optional module SHA-256 digest.

## Engine and Build Requirements

The client uses `yara-x` (pure Rust, BSD-3-Clause) with the Pulley bytecode interpreter
(`pulley` feature) enabled and minimal built-in modules (`math`, `string`):

- **Zero C / libyara dependencies** on Windows MSVC and GNU targets.
- **No JIT-compiled executable pages** allocated inside the game process, avoiding
  conflicts with `MemoryWalk` (`FINDING_CODE_UNBACKED_EXEC`) and dynamic-code
  mitigations.

## Configuration

- **C ABI (`carthago_sentinel.h`):** set `CarthagoConfig.yara_rules` to a NUL-terminated
  UTF-8 string containing the studio's YARA rules (or `NULL`/empty to disable). Callers
  built against earlier `CarthagoConfig` layouts keep working unchanged via `struct_size`.
- **Rust (`carthago_core::Config`):** set `Config.yara_rules = Some(source)`.

Rules are validated and compiled off the game thread on the SDK thread. Malformed,
empty, or over-budget rule sets are rejected cleanly without panicking or disrupting the
session.

## Rule-Authoring and Safety Limits

The default limits (`carthago_scan::yara::YaraLimits`) protect game frame time and client
memory:

| Limit | Default | Purpose |
| --- | --- | --- |
| Max rule source size | 256 KiB | Caps compile time and memory at startup |
| Max compiled rules | 128 | Keeps scan time bounded per chunk |
| Max chunk per scheduler `step()` | 64 KiB | Keeps each slice under the 450 us step budget |
| Chunk overlap | 256 bytes | Matches signatures straddling a 64 KiB chunk boundary |
| Max bytes per module or region | 4 MiB | Prevents large assets from starving other targets |
| Max bytes per full pass | 16 MiB | Bounds total work per 30 s gameplay / 10 s idle pass |
| Max wall time per `step()` / pass | 350 us / 200 ms | Cooperates with `carthago-sched` hitch guard |
| Max matches per pattern / target / pass | 16 / 16 / 64 | Prevents finding floods |
| Engine hard timeout | 1 s | Safety backstop inside `yara-x` |

### Authoring Guidelines

- Use literal text (`ascii` / `wide`), hex byte sequences, or bounded regular expressions.
  Avoid unbounded wildcards or expensive loops.
- Only core YARA syntax plus the `math` and `string` modules are enabled. Rules that
  `import` disabled modules (`pe`, `elf`, `vt`, etc.) are rejected at compile time.
- Keep rule identifiers concise printable ASCII (<= 47 bytes; non-default namespaces are
  encoded as `namespace:rule`).
- Remember that large modules and memory regions are scanned in 64 KiB chunks with 256-byte
  overlap: keep patterns under 256 bytes and avoid relying on whole-file `filesize` checks.

## Server-Side Provenance and Enforcement Policy

Client-reported YARA findings (`FINDING_CODE_YARA_MATCH`, rule `yara_match`, mechanism
`yara`, observer `client`) follow Carthago's trust model: a client observation is never
treated as standalone proof of cheating.

- **Default mode (flag-only / trial):** `yara_match` is in `analyzer.TrialByDefault`.
  Matches are recorded as `ClassTrial` (`TierAdvisory`, severity `info`, `Integrity: false`),
  adding zero risk, raising no client notice, triggering no kick, and never entering ban
  decisions. Studios can compare rule accuracy against established detections using
  `carthago-gateway trial report`.
- **Promoted mode (`-promote-rules yara_match`):** matches are recorded as
  `ClassIntegrity` at `TierSuspicious` (`SeverityMedium`, `Integrity: false`), surfacing on
  the reviewer dashboard alongside other signals. Because `yara_match` is capped at
  `TierSuspicious` and is not integrity auto-kick evidence, a single unverified client YARA
  hit can **never** trigger an automatic kick or an automatic ban on its own.
- **Wire bounds:** the gateway enforces a 64-byte cap on `Finding.detail` and
  `Finding.target`, a 128-finding cap per heartbeat, and per-session deduplication.
