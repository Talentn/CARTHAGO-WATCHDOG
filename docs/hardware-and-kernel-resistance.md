# Hardware & Kernel Cheat Resistance (Pure User-Mode + Server-Authoritative)

Carthago Watchdog operates **100% in user mode** on the client and pairs OS-provided
attestation and telemetry with authoritative game-server verification. Carthago ships
**no kernel driver**, modifies **no BIOS/UEFI or OS settings**, reads **no browser data or
user documents**, and performs **no keyboard logging**.

This document describes the four pure user-mode and server-authoritative defense layers
against external hardware cheats (DMA cards, HID microcontroller injectors) and kernel
cheats (BYOVD loaders), together with practical server-side fog-of-war culling patterns.

---

## Enforcement Safety Invariants

Every layer below preserves Carthago's conservative enforcement defaults:

- **`-ban-policy=off` remains the default.** No automatic ban executes unless an operator
  explicitly opts in and configures a policy.
- **No standalone auto-ban or auto-kick.** New detections (`vulnerable_driver`,
  `input_anomaly`, `decoy_interaction`) start in `TrialByDefault` (recorded flag-only
  until promoted), obey multi-mechanism corroboration, and remain subject to
  `-ban-max-per-hour` caps.
- **`input_anomaly` is strictly `ClassTrial` / `TierAdvisory`.** Even if an operator
  promotes it out of trial mode, it carries zero automatic ban or kick authority on its
  own.
- **Server-only authority for decoy interactions.** `FINDING_CODE_DECOY_INTERACTION` is
  never accepted from an untrusted client heartbeat and is accepted exclusively from
  authenticated game servers (`Authorization: Bearer <server-key>` or the authenticated
  `/v1/ingest` stream).

---

## 1. Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) in Attestation

External PCIe DMA cards read physical game memory directly over the PCIe bus, bypassing
in-process memory protections. Hardware IOMMU enforcement (Intel VT-d / AMD-Vi with
Windows Kernel DMA Protection) blocks unauthorized external PCIe DMA transactions in
hardware without requiring a custom anti-cheat driver.

### How It Works

1. **Windows user-mode client (`carthago-attest`):**
   - Queries `NtQuerySystemInformation(SystemDmaGuardPolicyInformation)` (class `202`)
     read-only via dynamic lookup in `ntdll.dll`.
   - Reports `EnvReport.dma_protection` (`OFF`, `ON`, or `UNAVAILABLE`) with graceful
     fallback to `UNAVAILABLE` on older Windows builds or non-Windows platforms.
2. **Gateway verification (`attest`, `gateway`, `protocol`):**
   - Independently inspects the TPM-verified WBCL PCR 12 `VBSState.IOMMURequired`
     authority bit (`VBSState.DMAProtectionEnforced()`).
   - Sets `attest_flags` bit 15 (`FlagDMAProtection` / `CARTHAGO_ATTEST_DMA_PROTECTION`)
     only on sessions with a verified TPM quote (`QuoteOK`) when either PCR 12 enforces
     IOMMU or the quote-verified Windows client reports `DMA_PROTECTION_STATUS_ON`.
     Software-only sessions without a verified TPM quote never receive bit 15.
   - Surfaces **DMA Protection** explicitly in the session summary card and dashboard
     attestation flags, and persists `dma_protection` on attestation rows.
3. **Opt-in Ranked policy (`-require-dma-protection`):**
   - Default is `-require-dma-protection=false` so existing Trust Level 3 setups continue
     working unchanged.
   - When `-require-dma-protection=true`, sessions lacking `FlagDMAProtection` are capped
     at Trust Level 2 (`TrustAttested`) instead of Trust Level 3 (`TrustRankedBoot`),
     enforced consistently on both initial handshake and periodic re-attestation.

### Limits

- Kernel DMA Protection mitigates external PCIe DMA devices when enabled in firmware and
  Windows; it does not prevent an internal kernel driver already loaded on the host.
- Some older motherboards or firmware configurations expose IOMMU without enabling
  Windows DMA Guard policy; studios should roll out `-require-dma-protection=true`
  gradually (e.g., high-stakes Ranked queues first) after observing dashboard coverage.

---

## 2. Updatable BYOVD (Bring Your Own Vulnerable Driver) Denylist

Most modern kernel cheats avoid kernel code-signing requirements by loading a legitimate
but vulnerable signed driver (BYOVD) to map an unsigned payload into kernel memory.

### How It Works

1. **Structured denylist matcher (`backend/internal/byovd`):**
   - Distinguishes exact canonical SHA-256 hits (`byovd_hash_match`) from case-insensitive
     normalized base-filename (+ optional signer/OEM) family matches (`byovd_name_match`).
   - Ships **zero hardcoded SHA-256 digests** in the Carthago binary. Built-in defaults
     contain 36 publicly documented vulnerable driver family names (`RTCore64.sys`,
     `DBUtil_2_3.sys`, `iqvw64e.sys`, `gdrv.sys`, `ene.sys`, `AsIO2.sys`, `AsUpIO.sys`,
     `zam64.sys`, `procexp152.sys`, etc.).
   - Supports loading Microsoft's official Vulnerable Driver Blocklist `SiPolicy` XML
     directly or converting it into Carthago's canonical JSON policy schema:

```bash
carthago-gateway drivers import-blocklist -in SiPolicy_Enforced.xml -out byovd.json
carthago-gateway -byovd-blocklist byovd.json ...
```

2. **Client and gateway matching:**
   - On Windows, `carthago-scan`'s `VulnerableDrivers` job checks `SystemModuleInformation`
     in user mode and hashes matched system drivers strictly inside
     `%SystemRoot%\System32\drivers\<base>` (bounded read-only; never reads user
     directories), reporting only the sanitized base filename and optional SHA-256 digest
     via `FINDING_CODE_VULNERABLE_DRIVER`.
   - On the gateway, `analyzer` sanitizes all reported driver names to base filenames
     (stripping any path components) and evaluates both client scan findings
     (`vulnerable_driver`, `TrialByDefault`, `ClassEnvironment`) and Windows' signed
     runtime driver list (`driver_vulnerable`) against the loaded BYOVD matcher.

### Limits

- Legitimate hardware monitoring, RGB, and overclocking utilities bundle several of these
  drivers. Matches are therefore corroborating / review signals and never standalone ban
  reasons.
- Name-only matching can be evaded by renaming a driver file; studios should supply an
  official blocklist file via `-byovd-blocklist` so exact SHA-256 matching
  (`byovd_hash_match`) catches renamed binaries.

---

## 3. User-Mode Raw Input (`WM_INPUT`) Mouse / HID Forensics

External hardware aimbots (Arduino/Teensy/RP2040/ESP32 USB HID injectors, KMBox bridges)
and software `SendInput` macros inject synthetic pointer deltas without touching game
memory.

### Privacy & Scope Boundaries

- **Strictly mouse/pointer metadata & timing kinematics ONLY.** Carthago registers Raw
  Input exclusively for Generic Desktop Mouse (`usUsagePage = 0x01`, `usUsage = 0x02`)
  while the game window has focus, and unregisters (`RIDEV_REMOVE`) on focus loss.
- **Zero keyboard capture / zero keylogging.** Keyboard Raw Input is never registered and
  keystrokes are never read.
- **Zero device serials, paths, or coordinates.** `parse_hid_vid_pid` extracts only the
  16-bit USB `(VID, PID)` pair from `GetRawInputDeviceInfoW(RIDI_DEVICENAME)` for
  `RIM_TYPEMOUSE` devices and immediately discards the Windows device path and serial
  string.

### Indicators Collected (`FINDING_CODE_INPUT_ANOMALY`)

Inside `carthago-scan/src/raw_input.rs` (fixed-size buffers, zero heap allocation on the
mouse event hot path):

| Flag | Indicator |
| --- | --- |
| `NULL_DEVICE_BURST` | Burst of `WM_INPUT` mouse packets with `RAWINPUTHEADER.hDevice == NULL` (synthetic/injected input stream) |
| `LLMHF_INJECTED` | Burst of `WH_MOUSE_LL` mouse events marked `LLMHF_INJECTED` / `LLMHF_LOWER_IL_INJECTED` |
| `CONCURRENT_MICE` | Two or more distinct non-null mouse HID handles actively delivering pointer movement within the same 5-second activity window |
| `SUSPICIOUS_HID_PROFILE` | Attached `RIM_TYPEMOUSE` device matching a configurable microcontroller / HID-bridge USB VID/PID profile (e.g. Arduino Leonardo/Micro, Teensy, RP2040, ESP32 TinyUSB, WCH CH9329/KMBox) |
| `POLLING_QUANTIZATION` | Bounded inter-event timing ring buffer showing extreme fixed-period quantization with collapsed jitter inconsistent with natural USB polling |

In Go `analyzer` / `pipeline`, `input_anomaly` is registered strictly as
`TrialByDefault` (`ClassTrial`, `TierAdvisory`, zero risk by default) and can never
trigger standalone auto-ban or auto-kick even if promoted.

### Limits

- Legitimate accessibility tools, dual-mouse/trackpad setups, KVM switches, and DIY
  microcontroller mice can trigger individual indicators. Treat `input_anomaly` strictly
  as a corroborating review signal alongside gameplay or integrity evidence.

---

## 4. Server-Side Phantom Decoy Entity Hooks & Fog-of-War Culling

DMA cards and kernel read-only wallhacks cannot be prevented from reading whatever entity
state the game server chooses to replicate into client memory. The strongest durable
defense against external ESP/wallhacks is therefore **authoritative server-side
information control**:

1. **Do not replicate what the player cannot legitimately see or hear (fog-of-war culling).**
2. **Place invisible phantom decoy entities outside legitimate visibility to catch ESP/aim
   cheats that consume hidden entity slots.**

### Authenticated Decoy Interaction API & SDK Helpers

Game servers can report server-observed interactions (`aim_track`, `aim_snap`, `fire`)
against invisible phantom decoy IDs through either:

- **Authenticated HTTP endpoint (`POST /v1/decoys/interactions`):**
  - Authenticated strictly via `Authorization: Bearer <studio-server-key>` (the same
    server key used for `/v1/economy` and `/v1/reports`). Missing headers, wrong keys, and
    client PASETO session tokens are rejected with `401 Unauthorized`.
  - Session IDs are verified against the authenticated tenant so one studio cannot attach
    evidence to another tenant's session.
  - Payload:

```json
{
  "match_id": "match-1042",
  "session_id": "0123456789abcdef0123456789abcdef",
  "player": "player-hash",
  "interactions": [
    {
      "decoy_id": "phantom-7",
      "kind": "aim_snap",
      "tick": 4820,
      "aim_error_deg": 0.9,
      "distance_m": 21.5
    }
  ]
}
```

- **Streaming gameplay batches (`GameplayBatch.decoy_interactions`):**
  - **C / C++ (`carthago_gameserver.h` / `carthago_gameserver.hpp`):**
    `carthago_gs_match_decoy_interaction(...)` / `Match::decoy_interaction(...)`.
  - **Go (`backend/pkg/gameserver`):**
    `gameserver.NewDecoyClient(baseURL, serverKey, nil).ReportDecoyInteractions(ctx, req)`.
  - **Unity C# (`CarthagoGameServer.cs`):**
    `match.DecoyInteraction(slot, decoyId, tick, CarthagoNative.GsDecoyAimSnap, aimErrDeg, distM)`.
  - **Unreal C++ / Blueprint (`UCarthagoServerSubsystem`):**
    `ReportDecoyInteraction(Slot, DecoyId, Tick, ECarthagoDecoyInteractionKind::AimSnap, AimErrorDeg, DistanceM)`.

### Thresholds & Safety

- Configurable via `-decoy-min-interactions` (default `3`) and `-decoy-min-distinct`
  (default `2`), with per-interaction angular-error filtering (`DecoyMaxAimErrorDeg = 6.0°`)
  and `(decoy_id, kind, tick)` deduplication.
- Requires repeated corroborated interactions across multiple distinct invisible decoys
  before emitting `decoy_interaction` (`FINDING_CODE_DECOY_INTERACTION`, `ClassBehavioural`,
  `TrialByDefault`), and obeys `-ban-policy=off` default, multi-mechanism corroboration,
  and `-ban-max-per-hour`.

### Practical Server-Side Fog-of-War Culling Patterns

Because external DMA readers can inspect any replicated entity in client RAM with zero
host-side footprint, studios should pair Carthago with server-side visibility culling:

1. **PVS + Portal / Occlusion Relevancy Filtering:**
   - Precompute Potentially Visible Sets (PVS) or run coarse server-side occlusion checks
     (ray-cast against simplified static world geometry, expanding target bounding boxes
     by 1–2 ticks of maximum player velocity to eliminate peek pop-in).
   - Never replicate enemy transform, health, weapon, or inventory fields to a client whose
     expanded visibility frustum + PVS cannot reach that enemy.
2. **Dormant-Entity Stripping & Stale-Slot Zeroing:**
   - When an enemy transitions from visible to occluded, transition the replication channel
     to dormant/destroyed after a brief grace window (e.g., 150–250 ms) and send an
     explicit despawn/reset packet so stale world coordinates do not linger in client
     entity arrays for DMA radar tools.
3. **Separate Audio Relevancy from Exact Entity Transforms:**
   - Footsteps and gunfire travel further than line-of-sight, but they do not require
     replicating the exact 3D entity skeleton or persistent entity ID. Emit one-shot
     quantized sound events (coarse grid cell or bearing + attenuation class) rather than
     replicating the hidden player's live transform.
4. **Loot & Objective Relevancy:**
   - In extraction and battle-royale modes, stream high-value container contents only when
     a player enters interaction proximity (or opens the container) rather than replicating
     all map loot tables on match start.
5. **Safe Phantom Decoy Placement Rules:**
   - Replicate each phantom decoy only to the specific recipient slot being tested, behind
     solid static occluders where no legitimate player can see or hear it, and keep it
     strictly off common pre-aimed choke corners and spawn sightlines.
   - Never play audio, footsteps, muzzle flashes, minimap pings, or kill-feed entries for a
     phantom decoy, and rotate decoy IDs and coordinates across rounds so cheat signatures
     cannot statically filter a single slot or coordinate.

## Carthago Oracle Integration

All four signals are wired into Carthago Oracle's cross-match trajectories, structured
session Evidence Briefs, and vocabulary-gated analyst cases (`docs/oracle.md`):

- **Kernel DMA Protection (IOMMU)** appears in session `AttestationNote` and cross-match
  `DMAProtectionDropped` tracking (`IOMMU drop` badge on `/oracle` and `/players/{hash}`),
  never escalating clean players on its own.
- **`vulnerable_driver`** (BYOVD), **`input_anomaly`** (advisory Raw Input mouse/HID
  forensics), and server-only **`decoy_interaction`** surface in `EvidenceBrief` with plain-
  language explanations and fairness caution notes (both in `TrialByDefault` and when
  promoted), while preserving blind human review on `/sessions/{id}` and never triggering
  standalone auto-bans or auto-kicks.
