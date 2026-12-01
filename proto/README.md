# Carthago Watchdog wire protocol v1

Single source of truth for the client (`client/crates/carthago-proto`, `carthago-crypto`) and the backend
(`backend/gen`, `backend/internal/protocol`). Any change here must regenerate the golden vectors
in `testvectors/`, and both test suites must pass them:

```powershell
cd proto;   buf lint; buf generate                      # Go code -> backend/gen (Rust uses protox at build time)
cd backend; go run ./cmd/gen-testvectors; go test ./internal/protocol/
cd client;  cargo test -p carthago-crypto
```

## Transport and frames

One WebSocket (`/v1/client`). Every binary message is one frame whose first byte is its type:

| Type | Payload |
| --- | --- |
| `0x01` Hello | protobuf `Hello`, plaintext |
| `0x02` Challenge | protobuf `Challenge`, plaintext |
| `0x03` Sealed | `seq` (u64 BE) followed by ChaCha20-Poly1305 ciphertext and tag of a `ClientMsg` or `ServerMsg` |

`ws://` is accepted on loopback only; everywhere else the socket is `wss://`, TLS 1.3 with SPKI
pinning (§5.1). The handshake doesn't depend on TLS: the server identity key is pinned in the client, and all
traffic after the Challenge is AEAD under ephemeral keys.

## Handshake

```
C->S Hello      { eph_pub_c, device_key, tenant, build, player_id_hash, player_ticket | resume_token, env, tpm_enrollment? }
S->C Challenge  { body = ChallengeBody{ nonce_s, eph_pub_s, session_id, attest_req?, heartbeat timing },
                  server_sig = Ed25519_identity("carthago/v1/challenge-sig" || th) }
C->S Sealed#0   ClientMsg{ Prove{ device_sig(prove_digest), TpmEvidence? } }
S->C Sealed#0   ServerMsg{ Session{ token, trust_level, attest_flags, exp, player_bound } }
then Heartbeat / HeartbeatAck (and Kicked, EnforcementNotice) both ways, seq strictly +1 per direction
```

- `th = SHA-256("carthago/v1/transcript" || u32be(len H) || H || u32be(len B) || B)`, where `H` is the
  exact Hello bytes and `B` the exact ChallengeBody bytes received. Nothing is ever re-encoded.
- Keys: `shared = X25519(eph_c, eph_s)` (low-order points are rejected);
  `prk = HKDF-Extract(SHA-256, salt = th, ikm = shared)`;
  `k_c2s = HKDF-Expand(prk, "carthago/v1/key/c2s", 32)` and `k_s2c = HKDF-Expand(prk, "carthago/v1/key/s2c", 32)`.
- `prove_digest = SHA-256("carthago/v1/prove" || th)`. Ed25519 signs it as the message; ECDSA P-256
  (TPM key) signs it as a prehashed digest, output raw `r || s`.
- `quote_nonce = SHA-256("carthago/v1/quote" || th)` is the qualifying data of the TPM2_Quote and of
  TPM2_Certify(device key by AK), which binds the attestation to this handshake.
- `driver_list_nonce = SHA-256("carthago/v1/driver-list" || th)` is the nonce the client gives
  Windows for the signed driver list in Prove (`GetRuntimeAttestationReport`), which binds the
  list to this handshake.
- `device_id = hex(SHA-256("carthago/v1/device-id" || alg_u8 || device_public_key)[..16])`.

### Player tickets and session binding

The gateway does not trust the `player_id_hash` a client writes in `Hello`. A session is
bound to an account (`Session.player_bound = true`, token claim `player_bound = true`) only
when `Hello` presents one of:

- `Hello.player_ticket` (field 12): a single-use ticket issued by the studio's backend or
  game server, formatted as `cwt1.<b64url(payload_json)>.<b64url(mac)>` (unpadded base64url).
  `payload_json` has fields `tenant`, `player_hash`, optional `device_id`, `iat`, `exp`
  (Unix seconds; `0 < exp - iat <= 900`, default 300), and `nonce` (16–64 printable ASCII
  chars, default 16 random bytes hex-encoded).
  `ticket_key = HMAC-SHA256(server_key, "carthago/v1/player-ticket")` (verified against
  every configured server key for the tenant so key rotation overlaps cleanly).
  `mac = HMAC-SHA256(ticket_key, "carthago/v1/player-ticket-mac\0" || payload_b64)`.
  The gateway spends the ticket's `(tenant, nonce)` in SQLite (`spent_tickets`) after
  verifying the device signature in `Prove`, so replay fails even across gateway restarts.
  Golden vectors: `proto/testvectors/ticket.json`.
- `Hello.resume_token` (field 13): a non-expired PASETO session token previously issued by
  this gateway for a bound session on the same device key and account that is still active
  or ended only by `heartbeat_timeout`.

By default (`-player-tickets <tenant>=required`) the gateway rejects handshakes with
neither (`ticket_required`). In `device` mode (`-player-tickets <tenant>=device`) a ticket
must also name `device_id`. In `optional` mode (`-player-tickets <tenant>=optional`) a
handshake with neither receives an unbound session (`player_bound = false`,
`player_hash = "unbound:" + device_id`), which cannot accrue evidence or bans against any
account and is refused by game servers (`wrong_player`). `Hello.player_id_hash` must never
start with `unbound:`.

## Enforcement notice

`ServerMsg.enforcement_notice` tells a client that its session was flagged, so the game can
show its own screen. It may arrive at any time after `Session`, not only in answer to a
heartbeat, and it changes nothing else: the session stays up, and a kick remains a separate
message decided by the game server's side.

```
EnforcementNotice { body = EnforcementNoticeBody{ notice_id, session_id, tenant_id, player_id_hash,
                                                  issued_at_ms, category, severity },
                    server_sig = Ed25519_identity("carthago/v1/enforcement-notice" || body),
                    server_key_id }
```

- The body carries a category (`EnforcementCategory`) and a severity. It never names the rule
  that fired, a score or a threshold.
- The signature covers the exact body bytes, under the identity key pinned in the client, so
  the notice can leave the sealed channel: a game may pass the encoded `EnforcementNotice` to
  its own server, which checks it with the same key. A client accepts a notice only if the
  key id and signature match the pinned key and `session_id` is its own session.
- The gateway sends at most one notice per session and category. Category `TEST` (severity
  `NOTICE`) is sent only on an operator's request and means that nothing was detected.
- Which evidence raises a notice is server policy (`backend/internal/pipeline/notice.go`);
  it is off unless the gateway runs with `-client-notices`.
- Golden vectors: `proto/testvectors/notice.json`.

## Sealed frames

`nonce = u32be(direction) || u64be(seq)`, where direction is 0 for client to server and 1 for server
to client. `AAD = "carthago/v1/aead" || session_id(16) || 0x03 || u64be(seq)`. The receiver
accepts only `seq == expected` (it starts at 0 and increments by 1), so replays, gaps and
reordering all fail. The plaintext `ClientMsg`/`ServerMsg` repeats `seq` and `session_id`,
and each side checks that they match the frame. It also carries the sender's timestamp
(`client_ts_ms`, `server_ts_ms`). The gateway does not check the client's timestamp: a
client's wall clock proves nothing. Freshness is established the other way round, by the
heartbeat echoing the gateway's own timestamp (see "Heartbeat continuity and freshness").

## Attestation in the handshake

- **First contact (no AK on record for this device key):** the Hello carries `TpmEnrollment`
  (EK public, EK certs, EK chain certs, AK creation evidence). The Challenge asks for the go-attestation
  decryption-EK challenge (`ek_challenge`), a quote over PCRs 0,2,4,7,11,12,13,14 and a device-key
  certify. This takes no elevation; see `tpm-spike-findings.md`.
- **Later sessions:** the gateway already has the bound AK and skips `ek_challenge`.
- `ek_chain_certs` holds the certificates from the TPM's EK certificate chain NV indices
  (0x01C00100-0x01C001FF, TCG EK Credential Profile 2.2.1.5.2). Intel PTT on 11th gen Core and
  later keeps its per-device PTT, Kernel and ROM CAs there. The gateway uses them, at most 16,
  only as untrusted intermediates towards the bundled roots, never as the EK certificate.
- Every certificate on the EK chain must be within its validity period at the gateway's clock.
- Prove carries the EK-challenge certify, the quote and PCRs, the WBCL, and
  TPM2_Certify(device key) signed by the AK. All three are bound to `quote_nonce(th)`.

## Session token

PASETO **v4.public** (Ed25519) of the form `v4.public.<b64url(claims_json || sig)>.<b64url(footer)>`,
where the footer is `{"kid":"<hex(SHA-256(pub)[..8])>"}` and the implicit assertion is empty. Claims (in
this order): `iss, tenant, player_hash, device_id, session_id, iat, exp, trust_level, attest_flags`,
`attested_at` for a TPM device key (when the gateway last verified a fresh signature by
that key, at the handshake or in a renewal; left out for a software key), and `player_bound`
(`true` when the studio vouched for `player_hash` via a player ticket or bound resume token;
omitted when false). A verifier that does not know `attested_at` or `player_bound` ignores them.
`iat`, `exp` and `attested_at` are RFC 3339 UTC strings in whole seconds. Verifiers allow 30 s of clock-skew
leeway on `iat` and `exp`. The TTL is 15 minutes, and the gateway renews the token in a
`HeartbeatAck` once less than 5 minutes remain.

| `attest_flags` bit | Meaning |
| --- | --- |
| 0 `tpm_device_key` | the device key is declared as a PCP (TPM) key |
| 1 `device_key_certified` | TPM2_Certify by the AK proves the device key lives in the TPM |
| 2 `ak_bound_to_ek` | the AK is proven to share a TPM with the EK |
| 3 `quote_verified` | the quote is bound to this handshake and the WBCL replays to it |
| 4-9 | from the verified log: Secure Boot on, HVCI on, test-signing off, kernel debug off, boot debug off, code integrity on |
| 10 `ek_cert_matches` | an EK certificate for this EK was found (NV or the manufacturer service) |
| 11 `ek_chain_verified` | the EK certificate chains, in this handshake, to a bundled manufacturer root (Intel, AMD, Infineon, STMicro, Nuvoton) or to a root the operator added with `-ek-roots-dir` |
| 12 `ek_chain_unknown_vendor` | an EK certificate exists, but no issuer path reaches a bundled root (unbundled vendor, self-issued, or missing intermediate) |
| 13 `ek_chain_invalid` | the EK certificate does not certify this EK, or a signature, CA constraint or validity period on its chain fails |

| 14 `attestation_expired` | the device key did not answer the gateway again within `-attest-max-age`, or answered with a signature that is not its own; set and cleared during the session |
| 15 `dma_protection` | Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) enabled on a TPM-attested session (from PCR 12 VBS IOMMU policy or Windows user-mode `SystemDmaGuardPolicyInformation`) |

No bit among 10-13 set means no EK certificate was available.

`trust_level`: 0 software key; 1 TPM key claimed, but attestation is missing or failed, or the EK
chain is not verified; 2 attested (bits 0-3 plus 10 and 11); 3 attested and the ranked boot policy
holds (bits 0-11, and bit 15 when `-require-dma-protection` is enabled). Bits 13 and 14 cap the level at 1 whatever else is set. A software key is always 0.

No level says that the player is not cheating. Level 3 says how the PC booted and that a
TPM-held key answered recently; what each level does and does not establish is listed in
[`docs/SECURITY-ARCHITECTURE.md`](../docs/SECURITY-ARCHITECTURE.md).

### Renewal during the session

A `HeartbeatAck` may carry a `ReattestRequest` (a 32-byte nonce and a deadline). The client
answers in its next heartbeat with a `ReattestAnswer`: the nonce and the device key's
signature over `SHA-256("carthago/v1/reattest" || session_id(16) || nonce)`, made like the
handshake's signature (Ed25519 over the 32 bytes as the message; ECDSA P-256 over them as
the digest, raw `r || s`), or an `error` of at most 128 bytes when it cannot sign. Only
sessions with a TPM device key are asked, every `-reattest-every` (5 minutes). A nonce is
open until its deadline plus one heartbeat interval and is used once. When the last valid
answer is older than `-attest-max-age` (15 minutes), or an answer's signature is wrong, the
gateway sets bit 14, renews the token at once with the lower level, and sends `TrustUpdate`
to the game servers watching the session; a later valid answer clears the bit the same way.
A client that does not know the request ignores it and is at level 1 once the age has
passed. Golden vector: `reattest_nonce` and `reattest_digest` in `handshake.json`.

## Game-server channel

`/v1/gs` WebSocket, authenticated with `Authorization: Bearer <tenant server key>`. It carries
`GsClientMsg{Watch|Unwatch}` and `GsServerMsg{Kick|WatchAck|TrustUpdate}`, one protobuf message
per binary frame. `TrustUpdate` says that a watched session's trust level changed after its
token was issued (see "Renewal during the session"); a game server from before it ignores it. The gateway pushes `Kick` when a watched session misses its heartbeat deadline, breaks
the protocol, or (with `-auto-kick`, off by default) produces critical integrity evidence.
`-auto-kick` acts on a single finding reported by the client; a kick ends the session and
is not a ban.

A game server that admits a player on a session token should check that the token was
issued to the account it has authenticated on that connection
(`Verifier::verify_for_player` in `carthago-server`). A token is valid whoever presents it.

## Heartbeat telemetry (Phase 1)

A `Heartbeat` carries, besides the scheduler summary:

- `findings`: client scan observations, `code` from `FindingCode`. The client reports what it
  saw and nothing else; allowlists, thresholds and verdicts are server-side (plan §8.6).
  `detail` holds at most 47 bytes: a module or process base name, never a path or a window
  title (plan §10).
  A companion that watches a game from outside the process (`client/cs16`) reports
  `FINDING_CODE_MODULE_SIGNATURE` (a module's Authenticode state, `ModuleSignature`, with its
  path class) and `FINDING_CODE_EXTERNAL_EXEC_REGIONS` (a count and size summary of
  executable memory with no backing image). The gateway records both as context and never
  as integrity evidence.
- `time`: QPC, `GetTickCount64` and `KUSER_SHARED_DATA.InterruptTime` read together. The
  server compares their rates with each other and with its own clock.
- `input`: cumulative low-level mouse hook counters (events, `LLMHF_INJECTED`,
  `LLMHF_LOWER_IL_INJECTED`, focused time).
- `coverage`: per scan job, passes that ran to their end and observed (`runs_completed`),
  passes that ran and could not observe (`runs_failed`, with the reason of the latest in
  `last_fail`, a `ScanFail`), whether the job cannot work on this system (`unavailable`),
  passes cut off by the CPU budget and panics. A pass that could not observe is not
  coverage.

### Heartbeat continuity and freshness

- `seq` numbers the heartbeats of one session from 1. The frame sequence already rules out
  replay and reordering on the wire; this number shows a heartbeat the client made and
  never sent, and one that is sent twice.
- `echo_server_ts_ms` is the `server_ts_ms` of the latest server message the client had
  read. The gateway accepts it when it lies between the first and the latest timestamp it
  sent in this session and is no older than the heartbeat timeout (or three heartbeat
  intervals, if that is longer) plus 10 s. A client that was only silent for that long has
  been ended by the timeout, so what the check finds is a heartbeat held back or sent again.
- A client that sends neither (an SDK from before these fields) is not held to them.

A gap, a repeat or a stale heartbeat is recorded as evidence of class `health`
(`telemetry_gap`, `telemetry_replay`, `telemetry_stale`): it lowers the session's coverage
and never counts toward a ban. The clock samples and counters of a repeated or stale
heartbeat are not used.

### Scanner state

`scanner` (`ScannerStatus`) says whether the scan scheduler started (`state`), carries a
counter the scan worker advances at least every 50 ms (`worker_ticks`), the number of jobs
(`jobs`), the suspend count of the worker thread as the SDK's session thread read it
(`worker_suspended`), whether the client answers scan challenges, and which SDK build it
is (`sdk_code_id`). A heartbeat without it comes from an older client; the gateway shows
that session's coverage as unknown, not as clean. `SCANNER_STATE_UNAVAILABLE` is missing
coverage and is never evidence against the player.

### Scan challenges

A `HeartbeatAck` may carry one `ScanChallenge`; the answers travel in `Heartbeat.answers`.
A challenge is data: an id, a kind, a 32-byte nonce, a deadline and what to look at. The
client never executes anything the gateway sends, answers the kinds it knows and says
`UNSUPPORTED` to the rest. The gateway asks only clients whose `scanner.answers_challenges`
is set, by default once a minute (`-scan-challenge-every`), with at most two open at a time.

| Kind | Asked for | Answer |
| --- | --- | --- |
| `RUN_JOB` | bring the named scan job's next pass forward | `runs_completed` after a pass begun after the challenge, and `digest = HMAC-SHA-256(nonce, "carthago/v1/run-job" ‖ u64le(id) ‖ u32le(len(job)) ‖ job ‖ u64le(runs_completed))` |
| `SELF_CODE` | bytes `rva .. rva+length` of the SDK's own module, inside one executable section, `length` 1 to 65536 | `digest = HMAC-SHA-256(nonce, "carthago/v1/self-code" ‖ u32le(rva) ‖ u32le(length) ‖ bytes)` |

For `SELF_CODE` the bytes are the loaded code as the file holds it: base relocations taken
out again and the import address table zeroed, so the answer is the same at every load
address and the gateway can compute it from the file. The gateway asks it only when the
studio registered the build the client names (`carthago-gateway sdk add -tenant ID -file
PATH -name NAME`). The build id is `SHA-256("carthago/v1/sdk-code" ‖ for each executable
section in table order: u32le(rva) ‖ u32le(length) ‖ bytes)`, with the same canonical bytes.

The gateway judges an answer as expected, late (after the deadline plus one heartbeat
interval), missed (none by the deadline plus three intervals), wrong (the digest, or a
pass count that did not advance or disagrees with the heartbeat's `coverage`) or declined.
Deadlines: 30 s or two heartbeat intervals for `SELF_CODE`, 2 min or four intervals for
`RUN_JOB`, whichever is longer.

What a challenge proves is limited. It shows that something holding the session keys could
produce the answer in time. A cheat with the privilege of the game can do that, from an
untouched copy of the SDK's code or by leaving the worker running. Every outcome is
evidence of class `health` (`scan_challenge_late`, `_missed`, `_mismatch`, `_declined`,
`sdk_unknown_build`, and `sdk_self_check` for `FINDING_CODE_SELF_CHECK`): shown as lower
scan coverage, never counted toward a ban. Golden vector: `proto/testvectors/selfcheck.json`
(a synthetic image, its build id and the expected answers), checked by the Go and the Rust
test suites.

## Limits

The gateway refuses what exceeds these; the SDKs stay well inside them.

- Client frames: Hello 512 KiB, Prove 4 MiB, anything after the handshake 128 KiB. Gameplay
  batches: 1 MiB. The client and the game-server SDK refuse gateway messages above 1 MiB.
- Hello: `player_id_hash` is 1-128 bytes of printable ASCII without spaces; `sdk_version`,
  `build_id` and the environment strings are at most 128 bytes; at most 8 EK certificates
  and 16 chain certificates of at most 16 KiB each.
- Heartbeat: at most 128 findings with a `detail` of at most 64 bytes, 64 coverage
  entries, and 16 scan answers with a digest of at most 64 bytes; `sdk_code_id` is empty or
  32 bytes; a re-attestation answer has a nonce of at most 32 bytes, a signature of at most
  128 and an error of at most 128. A session that sends more is ended.
- Gameplay batch: `tick_rate` at most 1000; slots 0-255; `session_id` and `player_hash` at
  most 128 bytes; yaw and pitch tracks of equal length. A batch that breaks these is
  refused in its `IngestAck` and does not advance the match.

## Gameplay ingest

`/v1/ingest` WebSocket, same `Authorization: Bearer <tenant server key>` as `/v1/gs`. The game
server sends one `GameplayBatch` per binary frame (per-match slots, view-angle tracks, shots,
visibility transitions, command counts, semi-auto trigger timestamps) and the gateway answers
each with an `IngestAck`. `batch_seq` must increase per match; a duplicate or older batch is
acknowledged with `accepted=false` and dropped.

### Telemetry v2

v2 adds what the information-leak scorer needs to decide what each player could legitimately
know. All v2 fields are new field numbers on `GameplayBatch` and `MatchPlayer`, so a v1 sender
leaves them empty and keeps working unchanged; `schema_version = 2` marks a v2 sender (0 or 1
is v1). `buf breaking` against the v1 schema passes.

| Field | Content |
| --- | --- |
| `MatchPlayer.team`, `input_device`, `aim_assist` | Team membership; mouse and keyboard, controller or touch; whether the game assists this player's aim |
| `MatchPlayer.bot` | The slot is controlled by the game itself (a bot). Its telemetry is analysed and shown, labelled, and never counted toward a player's risk; ignored for a slot that names a verified session |
| `mode` | `GAME_MODE_COMPETITIVE_SHOOTER`, `GAME_MODE_EXTRACTION` or `GAME_MODE_ROUND_SHOOTER` (rounds from fixed spawns, as in Counter-Strike) |
| `map` (`MapRef`) | `map_id` and `version` of the geometry the match is played on |
| `map_geometry` | The geometry itself, sent once with a match's first batch: occluder prisms, named zones and loot spawns, or, for maps that are a solid tree (GoldSrc and Quake family), `solid` (`SolidTree`: planes and the nodes of the solid/empty tree) with `source_sha256`, the hash of the map file it was read from |
| `motion` (`MotionTrack`) | Eye position (cm) and velocity (cm/s) per slot every `stride` ticks; within a track the first value is absolute and the rest are deltas (zigzag varints). View direction comes from the existing view-angle tracks |
| `sounds` (`SoundEvent`) | Footsteps, gunshots, reloads, abilities and interactions with their position and audible `radius_cm` |
| `team_info` (`TeamInfo`) | Pings, game-spotted enemies and radar reveals, with the team they were shared with and how long they last |
| `items` (`ItemEvent`) | Loot appearing, moving or being removed, with a value tier |
| `dropped_events` | Samples or events the recorder dropped at its per-batch caps |

**Map geometry is immutable per version.** The gateway stores a `(tenant, map_id, version)`
the first time it sees it and refuses different geometry under the same key; ship a new
version instead. Later matches may send only the `MapRef`. The gateway rejects version 0,
non-convex occluders, empty height ranges, and geometry over its limits (4,096 occluders of at
most 32 vertices, 256 zones, 1,024 loot spawns, 512 KiB encoded; 3 MiB with a solid tree,
whose nodes may only link to later nodes, to a bounded depth, and must name planes with unit
normals). An operator
can pin geometries by hash (`-map-pins`); geometry for a pinned map with another hash is
refused. With a solid tree the gateway also counts the player positions that lie inside
solid space and withholds the match's scores above 2 %, with a warning.

**Warnings.** A v2 problem never rejects the batch: v1 rules still run on it. Instead the ack
carries `IngestAck.warning` (field 5), for example an unknown map reference, conflicting
geometry, or invalid geometry; information-leak scoring is skipped for that match until the
map resolves. The Rust server SDK reports it in `IngestEvent::Acked { warning, .. }`.

**Recorder caps** (`carthago-server`, per flush): 16,384 motion samples, 4,096 sounds, 1,024
team-info events and 1,024 item events; anything past a cap is counted in `dropped_events`.
Motion is kept every 4th tick by default (`set_motion_stride`), which measures about 2.2 bytes
per player-tick on the wire at 64 Hz.

**Decoys** (`decoys`, `DecoyTrack`, field 20): fake enemies the game server replicated
only to `recipients`. Each track carries:

- `spawn_tick`: the first replicated tick, or 0 if not replicated yet;
- `despawn_tick`: the first tick no longer replicated;
- `cloned_from_slot`;
- `track`: the decoy's motion, encoded like a player's, including an unreplicated pre-roll and
  post-roll of at least 12.5 s that were never sent to any client.

A decoy is reported in every batch it exists in. Decoys never appear in the player, aim,
shot, visibility, sound or team-info fields. Recorder caps: 256 decoys at once, 16
recipients each, and 16,384 decoy samples per flush. Rules for studios:
[`docs/decoys.md`](../docs/decoys.md).

**Scoring** happens once per match, at `match_over`, and only produces flag-only evidence
(`information_leak`, and `decoy_reaction` for decoys) that is never used for automatic kicks. The rule, its knowledge model and
its per-segment thresholds are documented in the `backend/internal/knowledge` package.
