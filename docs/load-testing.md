# Load testing the gateway

`tools/carthago-load.sh` measures one gateway under simulated players and prints what it
measured. This page says what the test does, how to read it, and what it measured on the
one machine it was run on. Nothing here is an estimate: a number that was not measured is
not on this page.

## What the test does

```
tools/carthago-load.sh --sessions 5000 --ramp 250 --hold 60s --restart
```

1. Builds `carthago-gateway` and `carthago-load`, and starts the gateway on an isolated
   PostgreSQL schema (using `CARTHAGO_DATABASE_URL` or the local `docker-compose.yml`
   PostgreSQL default), with keys in a temporary directory and the operations listener on.
2. `carthago-load` signs in `--sessions` simulated clients at `--ramp` sign-ins per
   second. Each one does the real handshake (key agreement, device-key signature,
   session token) over a WebSocket and then sends heartbeats at the interval the gateway
   told it, as the SDK does. The clients come from `backend/internal/sim/simclient`, the
   same code the end-to-end checks use.
3. It holds them for `--hold` and measures: time per handshake (first byte sent to
   session received), time from each heartbeat to its acknowledgement, sessions lost,
   the gateway's own counters from `/metrics`, and the gateway process's memory, CPU
   time, threads and open files from `/proc`.
4. With `--restart` it then sends the gateway `SIGTERM` with every session online,
   measures how long the clients take to see the close, the process to exit and the next
   process to be ready, and signs every client in again while the sessions of the first
   process run into their deadline in the new one.

It prints `RESULT: PASS` when every client signed in and no more than `--max-lost` of the
sessions (default: none) were closed or kicked by the gateway outside the restart, and
exits non-zero otherwise. `--json FILE` writes all figures.

What it does not load: gameplay ingest (`/v1/ingest`), the game-server channel, the
dashboard, the Oracle, TLS (the gateway runs plain `ws://` on loopback) and real
attestation (the simulated device keys are software keys). Heartbeats carry no findings,
so the analysis each one gets is the cheap path.

## Reading the numbers

- Clients and gateway run on the same machine and share its CPUs. The gateway gets less
  than the machine, and the handshake figures include the client's own cryptography
  waiting for a CPU. A gateway alone on the same machine will not do worse; how much
  better was not measured.
- All clients come from 127.0.0.1. The script raises `-max-handshakes-per-ip`, which in
  production stops one address from opening thousands of sessions.
- Latency is over loopback: add the network.
- Percentiles are nearest-rank over every sample of the phase.

## Measured

Machine: a virtual machine with 4 vCPUs (Intel Xeon, one thread per core), 15.6 GiB of
memory, Linux 6.12, Go 1.27.4, `ulimit -n` 524288; database on the VM's local disk.
Date: 27 November 2026, commit of this page. Each line is one run.

### Steady state

| Run | Sign-ins | Handshake p50 / p95 / p99 / max | Heartbeat ack p50 / p95 / p99 / max | Lost | Gateway memory (RSS) | Gateway CPU time |
| --- | --- | --- | --- | --- | --- | --- |
| 5,000 sessions, heartbeats every 15 s (default), 250 sign-ins/s, held 60 s | 5,000 of 5,000 | 2.3 / 3.2 / 10.0 / 41.2 ms | 0.7 / 1.5 / 1.9 / 36.7 ms (19,999 acks) | 0 | 360 MiB | 17.4 s over the 80 s of the phase |
| 10,000 sessions, heartbeats every 5 s, 500 sign-ins/s, held 60 s | 10,000 of 10,000 | 1.9 / 10.2 / 28.9 / 81.4 ms | 0.3 / 1.2 / 2.1 / 33.9 ms (120,000 acks) | 0 | 725 MiB | 46.1 s over the 80 s of the phase |
| 10,000 sessions, 2,000 sign-ins/s asked for, held 30 s | 10,000 of 10,000, at 992/s | 5.1 / 7.4 / 8.4 / 9.8 **s** | 0.5 / 1.6 / 3.0 / 11.2 ms | 0 | 672 MiB | 18.1 s over the 40 s of the phase |

In none of these runs was a heartbeat analysis dropped
(`carthago_pipeline_dropped_total` 0) or a warning logged.

What these say, for this machine with the clients on it:

- 10,000 concurrent sessions with heartbeats three times as frequent as the default were
  held with acknowledgements under 3 ms at the 99th percentile, on a little over half a
  CPU core and about 74 KiB of memory per session.
- Sign-ins are the expensive part. Up to 500 a second they complete in tens of
  milliseconds. Asked for 2,000 a second, gateway and clients together completed 992 a
  second and the rest waited: every client still got in, the last after 9.8 s. The
  gateway's handshake limit (`-max-handshakes`, default 1024 at a time) is what protects
  it in production; the script raises it for the test.

### Restart under load

| Run | Clients saw the close | Process exited | Next process ready | Sessions recovered | Sign-ins after | Handshake p50 / p99 / max after | Heartbeat ack p99 / max after |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 5,000 sessions, defaults | 0.09 s | 0.17 s | 0.21 s | 5,000 | 5,000 of 5,000 | 1.9 / 5.8 / 24.9 ms | 2.0 / 4.5 ms |
| 10,000 sessions, heartbeats every 5 s, deadline 15 s | 0.28 s | 0.33 s | 0.39 s | 10,000 | 10,000 of 10,000 | 2.1 / 57.2 / 162.1 ms | 2.1 / 22.7 ms |

Times are from the `SIGTERM`. "Next process ready" includes the script noticing the exit
and starting the binary again, as a service manager would. In both runs every recovered
session was ended with `heartbeat_timeout` by the new process
(`carthago_sessions_kicked_total{reason="heartbeat_timeout"}` equal to the number
recovered), no new session was lost, and nothing was dropped or logged as a warning.

The second run is the one that found a defect, which is fixed. Before the fix every
recovered session reached its deadline in the same instant, while the players were still
signing in again: 10,000 writes at once held the store, and the same run measured
handshakes after the restart at p50 2.1 ms, p95 1.48 s, p99 2.23 s, max 2.89 s, with 906
heartbeat analyses dropped. Recovered deadlines are now a millisecond apart
(`TestRecoveredDeadlinesAreSpread`); the table shows the run after the fix.

### Retention and backup

Measured once on the database the 10,000-session run left behind (20 MB, 20,000 sessions),
with the sessions aged by hand to be older than the period: `carthago-gateway prune`
removed 10,000 ended sessions and their 20,000 telemetry and driver-list rows in 0.6 s;
`carthago-gateway backup` wrote and checked a copy in 0.11 s. Pruning while the gateway
is under load was not measured.

## Not measured

- A gateway on a machine of its own, with clients on another and a real network between.
- More than 10,000 sessions, and runs longer than a minute and a half: growth of memory
  or of the database over hours is unknown.
- Gameplay ingest, game-server channels, the Oracle and the dashboard under load.
- TLS, and handshakes with TPM attestation, which cost more than a software key.
- Heartbeats that carry findings.

## In CI

The Integration workflow runs the script with 500 sessions and one restart as a smoke
test. A shared runner's figures are not capacity figures and are not recorded.
