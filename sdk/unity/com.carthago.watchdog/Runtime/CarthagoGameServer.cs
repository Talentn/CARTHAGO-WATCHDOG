// The game-server SDK for a dedicated server written in C# (a Unity headless server or a
// plain .NET one). One CarthagoGameServer per server process; poll it every server frame.
using System;
using System.Runtime.InteropServices;

namespace Carthago
{
    public sealed class CarthagoGameServerSettings
    {
        public string Tenant;
        /// <summary>The contents of the gateway's public-keys.json (GET /v1/keys).</summary>
        public string PublicKeysJson;
        /// <summary>wss://host:port/v1/gs; null for no kick channel.</summary>
        public string GatewayUrl;
        /// <summary>wss://host:port/v1/ingest; null for no telemetry.</summary>
        public string IngestUrl;
        /// <summary>The tenant's server API key. It must never be in a client build.</summary>
        public string ServerKey;
        public string TlsPins;
        public uint MinTrust;
        /// <summary>0: admit on the token alone while the gateway is unreachable. Otherwise
        /// refuse new players once it has been unreachable for this long.</summary>
        public uint FailClosedAfterMs;
        public uint MaxAttestationAgeSecs;
    }

    public struct CarthagoAdmission
    {
        /// <summary>CarthagoNative.GsOk, or a GsReject* / GsErr* code.</summary>
        public int Result;
        /// <summary>"ok", "wrong_player", "gateway_unreachable", ...</summary>
        public string Reason;
        public string SessionId;
        public string DeviceId;
        public uint TrustLevel;
        public ulong AttestFlags;
        public long ExpiresUnix;
        public bool Ok { get { return Result == CarthagoNative.GsOk; } }
    }

    public struct CarthagoServerEvent
    {
        /// <summary>CarthagoNative.GsEvent*.</summary>
        public uint Kind;
        public string SessionId;
        public string PlayerHash;
        public string Text;
        public uint TrustLevel;
        public ulong AttestFlags;
        public ulong BatchSeq;
    }

    public sealed class CarthagoGameServer : IDisposable
    {
        private IntPtr handle;

        private CarthagoGameServer(IntPtr handle) { this.handle = handle; }

        /// <summary>Opens the channels the settings name; they connect in the background.
        /// Returns null and the reason when the settings are refused.</summary>
        public static CarthagoGameServer Open(CarthagoGameServerSettings s, out int result)
        {
            result = CarthagoNative.GsErrInvalidArgument;
            if (s == null) return null;
            if (CarthagoNative.carthago_gs_abi_version() != CarthagoNative.GsAbiVersion) return null;
            using (var strings = new NativeStrings())
            {
                var cfg = new CarthagoNative.GsConfig
                {
                    struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.GsConfig)),
                    min_trust = s.MinTrust,
                    tenant = strings.Add(s.Tenant),
                    public_keys_json = strings.Add(s.PublicKeysJson),
                    gateway_url = strings.Add(s.GatewayUrl),
                    ingest_url = strings.Add(s.IngestUrl),
                    server_key = strings.Add(s.ServerKey),
                    tls_pins = strings.Add(string.IsNullOrEmpty(s.TlsPins) ? null : s.TlsPins),
                    fail_closed_after_ms = s.FailClosedAfterMs,
                    max_attestation_age_secs = s.MaxAttestationAgeSecs,
                };
                IntPtr h;
                result = CarthagoNative.carthago_gs_create(ref cfg, out h);
                return result == CarthagoNative.GsOk ? new CarthagoGameServer(h) : null;
            }
        }

        public static string ResultName(int result)
        {
            return CarthagoNative.Text(CarthagoNative.carthago_gs_result_name(result));
        }

        /// <summary>Issues a short-lived, single-use player ticket for
        /// <paramref name="playerHash"/> (and optional <paramref name="deviceId"/>).
        /// <paramref name="ttlSecs"/> == 0 uses the 5-minute default (max 900 s).</summary>
        public string IssueTicket(string playerHash, string deviceId = null, uint ttlSecs = 0)
        {
            var buf = new byte[1025];
            var len = (UIntPtr)buf.Length;
            int r = CarthagoNative.carthago_gs_issue_ticket(
                handle,
                CarthagoNative.Utf8(playerHash ?? ""),
                string.IsNullOrEmpty(deviceId) ? null : CarthagoNative.Utf8(deviceId),
                ttlSecs,
                buf,
                ref len);
            return r == CarthagoNative.GsOk ? CarthagoNative.Text(buf) : null;
        }

        /// <summary><paramref name="playerHash"/> is the account this connection
        /// authenticated as by the game's own login, in the form the client gave to
        /// BeginSession. The token is accepted for that account only.</summary>
        public CarthagoAdmission Admit(string token, string playerHash)
        {
            var p = new CarthagoNative.GsPlayer { struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.GsPlayer)) };
            int r = CarthagoNative.carthago_gs_admit(handle, CarthagoNative.Utf8(token ?? ""), CarthagoNative.Utf8(playerHash ?? ""), ref p);
            return new CarthagoAdmission
            {
                Result = r,
                Reason = ResultName(r),
                SessionId = CarthagoNative.Text(p.session_id),
                DeviceId = CarthagoNative.Text(p.device_id),
                TrustLevel = p.trust_level,
                AttestFlags = p.attest_flags,
                ExpiresUnix = p.expires_unix,
            };
        }

        /// <summary>The player left the server.</summary>
        public void Release(string sessionId)
        {
            CarthagoNative.carthago_gs_release(handle, CarthagoNative.Utf8(sessionId ?? ""));
        }

        public bool LinkUp { get { return CarthagoNative.carthago_gs_link_up(handle) == 1; } }

        /// <summary>The next event, if there is one. Call it every server frame until it
        /// returns false.</summary>
        public bool Poll(out CarthagoServerEvent e)
        {
            e = new CarthagoServerEvent();
            var raw = new CarthagoNative.GsEvent { struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.GsEvent)) };
            if (CarthagoNative.carthago_gs_poll_event(handle, ref raw) != 1) return false;
            e.Kind = raw.kind;
            e.SessionId = CarthagoNative.Text(raw.session_id);
            e.PlayerHash = CarthagoNative.Text(raw.player_hash);
            e.Text = CarthagoNative.Text(raw.text);
            e.TrustLevel = raw.trust_level;
            e.AttestFlags = raw.attest_flags;
            e.BatchSeq = raw.batch_seq;
            return true;
        }

        /// <summary>Null when the settings named no IngestUrl.</summary>
        public CarthagoMatch BeginMatch(string matchId, uint tickRate)
        {
            IntPtr m;
            int r = CarthagoNative.carthago_gs_match_begin(handle, CarthagoNative.Utf8(matchId), tickRate, out m);
            return r == CarthagoNative.GsOk ? new CarthagoMatch(m) : null;
        }

        /// <summary>Waits for the library's threads: at shutdown, not in a frame.</summary>
        public void Dispose()
        {
            IntPtr h = handle;
            handle = IntPtr.Zero;
            if (h != IntPtr.Zero) CarthagoNative.carthago_gs_destroy(h);
        }
    }

    /// <summary>One match's telemetry: what the server itself knows. Not thread-safe.</summary>
    public sealed class CarthagoMatch
    {
        private IntPtr handle;

        internal CarthagoMatch(IntPtr handle) { this.handle = handle; }

        public void Player(uint slot, string sessionId, string playerHash, int mmr)
        {
            CarthagoNative.carthago_gs_match_player(handle, slot, CarthagoNative.Utf8(sessionId), CarthagoNative.Utf8(playerHash), mmr);
        }
        public void Bot(uint slot, bool bot) { CarthagoNative.carthago_gs_match_bot(handle, slot, bot ? 1 : 0); }
        public void Tick(uint tick) { CarthagoNative.carthago_gs_match_tick(handle, tick); }
        public void Aim(uint slot, uint tick, float yaw, float pitch) { CarthagoNative.carthago_gs_match_aim(handle, slot, tick, yaw, pitch); }
        public void ViewReset(uint slot) { CarthagoNative.carthago_gs_match_view_reset(handle, slot); }
        public void Commands(uint slot, uint count) { CarthagoNative.carthago_gs_match_commands(handle, slot, count); }
        public void Visibility(uint observerSlot, uint targetSlot, uint tick, bool visible) { CarthagoNative.carthago_gs_match_visibility(handle, observerSlot, targetSlot, tick, visible ? 1 : 0); }
        public void Crosshair(uint slot, uint targetSlot, uint tick) { CarthagoNative.carthago_gs_match_crosshair(handle, slot, targetSlot, tick); }
        public void Trigger(uint slot, ulong clientTimeUs) { CarthagoNative.carthago_gs_match_trigger(handle, slot, clientTimeUs); }

        /// <summary>Server-observed interaction between a player slot and an invisible
        /// phantom decoy entity. kind is one of CarthagoNative.GsDecoyAimTrack,
        /// GsDecoyAimSnap, or GsDecoyFire.</summary>
        public int DecoyInteraction(uint slot, uint decoyId, uint tick, uint kind, float aimErrorDeg, float distanceM)
        {
            return CarthagoNative.carthago_gs_match_decoy_interaction(handle, slot, decoyId, tick, kind, aimErrorDeg, distanceM);
        }

        /// <summary>A shot as the server resolved it. Shots without a weapon name do not
        /// allocate.</summary>
        public void Shot(uint slot, uint tick, int targetSlot, bool hit, bool headshot, bool kill, float distanceM, string weapon)
        {
            using (var strings = new NativeStrings())
            {
                var s = new CarthagoNative.GsShot
                {
                    struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.GsShot)),
                    slot = slot,
                    tick = tick,
                    target_slot = targetSlot,
                    hit = (byte)(hit ? 1 : 0),
                    headshot = (byte)(headshot ? 1 : 0),
                    kill = (byte)(kill ? 1 : 0),
                    distance_m = distanceM,
                    weapon = strings.Add(weapon),
                };
                CarthagoNative.carthago_gs_match_shot(handle, ref s);
            }
        }

        /// <summary>About once a second. GsErrQueueFull means "kept, sent with the next
        /// flush".</summary>
        public int Flush() { return CarthagoNative.carthago_gs_match_flush(handle); }

        /// <summary>Sends the last batch, marked as the end of the match.</summary>
        public int End()
        {
            IntPtr h = handle;
            handle = IntPtr.Zero;
            return h == IntPtr.Zero ? CarthagoNative.GsOk : CarthagoNative.carthago_gs_match_end(h);
        }
    }
}
