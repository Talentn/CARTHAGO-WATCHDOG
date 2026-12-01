// The client SDK for a game: one session per process, driven from the main thread.
//
//   CarthagoClient.Init(settings);            once, at startup
//   CarthagoClient.BeginSession(playerHash);  when the player is signed in
//   every frame:  CarthagoClient.Tick();  while (CarthagoClient.Poll(out var e)) { ... }
//   CarthagoClient.Shutdown();                when the game exits
//
// Everything is polled: no engine API is called from another thread, and the only native
// callback (the reason of a kick) stores a string. Tick and SetActivity never block.
using System;
using System.Runtime.InteropServices;

namespace Carthago
{
    public enum CarthagoActivity : uint { Menu = 0, Loading = 1, InMatch = 2, InCombat = 3 }

    public enum CarthagoClientEventKind
    {
        /// <summary>A session is established: the first one, or one that replaced a lost
        /// one. Send <see cref="CarthagoClient.Token"/> to the game server.</summary>
        SessionStarted,
        /// <summary>The connection was lost and the SDK is opening a new session itself.</summary>
        Reconnecting,
        /// <summary>The gateway changed the session's trust level or flags.</summary>
        TrustChanged,
        /// <summary>The gateway ended the session. Reason has why. Leave the match.</summary>
        Kicked,
        /// <summary>The account or the device is banned. Reason has the reference to show.</summary>
        Banned,
        /// <summary>The first handshake failed. BeginSession may be called again.</summary>
        Failed,
        /// <summary>The session is over and the SDK stopped trying to restore it.</summary>
        Lost,
        /// <summary>The gateway flagged the session; information for the game's own screen.</summary>
        Notice,
    }

    public struct CarthagoClientEvent
    {
        public CarthagoClientEventKind Kind;
        public uint TrustLevel;
        public ulong AttestFlags;
        public string Reason;
        public uint NoticeCategory;
        public uint NoticeSeverity;
    }

    public sealed class CarthagoSettings
    {
        public string TenantId;
        public string BuildId;
        /// <summary>wss://host:port/v1/client (ws:// on loopback only).</summary>
        public string GatewayUrl;
        /// <summary>The gateway's pinned identity key, 64 hex characters.</summary>
        public string ServerIdentityKeyHex;
        /// <summary>Pinned TLS keys, comma-separated hex; required for wss://.</summary>
        public string TlsPinsHex;
        public uint Flags;
        /// <summary>How many times the SDK opens a new session by itself after a lost
        /// connection. 0: it does not, and the game calls BeginSession again.</summary>
        public uint ReconnectMaxAttempts = 8;
    }

    public static class CarthagoClient
    {
        private static bool initialized;
        private static uint lastState = CarthagoNative.StateIdle;
        private static uint lastEpoch;
        private static uint lastTrust;
        private static ulong lastFlags;
        private static volatile string kickReason;
        // Kept alive for as long as the native library may call it.
        private static readonly CarthagoNative.KickCallback kickCallback = OnKick;

        public static bool Initialized { get { return initialized; } }

        /// <summary>The SDK's version, for logs.</summary>
        public static string SdkVersion { get { return CarthagoNative.Text(CarthagoNative.carthago_sdk_version()); } }

        /// <summary>Returns a CarthagoNative result: Ok, or why the SDK did not start.</summary>
        public static int Init(CarthagoSettings s)
        {
            if (s == null) return CarthagoNative.ErrInvalidArg;
            if (CarthagoNative.carthago_abi_version() != CarthagoNative.AbiVersion) return CarthagoNative.ErrAbiMismatch;
            using (var strings = new NativeStrings())
            {
                var cfg = new CarthagoNative.Config
                {
                    abi_version = CarthagoNative.AbiVersion,
                    struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.Config)),
                    tenant_id = strings.Add(s.TenantId),
                    build_id = strings.Add(s.BuildId),
                    gateway_url = strings.Add(s.GatewayUrl),
                    server_identity_key_hex = strings.Add(s.ServerIdentityKeyHex),
                    flags = s.Flags,
                    tls_pins_hex = strings.Add(string.IsNullOrEmpty(s.TlsPinsHex) ? null : s.TlsPinsHex),
                    reconnect_max_attempts = s.ReconnectMaxAttempts,
                };
                int r = CarthagoNative.carthago_init(ref cfg);
                if (r != CarthagoNative.Ok) return r;
            }
            CarthagoNative.carthago_set_kick_callback(kickCallback, IntPtr.Zero);
            initialized = true;
            lastState = CarthagoNative.StateIdle;
            lastEpoch = 0;
            kickReason = null;
            return CarthagoNative.Ok;
        }

        /// <summary><paramref name="playerIdHash"/> names the signed-in account: a stable
        /// hash of the account id, printable ASCII without spaces, at most 128 bytes. Only
        /// accepted by gateways configured with optional tickets; pass a studio-issued
        /// ticket via <see cref="BeginSessionWithTicket"/> otherwise.</summary>
        public static int BeginSession(string playerIdHash)
        {
            if (!initialized) return CarthagoNative.ErrNotInitialized;
            kickReason = null;
            return CarthagoNative.carthago_begin_session(CarthagoNative.Utf8(playerIdHash), IntPtr.Zero, IntPtr.Zero);
        }

        /// <summary>Starts a session using a studio-issued single-use player ticket
        /// (<see cref="CarthagoGameServer.IssueTicket"/>). Required by default.</summary>
        public static int BeginSessionWithTicket(string playerIdHash, string playerTicket)
        {
            if (!initialized) return CarthagoNative.ErrNotInitialized;
            kickReason = null;
            return CarthagoNative.carthago_begin_session_with_ticket(
                CarthagoNative.Utf8(playerIdHash),
                CarthagoNative.Utf8(playerTicket),
                IntPtr.Zero,
                IntPtr.Zero);
        }

        /// <summary>Supplies a fresh player ticket for the next automatic reconnect attempt
        /// (or clears a pending one when null or empty).</summary>
        public static int SetPlayerTicket(string playerTicket)
        {
            if (!initialized) return CarthagoNative.ErrNotInitialized;
            return CarthagoNative.carthago_set_player_ticket(CarthagoNative.Utf8(playerTicket));
        }

        /// <summary>Hex id of this device's key (32 hex chars), or null until ready.</summary>
        public static string DeviceId
        {
            get
            {
                if (!initialized) return null;
                var buf = new byte[64];
                var len = (UIntPtr)buf.Length;
                int r = CarthagoNative.carthago_get_device_id(buf, ref len);
                return r == CarthagoNative.Ok ? CarthagoNative.Text(buf) : null;
            }
        }

        /// <summary>Once per frame. Never blocks and does not allocate.</summary>
        public static void Tick()
        {
            if (initialized) CarthagoNative.carthago_tick();
        }

        public static void SetActivity(CarthagoActivity activity)
        {
            if (initialized) CarthagoNative.carthago_set_activity((uint)activity);
        }

        /// <summary>The current session token, or null when there is none. It is renewed
        /// during the session; fetch it when it is to be sent.</summary>
        public static string Token
        {
            get
            {
                if (!initialized) return null;
                var buf = new byte[2048];
                var len = (UIntPtr)buf.Length;
                int r = CarthagoNative.carthago_get_session_token(buf, ref len);
                if (r == CarthagoNative.ErrBufferTooSmall)
                {
                    buf = new byte[(int)len.ToUInt32()];
                    len = (UIntPtr)buf.Length;
                    r = CarthagoNative.carthago_get_session_token(buf, ref len);
                }
                return r == CarthagoNative.Ok ? CarthagoNative.Text(buf) : null;
            }
        }

        public static bool TryGetStatus(out CarthagoNative.Status status)
        {
            status = new CarthagoNative.Status { struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.Status)) };
            return initialized && CarthagoNative.carthago_get_status(ref status) == CarthagoNative.Ok;
        }

        /// <summary>The next thing that happened to the session, if anything did. Call it
        /// every frame until it returns false.</summary>
        public static bool Poll(out CarthagoClientEvent e)
        {
            e = new CarthagoClientEvent();
            CarthagoNative.Status st;
            if (!TryGetStatus(out st)) return false;

            if (st.session_epoch != lastEpoch)
            {
                lastEpoch = st.session_epoch;
                lastState = st.state;
                lastTrust = st.trust_level;
                lastFlags = st.attest_flags;
                e.Kind = CarthagoClientEventKind.SessionStarted;
                e.TrustLevel = st.trust_level;
                e.AttestFlags = st.attest_flags;
                return true;
            }
            if (st.state != lastState)
            {
                uint before = lastState;
                lastState = st.state;
                e.TrustLevel = st.trust_level;
                e.AttestFlags = st.attest_flags;
                switch (st.state)
                {
                    case CarthagoNative.StateReconnecting:
                        e.Kind = CarthagoClientEventKind.Reconnecting;
                        return true;
                    case CarthagoNative.StateKicked:
                        e.Kind = CarthagoClientEventKind.Kicked;
                        e.Reason = kickReason ?? "";
                        return true;
                    case CarthagoNative.StateBanned:
                        e.Kind = CarthagoClientEventKind.Banned;
                        e.Reason = BanReference();
                        return true;
                    case CarthagoNative.StateFailed:
                        e.Kind = CarthagoClientEventKind.Failed;
                        return true;
                    case CarthagoNative.StateDisconnected:
                        // After an established session: it is over for good.
                        if (before == CarthagoNative.StateActive || before == CarthagoNative.StateReconnecting)
                        {
                            e.Kind = CarthagoClientEventKind.Lost;
                            return true;
                        }
                        break;
                }
            }
            if (st.state == CarthagoNative.StateActive && (st.trust_level != lastTrust || st.attest_flags != lastFlags))
            {
                lastTrust = st.trust_level;
                lastFlags = st.attest_flags;
                e.Kind = CarthagoClientEventKind.TrustChanged;
                e.TrustLevel = st.trust_level;
                e.AttestFlags = st.attest_flags;
                return true;
            }
            var notice = new CarthagoNative.Notice { struct_size = (uint)Marshal.SizeOf(typeof(CarthagoNative.Notice)) };
            if (CarthagoNative.carthago_poll_notice(ref notice, IntPtr.Zero, IntPtr.Zero) == CarthagoNative.Ok)
            {
                e.Kind = CarthagoClientEventKind.Notice;
                e.NoticeCategory = notice.category;
                e.NoticeSeverity = notice.severity;
                return true;
            }
            return false;
        }

        /// <summary>Waits for the SDK's threads (up to about 300 ms): call it when the game
        /// exits, not in a frame.</summary>
        public static void Shutdown()
        {
            if (!initialized) return;
            initialized = false;
            CarthagoNative.carthago_shutdown();
        }

        private static string BanReference()
        {
            var buf = new byte[64];
            var len = (UIntPtr)buf.Length;
            return CarthagoNative.carthago_get_ban(buf, ref len, IntPtr.Zero, IntPtr.Zero) == CarthagoNative.Ok
                ? CarthagoNative.Text(buf)
                : "";
        }

        // Runs on the SDK's thread. It only stores the reason; Poll reports the kick.
        [AOT.MonoPInvokeCallback(typeof(CarthagoNative.KickCallback))]
        private static void OnKick(IntPtr reason, IntPtr user)
        {
            kickReason = CarthagoNative.Text(reason);
        }
    }
}

#if !UNITY_5_3_OR_NEWER
// Outside Unity (a plain .NET server, the binding tests) the attribute IL2CPP looks for
// does not exist; this stands in for it.
namespace AOT
{
    [AttributeUsage(AttributeTargets.Method)]
    internal sealed class MonoPInvokeCallbackAttribute : Attribute
    {
        public MonoPInvokeCallbackAttribute(Type type) { }
    }
}
#endif
