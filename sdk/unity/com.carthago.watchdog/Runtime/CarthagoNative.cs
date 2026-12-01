// The C ABI of the two native libraries, as C# sees it. Mirrors
// sdk/native/include/carthago_sentinel.h and carthago_gameserver.h: constants, struct
// layouts and functions. Nothing here depends on UnityEngine, so the same file serves a
// Unity client, a Unity headless server and a plain .NET server.
//
// Strings cross the boundary as NUL-terminated UTF-8 byte arrays (CarthagoNative.Utf8),
// which behaves the same under Mono, IL2CPP and .NET.
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Carthago
{
    public static class CarthagoNative
    {
        public const string ClientLibrary = "carthago_sentinel";
        public const string ServerLibrary = "carthago_gameserver";

        public const uint AbiVersion = 1;
        public const uint GsAbiVersion = 1;

        // CarthagoResult
        public const int Ok = 0;
        public const int ErrInvalidArg = 1;
        public const int ErrNotInitialized = 2;
        public const int ErrAlreadyInitialized = 3;
        public const int ErrBufferTooSmall = 4;
        public const int ErrNoSession = 5;
        public const int ErrAbiMismatch = 6;
        public const int ErrSessionFailed = 7;
        public const int ErrNoNotice = 8;
        public const int ErrBanned = 9;
        public const int ErrNotBanned = 10;
        public const int ErrNotReady = 11;
        public const int ErrInternal = 99;

        // CarthagoConfig.flags
        public const uint FlagNoTpm = 1;
        public const uint FlagNoMitigations = 2;
        public const uint FlagStrictMitigations = 4;
        public const uint FlagNoInputMonitor = 8;

        // CarthagoStatus.state
        public const uint StateIdle = 0;
        public const uint StateConnecting = 1;
        public const uint StateActive = 2;
        public const uint StateKicked = 3;
        public const uint StateFailed = 4;
        public const uint StateDisconnected = 5;
        public const uint StateBanned = 6;
        public const uint StateReconnecting = 7;

        // attest_flags bit of a session whose attestation was not renewed in time.
        public const ulong AttestAttestationExpired = 1UL << 14;
        // attest_flags bit of a session with Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) enabled.
        public const ulong AttestDmaProtection = 1UL << 15;

        // CarthagoGsResult
        public const int GsOk = 0;
        public const int GsErrInvalidArgument = -1;
        public const int GsErrBadKeys = -2;
        public const int GsErrNotConfigured = -3;
        public const int GsErrQueueFull = -4;
        public const int GsErrInternal = -5;
        public const int GsErrBufferTooSmall = -6;
        public const int GsRejectMalformed = -10;
        public const int GsRejectUnknownKey = -11;
        public const int GsRejectBadSignature = -12;
        public const int GsRejectExpired = -13;
        public const int GsRejectNotYetValid = -14;
        public const int GsRejectWrongIssuer = -15;
        public const int GsRejectWrongTenant = -16;
        public const int GsRejectWrongPlayer = -17;
        public const int GsRejectTrustTooLow = -18;
        public const int GsRejectAttestationTooOld = -19;
        public const int GsRejectAttestationUndated = -20;
        public const int GsRejectGatewayUnreachable = -21;

        // CarthagoGsEvent.kind
        public const uint GsEventKick = 1;
        public const uint GsEventTrust = 2;
        public const uint GsEventLinkUp = 3;
        public const uint GsEventLinkDown = 4;
        public const uint GsEventSessionUnknown = 5;
        public const uint GsEventBatchRefused = 6;
        public const uint GsEventBatchWarning = 7;

        public const uint GsDecoyAimTrack = 1;
        public const uint GsDecoyAimSnap = 2;
        public const uint GsDecoyFire = 3;

        public const int GsSessionIdLen = 40;
        public const int GsPlayerLen = 136;
        public const int GsTextLen = 128;

        [StructLayout(LayoutKind.Sequential)]
        public struct Config
        {
            public uint abi_version;
            public uint struct_size;
            public IntPtr tenant_id;
            public IntPtr build_id;
            public IntPtr gateway_url;
            public IntPtr server_identity_key_hex;
            public IntPtr log;
            public IntPtr log_user;
            public uint flags;
            public IntPtr tls_pins_hex;
            public uint reconnect_max_attempts;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct Status
        {
            public uint struct_size;
            public uint state;
            public uint trust_level;
            public uint session_epoch;
            public ulong attest_flags;
            public ulong heartbeats_sent;
            public ulong heartbeats_acked;
            public ulong last_ack_age_ms;
            public ulong sched_worker_cpu_ns;
            public ulong sched_slices;
            public ulong frames;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct Notice
        {
            public uint struct_size;
            public uint category;
            public uint severity;
            public uint reserved;
            public ulong issued_at_ms;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] notice_id;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] session_id;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct GsConfig
        {
            public uint struct_size;
            public uint min_trust;
            public IntPtr tenant;
            public IntPtr public_keys_json;
            public IntPtr gateway_url;
            public IntPtr ingest_url;
            public IntPtr server_key;
            public IntPtr tls_pins;
            public uint fail_closed_after_ms;
            public uint max_attestation_age_secs;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct GsPlayer
        {
            public uint struct_size;
            public uint trust_level;
            public ulong attest_flags;
            public long expires_unix;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = GsSessionIdLen)] public byte[] session_id;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = GsSessionIdLen)] public byte[] device_id;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct GsEvent
        {
            public uint struct_size;
            public uint kind;
            public uint trust_level;
            public uint reserved;
            public ulong attest_flags;
            public ulong batch_seq;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = GsSessionIdLen)] public byte[] session_id;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = GsPlayerLen)] public byte[] player_hash;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = GsTextLen)] public byte[] text;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct GsShot
        {
            public uint struct_size;
            public uint slot;
            public uint tick;
            public int target_slot;
            public byte hit;
            public byte headshot;
            public byte kill;
            public byte reserved;
            public float distance_m;
            public IntPtr weapon;
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate void KickCallback(IntPtr reason, IntPtr user);

        // carthago_sentinel
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern uint carthago_abi_version();
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern IntPtr carthago_sdk_version();
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_init(ref Config cfg);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_begin_session(byte[] player_id_hash, IntPtr on_ready, IntPtr user);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_begin_session_with_ticket(byte[] player_id_hash, byte[] player_ticket, IntPtr on_ready, IntPtr user);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_set_player_ticket(byte[] player_ticket);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_get_device_id(byte[] buf, ref UIntPtr len);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_get_session_token(byte[] buf, ref UIntPtr len);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_get_ban(byte[] reference, ref UIntPtr len, IntPtr signed_refusal, IntPtr signed_len);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern void carthago_tick();
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern void carthago_set_activity(uint activity);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_heartbeat_now();
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_get_status(ref Status status);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern void carthago_set_kick_callback(KickCallback cb, IntPtr user);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_poll_notice(ref Notice notice, IntPtr signed_notice, IntPtr signed_len);
        [DllImport(ClientLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern void carthago_shutdown();

        // carthago_gameserver
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern uint carthago_gs_abi_version();
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern IntPtr carthago_gs_result_name(int code);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_create(ref GsConfig cfg, out IntPtr gs);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern void carthago_gs_destroy(IntPtr gs);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_issue_ticket(IntPtr gs, byte[] player_hash, byte[] device_id, uint ttl_secs, byte[] out_buf, ref UIntPtr out_len);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_admit(IntPtr gs, byte[] token, byte[] player_hash, ref GsPlayer player);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_release(IntPtr gs, byte[] session_id);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_link_up(IntPtr gs);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_poll_event(IntPtr gs, ref GsEvent ev);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_begin(IntPtr gs, byte[] match_id, uint tick_rate, out IntPtr match);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_player(IntPtr m, uint slot, byte[] session_id, byte[] player_hash, int mmr);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_bot(IntPtr m, uint slot, int bot);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_tick(IntPtr m, uint tick);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_aim(IntPtr m, uint slot, uint tick, float yaw, float pitch);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_view_reset(IntPtr m, uint slot);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_commands(IntPtr m, uint slot, uint count);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_shot(IntPtr m, ref GsShot shot);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_visibility(IntPtr m, uint observer_slot, uint target_slot, uint tick, int visible);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_crosshair(IntPtr m, uint slot, uint target_slot, uint tick);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_trigger(IntPtr m, uint slot, ulong client_time_us);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_decoy_interaction(IntPtr m, uint slot, uint decoy_id, uint tick, uint kind, float aim_error_deg, float distance_m);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_flush(IntPtr m);
        [DllImport(ServerLibrary, CallingConvention = CallingConvention.Cdecl)] public static extern int carthago_gs_match_end(IntPtr m);

        /// <summary>NUL-terminated UTF-8, or null for a null string.</summary>
        public static byte[] Utf8(string s)
        {
            if (s == null) return null;
            var bytes = new byte[Encoding.UTF8.GetByteCount(s) + 1];
            Encoding.UTF8.GetBytes(s, 0, s.Length, bytes, 0);
            return bytes;
        }

        /// <summary>The text of a NUL-terminated UTF-8 buffer the library filled.</summary>
        public static string Text(byte[] buffer)
        {
            if (buffer == null) return "";
            int n = Array.IndexOf(buffer, (byte)0);
            return Encoding.UTF8.GetString(buffer, 0, n < 0 ? buffer.Length : n);
        }

        /// <summary>The text of a NUL-terminated UTF-8 string the library owns.</summary>
        public static string Text(IntPtr p)
        {
            if (p == IntPtr.Zero) return "";
            int n = 0;
            while (Marshal.ReadByte(p, n) != 0) n++;
            var bytes = new byte[n];
            Marshal.Copy(p, bytes, 0, n);
            return Encoding.UTF8.GetString(bytes);
        }
    }

    /// <summary>Unmanaged copies of strings for a struct's pointer fields, freed on Dispose.
    /// Both libraries copy the strings of a configuration during the call.</summary>
    internal sealed class NativeStrings : IDisposable
    {
        private readonly System.Collections.Generic.List<IntPtr> blocks = new System.Collections.Generic.List<IntPtr>();

        public IntPtr Add(string s)
        {
            if (s == null) return IntPtr.Zero;
            byte[] bytes = CarthagoNative.Utf8(s);
            IntPtr p = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, p, bytes.Length);
            blocks.Add(p);
            return p;
        }

        public void Dispose()
        {
            foreach (IntPtr p in blocks) Marshal.FreeHGlobal(p);
            blocks.Clear();
        }
    }
}
