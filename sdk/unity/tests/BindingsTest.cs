// The C# bindings against the real libraries and a real gateway, outside Unity (Mono):
// a client session, an admission bound to the account, a kick-channel event, a match's
// telemetry. Run by tools/carthago-sdk-check.sh.
//
//   BindingsTest.exe <identity key hex> <public-keys.json> <gateway host:port>
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Carthago;

public static class BindingsTest
{
    private static int failures;

    private static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "ok   " : "FAIL ") + what);
        if (!ok) failures++;
    }

    public static int Main(string[] args)
    {
        string key = args[0], keysJson = File.ReadAllText(args[1]), host = args[2];
        const string player = "unity-bindings-player";

        // The layouts the C compiler gives these structs on x86-64 (tests/abi-check has
        // them from the headers). A field added to a header and not here shows up as a size.
        Check(Marshal.SizeOf(typeof(CarthagoNative.Config)) == 80, "CarthagoConfig is 80 bytes");
        Check(Marshal.SizeOf(typeof(CarthagoNative.Status)) == 72, "CarthagoStatus is 72 bytes");
        Check(Marshal.SizeOf(typeof(CarthagoNative.Notice)) == 56, "CarthagoNotice is 56 bytes");
        Check(Marshal.SizeOf(typeof(CarthagoNative.GsConfig)) == 64, "CarthagoGsConfig is 64 bytes");
        Check(Marshal.SizeOf(typeof(CarthagoNative.GsPlayer)) == 104, "CarthagoGsPlayer is 104 bytes");
        Check(Marshal.SizeOf(typeof(CarthagoNative.GsEvent)) == 336, "CarthagoGsEvent is 336 bytes");
        Check(Marshal.SizeOf(typeof(CarthagoNative.GsShot)) == 32, "CarthagoGsShot is 32 bytes");

        int result;
        using (CarthagoGameServer server = CarthagoGameServer.Open(new CarthagoGameServerSettings
        {
            Tenant = "demo",
            PublicKeysJson = keysJson,
            GatewayUrl = "ws://" + host + "/v1/gs",
            IngestUrl = "ws://" + host + "/v1/ingest",
            ServerKey = "demo-server-key",
        }, out result))
        {
            Check(server != null, "CarthagoGameServer.Open: " + CarthagoGameServer.ResultName(result));
            if (server == null) return 1;

            int r = CarthagoClient.Init(new CarthagoSettings
            {
                TenantId = "demo",
                BuildId = "bindings-test",
                GatewayUrl = "ws://" + host + "/v1/client",
                ServerIdentityKeyHex = key,
                ReconnectMaxAttempts = 2,
            });
            Check(r == CarthagoNative.Ok, "CarthagoClient.Init");
            Check(CarthagoClient.SdkVersion.Length > 0, "SDK version " + CarthagoClient.SdkVersion);
            string deviceId = null;
            for (int i = 0; i < 400 && deviceId == null; i++)
            {
                deviceId = CarthagoClient.DeviceId;
                if (deviceId == null) Thread.Sleep(5);
            }
            Check(deviceId != null && deviceId.Length == 32, "device id ready");
            string ticket = server.IssueTicket(player, deviceId);
            Check(ticket != null && ticket.StartsWith("cwt1."), "IssueTicket");
            Check(CarthagoClient.BeginSessionWithTicket(player, ticket) == CarthagoNative.Ok, "BeginSessionWithTicket");

            string token = null;
            for (int frame = 0; frame < 4000 && token == null; frame++)
            {
                CarthagoClient.Tick();
                CarthagoClientEvent e;
                while (CarthagoClient.Poll(out e))
                    if (e.Kind == CarthagoClientEventKind.SessionStarted) token = CarthagoClient.Token;
                Thread.Sleep(5);
            }
            Check(token != null && token.StartsWith("v4.public."), "a session started and has a token");
            CarthagoClient.SetActivity(CarthagoActivity.InMatch);

            CarthagoAdmission wrong = server.Admit(token, "somebody-else");
            Check(wrong.Result == CarthagoNative.GsRejectWrongPlayer && wrong.Reason == "wrong_player", "another account's token is refused: " + wrong.Reason);
            CarthagoAdmission bad = server.Admit("not a token", player);
            Check(bad.Result == CarthagoNative.GsRejectMalformed, "a malformed token is refused: " + bad.Reason);
            CarthagoAdmission a = server.Admit(token, player);
            Check(a.Ok && a.SessionId.Length == 32 && a.ExpiresUnix > 1700000000, "the player is admitted: session " + a.SessionId + " trust " + a.TrustLevel);

            bool linkUp = false;
            for (int i = 0; i < 2000 && !linkUp; i++)
            {
                CarthagoServerEvent e;
                while (server.Poll(out e))
                    if (e.Kind == CarthagoNative.GsEventLinkUp) linkUp = true;
                Thread.Sleep(5);
            }
            Check(linkUp && server.LinkUp, "the kick channel is up");

            CarthagoMatch match = server.BeginMatch("unity-bindings-match", 64);
            Check(match != null, "BeginMatch");
            match.Player(0, a.SessionId, player, 1500);
            match.Bot(1, true);
            for (uint tick = 1; tick <= 128; tick++)
            {
                match.Tick(tick);
                match.Aim(0, tick, tick * 0.5f, 0f);
                match.Commands(0, 1);
            }
            match.Visibility(0, 1, 40, true);
            match.Crosshair(0, 1, 50);
            match.Shot(0, 51, 1, true, false, false, 14.5f, "rifle");
            Check(match.Flush() == CarthagoNative.GsOk, "Flush");
            Check(match.End() == CarthagoNative.GsOk, "End");

            // A refused or partly used batch would be reported here.
            bool refused = false;
            for (int i = 0; i < 200; i++)
            {
                CarthagoServerEvent e;
                while (server.Poll(out e))
                    if (e.Kind == CarthagoNative.GsEventBatchRefused || e.Kind == CarthagoNative.GsEventBatchWarning)
                    {
                        refused = true;
                        Console.WriteLine("     batch " + e.BatchSeq + ": " + e.Text);
                    }
                Thread.Sleep(5);
            }
            Check(!refused, "the gateway took the match's batches");
            server.Release(a.SessionId);
        }

        CarthagoNative.Status st;
        Check(CarthagoClient.TryGetStatus(out st) && st.state == CarthagoNative.StateActive && st.session_epoch == 1 && st.frames > 0, "the session is still active");
        CarthagoClient.Shutdown();
        Console.WriteLine(failures == 0 ? "BINDINGS PASS" : "BINDINGS FAIL (" + failures + ")");
        return failures == 0 ? 0 : 1;
    }
}
