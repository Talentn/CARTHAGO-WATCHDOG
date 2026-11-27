# Carthago Watchdog for Unity

C# bindings for the two native libraries, and a component for the client. The contract they
implement is in `docs/integration.md`; read that first.

**Status.** The bindings (`CarthagoNative`, `CarthagoClient`, `CarthagoGameServer`) were run
under Mono on Linux against a real gateway: a client session, an admission bound to the
account, a match's telemetry (`tools/carthago-sdk-check.sh`). They have **not** been run in
the Unity editor or in an IL2CPP build. `CarthagoBehaviour` was type-checked against
stand-ins for the `UnityEngine` names it uses and has never run. Treat the package as
untested in Unity until you have run it there.

## Install

1. Copy this folder into your project's `Packages/` folder (an embedded package). Unity
   then writes the `.meta` files; the repository has none.
2. Build the native libraries (`client/`, on the platform they are for) and put them in the
   project:

   | Library | Build | Put it in | Platforms |
   | --- | --- | --- | --- |
   | `carthago_sentinel.dll` | `cargo build --release -p carthago-sentinel` on Windows | `Assets/Plugins/x86_64/` | Windows 64-bit player and editor |
   | `carthago_gameserver.dll` / `libcarthago_gameserver.so` | `cargo build --release -p carthago-gameserver` | `Assets/Plugins/x86_64/` | dedicated server builds only |

   In the import settings, limit `carthago_gameserver` to your server build so it is not in
   a client. The client library is Windows only: its scans are Windows code.

The package targets Unity 2021.3 or later and uses nothing newer than C# 7.

## Client

Add `CarthagoBehaviour` to a GameObject in the first scene and fill in the gateway URL, the
gateway's identity key and its TLS pins (from the gateway's `public-keys.json`). Then:

```csharp
var carthago = FindObjectOfType<CarthagoBehaviour>();
carthago.onSessionToken.AddListener(token => myNetwork.SendCarthagoToken(token));
carthago.onKicked.AddListener(reason => LeaveMatch("Disconnected: " + reason));
carthago.onBanned.AddListener(reference => ShowBannedScreen(reference));
carthago.BeginSession(accountIdHash);          // when the player is signed in
carthago.SetActivity(CarthagoActivity.InMatch); // and Menu, Loading as the game changes
```

`onSessionToken` fires for the first session and again whenever the SDK restored a lost
one: the token is new each time and the server must get it.

All events are raised from `Update`, on the main thread. The component polls; the only
native callback stores the reason of a kick and touches nothing of Unity. Without the
component, call `CarthagoClient` yourself: `Init`, `BeginSession`, `Tick` and `Poll` every
frame, `Shutdown` on quit.

## Dedicated server

```csharp
int result;
var server = CarthagoGameServer.Open(new CarthagoGameServerSettings {
    Tenant = "your-studio",
    PublicKeysJson = File.ReadAllText("public-keys.json"),
    GatewayUrl = "wss://gateway.example:8750/v1/gs",
    IngestUrl = "wss://gateway.example:8750/v1/ingest",
    ServerKey = Environment.GetEnvironmentVariable("CARTHAGO_SERVER_KEY"), // never in a client build
    TlsPins = gatewayTlsPins,
    FailClosedAfterMs = 0, // or a grace period: refuse new players while the gateway is away
}, out result);

// When a client sends its token (at connect, and again after its session was restored):
CarthagoAdmission a = server.Admit(token, accountIdHashOfThisConnection);
if (!a.Ok) { Refuse(connection, a.Reason); return; }
sessionOf[connection] = a.SessionId;

// Every server frame:
CarthagoServerEvent e;
while (server.Poll(out e)) {
    if (e.Kind == CarthagoNative.GsEventKick) Disconnect(PlayerOf(e.SessionId), e.Text);
    // GsEventTrust, GsEventSessionUnknown, GsEventLinkDown: see docs/integration.md
}

// Telemetry: what the server itself knows.
CarthagoMatch match = server.BeginMatch(matchId, tickRate);
match.Player(slot, a.SessionId, accountIdHash, mmr);
match.Tick(tick); match.Aim(slot, tick, yaw, pitch); match.Commands(slot, 1);
match.Flush();   // about once a second
match.End();
```

`accountIdHashOfThisConnection` must come from your own login for that connection, not from
the message that carries the token.

## Files

| File | What |
| --- | --- |
| `Runtime/CarthagoNative.cs` | the C ABI: constants, struct layouts, functions |
| `Runtime/CarthagoClient.cs` | the client SDK, polled; no `UnityEngine` |
| `Runtime/CarthagoGameServer.cs` | the game-server SDK; no `UnityEngine` |
| `Runtime/CarthagoBehaviour.cs` | the client as a component |
| `../tests/BindingsTest.cs` | the test run under Mono |
| `../tests/UnityStubs.cs` | stand-ins used only to type-check the component |
