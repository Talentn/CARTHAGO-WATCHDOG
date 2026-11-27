# Carthago Watchdog for Unreal Engine

A runtime plugin with two game-instance subsystems: `UCarthagoClientSubsystem` in game
clients and `UCarthagoServerSubsystem` in dedicated servers. Both call the SDK through its C
ABI. The contract they implement is in `docs/integration.md`; read that first.

**Status.** This plugin has **not been compiled**: no Unreal Engine was available where it
was written. The C headers and the C++ wrapper it uses (`carthago_gameserver.hpp`) are
compiled and run by the native examples and `tools/carthago-sdk-check.sh`; the Unreal layer
on top of them (the module rules, the two subsystems, the settings class) is unbuilt and
untested. Expect to fix build errors, and treat it as a starting point until it has been
built and run against a gateway. It was written against the Unreal Engine 5 API.

## Install

1. Copy `CarthagoWatchdog/` into your project's `Plugins/` folder.
2. Put the SDK's headers and libraries into `Source/ThirdParty/Carthago/` as its `README.md`
   lists.
3. Enable the plugin and fill in **Project Settings > Plugins > Carthago Watchdog**: tenant,
   gateway base URL (`wss://host:port`), the gateway's identity key and TLS pins (from its
   `public-keys.json`).
4. Dedicated server: ship the gateway's `public-keys.json` at the configured path and set
   the `CARTHAGO_SERVER_KEY` environment variable. The server key is deliberately not a
   project setting: settings are packaged into clients.

The client library is linked on Win64 only (its scans are Windows code); the game-server
library on Win64 and Linux.

## Client

```cpp
auto* Carthago = GetGameInstance()->GetSubsystem<UCarthagoClientSubsystem>();
Carthago->OnSessionToken.AddDynamic(this, &UMyGameInstance::SendCarthagoToken); // first session and every restored one
Carthago->OnKicked.AddDynamic(this, &UMyGameInstance::OnCarthagoKicked);
Carthago->OnBanned.AddDynamic(this, &UMyGameInstance::OnCarthagoBanned);        // the reference to show
Carthago->BeginSession(AccountIdHash);   // when the player is signed in
Carthago->SetInMatch(true);
```

Send the token to the server in the login options of the travel URL
(`?CarthagoToken=...`), and through a reliable server RPC on the player controller when
`OnSessionToken` fires again during a match: a restored session has a new token and the
server must be given it.

The subsystem ticks the SDK every frame and polls it; every delegate fires on the game
thread.

## Dedicated server

```cpp
void AMyGameMode::PreLogin(const FString& Options, const FString& Address, const FUniqueNetIdRepl& UniqueId, FString& ErrorMessage)
{
    Super::PreLogin(Options, Address, UniqueId, ErrorMessage);
    if (!ErrorMessage.IsEmpty()) return;
    auto* Carthago = GetGameInstance()->GetSubsystem<UCarthagoServerSubsystem>();
    FString SessionId, Reason;
    int32 Trust = 0;
    // AccountIdHash: derived from UniqueId, which the engine's own login authenticated.
    // Never from the options string that carries the token.
    if (!Carthago->AdmitPlayer(UGameplayStatics::ParseOption(Options, TEXT("CarthagoToken")), AccountIdHash(UniqueId), SessionId, Trust, Reason))
    {
        ErrorMessage = FString::Printf(TEXT("Carthago: %s"), *Reason);
        return;
    }
    // Keep SessionId with the player: it names them in OnKick and in the telemetry.
}
```

- Bind `OnKick` and remove the player there; the plugin never disconnects anybody.
- Call `AdmitPlayer` again from the RPC that delivers a new token; it replaces the session
  watched for that account.
- Call `ReleasePlayer(SessionId)` from `Logout`.
- `BeginMatch` / `Match()` / `EndMatch` record what the server knows; the subsystem flushes
  once a second. `Match()` is the C++ wrapper: `Match().aim(Slot, Tick, Yaw, Pitch)` and so
  on, from the game thread.
- `FailClosedAfterMs` in the settings refuses new players while the gateway is unreachable
  (`Reason` is `gateway_unreachable`); 0 keeps admitting on the token.
