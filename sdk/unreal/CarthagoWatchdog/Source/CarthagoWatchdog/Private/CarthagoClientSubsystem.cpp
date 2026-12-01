#include "CarthagoClientSubsystem.h"

#include "CarthagoSettings.h"
#include "Misc/App.h"

#if WITH_CARTHAGO_CLIENT
#include "carthago_sentinel.h"
#endif

DEFINE_LOG_CATEGORY_STATIC(LogCarthago, Log, All);

#if WITH_CARTHAGO_CLIENT
namespace
{
	// The one callback: it runs on the SDK's thread and only stores the reason of a kick.
	// Tick reports the kick on the game thread.
	FCriticalSection GKickReasonLock;
	FString GKickReason;

	void OnCarthagoKick(const char* Reason, void*)
	{
		FScopeLock Lock(&GKickReasonLock);
		GKickReason = UTF8_TO_TCHAR(Reason);
	}
}
#endif

bool UCarthagoClientSubsystem::ShouldCreateSubsystem(UObject* Outer) const
{
	return WITH_CARTHAGO_CLIENT && !IsRunningDedicatedServer();
}

void UCarthagoClientSubsystem::Initialize(FSubsystemCollectionBase& Collection)
{
	Super::Initialize(Collection);
#if WITH_CARTHAGO_CLIENT
	const UCarthagoSettings* Settings = GetDefault<UCarthagoSettings>();
	if (carthago_abi_version() != CARTHAGO_ABI_VERSION)
	{
		UE_LOG(LogCarthago, Error, TEXT("carthago_sentinel implements ABI %u, the plugin was built for %u"), carthago_abi_version(), CARTHAGO_ABI_VERSION);
		return;
	}
	const FTCHARToUTF8 Tenant(*Settings->TenantId);
	const FTCHARToUTF8 Build(FApp::GetBuildVersion());
	const FTCHARToUTF8 Url(*(Settings->GatewayBaseUrl + TEXT("/v1/client")));
	const FTCHARToUTF8 Key(*Settings->ServerIdentityKeyHex);
	const FTCHARToUTF8 Pins(*Settings->TlsPinsHex);

	CarthagoConfig Config = {};
	Config.abi_version = CARTHAGO_ABI_VERSION;
	Config.struct_size = sizeof(Config);
	Config.tenant_id = Tenant.Get();
	Config.build_id = Build.Get();
	Config.gateway_url = Url.Get();
	Config.server_identity_key_hex = Key.Get();
	Config.tls_pins_hex = Settings->TlsPinsHex.IsEmpty() ? nullptr : Pins.Get();
	Config.reconnect_max_attempts = static_cast<uint32>(FMath::Max(0, Settings->ReconnectMaxAttempts));
	const CarthagoResult Result = carthago_init(&Config);
	if (Result != CARTHAGO_OK)
	{
		UE_LOG(LogCarthago, Error, TEXT("carthago_init failed: %d"), Result);
		return;
	}
	carthago_set_kick_callback(OnCarthagoKick, nullptr);
	bStarted = true;
	LastState = CARTHAGO_STATE_IDLE;
	LastEpoch = 0;
#endif
}

void UCarthagoClientSubsystem::Deinitialize()
{
#if WITH_CARTHAGO_CLIENT
	if (bStarted)
	{
		bStarted = false;
		carthago_shutdown();
	}
#endif
	Super::Deinitialize();
}

bool UCarthagoClientSubsystem::BeginSession(const FString& PlayerIdHash)
{
#if WITH_CARTHAGO_CLIENT
	// No callback: Tick polls the status, so nothing runs off the game thread.
	return bStarted && carthago_begin_session(TCHAR_TO_UTF8(*PlayerIdHash), nullptr, nullptr) == CARTHAGO_OK;
#else
	return false;
#endif
}

bool UCarthagoClientSubsystem::BeginSessionWithTicket(const FString& PlayerIdHash, const FString& PlayerTicket)
{
#if WITH_CARTHAGO_CLIENT
	const FTCHARToUTF8 PlayerUtf8(*PlayerIdHash);
	const FTCHARToUTF8 TicketUtf8(*PlayerTicket);
	return bStarted && carthago_begin_session_with_ticket(PlayerUtf8.Get(), TicketUtf8.Get(), nullptr, nullptr) == CARTHAGO_OK;
#else
	return false;
#endif
}

bool UCarthagoClientSubsystem::SetPlayerTicket(const FString& PlayerTicket)
{
#if WITH_CARTHAGO_CLIENT
	const FTCHARToUTF8 TicketUtf8(*PlayerTicket);
	return bStarted && carthago_set_player_ticket(PlayerTicket.IsEmpty() ? nullptr : TicketUtf8.Get()) == CARTHAGO_OK;
#else
	return false;
#endif
}

FString UCarthagoClientSubsystem::GetDeviceId() const
{
#if WITH_CARTHAGO_CLIENT
	char Buffer[64] = {};
	size_t Len = sizeof(Buffer);
	if (bStarted && carthago_get_device_id(Buffer, &Len) == CARTHAGO_OK)
	{
		return FString(UTF8_TO_TCHAR(Buffer));
	}
#endif
	return FString();
}

FString UCarthagoClientSubsystem::GetSessionToken() const
{
#if WITH_CARTHAGO_CLIENT
	TArray<char> Buffer;
	Buffer.SetNumUninitialized(2048);
	size_t Len = Buffer.Num();
	CarthagoResult Result = carthago_get_session_token(Buffer.GetData(), &Len);
	if (Result == CARTHAGO_ERR_BUFFER_TOO_SMALL)
	{
		Buffer.SetNumUninitialized(static_cast<int32>(Len));
		Len = Buffer.Num();
		Result = carthago_get_session_token(Buffer.GetData(), &Len);
	}
	if (bStarted && Result == CARTHAGO_OK)
	{
		return FString(UTF8_TO_TCHAR(Buffer.GetData()));
	}
#endif
	return FString();
}

void UCarthagoClientSubsystem::SetInMatch(bool bInMatch)
{
#if WITH_CARTHAGO_CLIENT
	if (bStarted)
	{
		carthago_set_activity(bInMatch ? CARTHAGO_IN_MATCH : CARTHAGO_MENU);
	}
#endif
}

void UCarthagoClientSubsystem::Tick(float DeltaTime)
{
#if WITH_CARTHAGO_CLIENT
	carthago_tick();

	CarthagoStatus Status = {};
	Status.struct_size = sizeof(Status);
	if (carthago_get_status(&Status) != CARTHAGO_OK)
	{
		return;
	}
	if (Status.session_epoch != LastEpoch)
	{
		// The first session, or one that replaced a lost one: its token is new.
		LastEpoch = Status.session_epoch;
		LastState = Status.state;
		OnSessionToken.Broadcast(GetSessionToken());
		return;
	}
	if (Status.state == LastState)
	{
		return;
	}
	const uint32 Before = LastState;
	LastState = Status.state;
	switch (Status.state)
	{
	case CARTHAGO_STATE_KICKED:
	{
		FString Reason;
		{
			FScopeLock Lock(&GKickReasonLock);
			Reason = GKickReason;
		}
		OnKicked.Broadcast(Reason);
		break;
	}
	case CARTHAGO_STATE_BANNED:
	{
		char Reference[64] = {};
		size_t Len = sizeof(Reference);
		carthago_get_ban(Reference, &Len, nullptr, nullptr);
		OnBanned.Broadcast(FString(UTF8_TO_TCHAR(Reference)));
		break;
	}
	case CARTHAGO_STATE_FAILED:
		OnSessionLost.Broadcast();
		break;
	case CARTHAGO_STATE_DISCONNECTED:
		if (Before == CARTHAGO_STATE_ACTIVE || Before == CARTHAGO_STATE_RECONNECTING)
		{
			OnSessionLost.Broadcast();
		}
		break;
	default:
		break;
	}
#endif
}
