#include "CarthagoServerSubsystem.h"

#include "CarthagoSettings.h"
#include "HAL/PlatformMisc.h"
#include "Misc/FileHelper.h"
#include "Misc/Paths.h"

DEFINE_LOG_CATEGORY_STATIC(LogCarthagoServer, Log, All);

bool UCarthagoServerSubsystem::ShouldCreateSubsystem(UObject* Outer) const
{
	return IsRunningDedicatedServer();
}

void UCarthagoServerSubsystem::Initialize(FSubsystemCollectionBase& Collection)
{
	Super::Initialize(Collection);
	const UCarthagoSettings* Settings = GetDefault<UCarthagoSettings>();

	FString KeysPath = Settings->PublicKeysFile;
	if (FPaths::IsRelative(KeysPath))
	{
		KeysPath = FPaths::Combine(FPaths::ProjectDir(), KeysPath);
	}
	FString KeysJson;
	if (!FFileHelper::LoadFileToString(KeysJson, *KeysPath))
	{
		UE_LOG(LogCarthagoServer, Error, TEXT("cannot read the gateway's public keys: %s"), *KeysPath);
		return;
	}
	// The server API key comes from the environment, never from a config file a client
	// build could carry.
	const FString ServerKey = FPlatformMisc::GetEnvironmentVariable(TEXT("CARTHAGO_SERVER_KEY"));
	if (ServerKey.IsEmpty())
	{
		UE_LOG(LogCarthagoServer, Error, TEXT("CARTHAGO_SERVER_KEY is not set"));
		return;
	}

	const FTCHARToUTF8 Tenant(*Settings->TenantId);
	const FTCHARToUTF8 Keys(*KeysJson);
	const FTCHARToUTF8 Gateway(*(Settings->GatewayBaseUrl + TEXT("/v1/gs")));
	const FTCHARToUTF8 Ingest(*(Settings->GatewayBaseUrl + TEXT("/v1/ingest")));
	const FTCHARToUTF8 Key(*ServerKey);
	const FTCHARToUTF8 Pins(*Settings->TlsPinsHex);

	CarthagoGsConfig Config = carthago::GameServer::config();
	Config.tenant = Tenant.Get();
	Config.public_keys_json = Keys.Get();
	Config.gateway_url = Gateway.Get();
	Config.ingest_url = Ingest.Get();
	Config.server_key = Key.Get();
	Config.tls_pins = Settings->TlsPinsHex.IsEmpty() ? nullptr : Pins.Get();
	Config.min_trust = static_cast<uint32>(FMath::Max(0, Settings->MinTrust));
	Config.fail_closed_after_ms = static_cast<uint32>(FMath::Max(0, Settings->FailClosedAfterMs));
	const CarthagoGsResult Result = Server.open(Config);
	if (Result != CARTHAGO_GS_OK)
	{
		UE_LOG(LogCarthagoServer, Error, TEXT("the game-server SDK did not start: %s"), UTF8_TO_TCHAR(carthago_gs_result_name(Result)));
	}
}

void UCarthagoServerSubsystem::Deinitialize()
{
	CurrentMatch.end();
	Server.close();
	Super::Deinitialize();
}

bool UCarthagoServerSubsystem::AdmitPlayer(const FString& Token, const FString& PlayerIdHash, FString& OutSessionId, int32& OutTrustLevel, FString& OutReason)
{
	OutSessionId.Reset();
	OutTrustLevel = 0;
	if (!Server)
	{
		// The SDK did not start (see the log): this server cannot verify anybody.
		OutReason = TEXT("not_configured");
		return false;
	}
	const carthago::Admission Admission = Server.admit(TCHAR_TO_UTF8(*Token), TCHAR_TO_UTF8(*PlayerIdHash));
	OutReason = UTF8_TO_TCHAR(Admission.reason());
	if (!Admission.ok())
	{
		return false;
	}
	OutSessionId = UTF8_TO_TCHAR(Admission.player.session_id);
	OutTrustLevel = static_cast<int32>(Admission.player.trust_level);
	return true;
}

void UCarthagoServerSubsystem::ReleasePlayer(const FString& SessionId)
{
	if (Server)
	{
		Server.release(TCHAR_TO_UTF8(*SessionId));
	}
}

bool UCarthagoServerSubsystem::BeginMatch(const FString& MatchId, uint32 TickRate)
{
	if (!Server)
	{
		return false;
	}
	CurrentMatch = Server.begin_match(TCHAR_TO_UTF8(*MatchId), TickRate);
	SinceFlush = 0.f;
	return static_cast<bool>(CurrentMatch);
}

void UCarthagoServerSubsystem::EndMatch()
{
	CurrentMatch.end();
}

bool UCarthagoServerSubsystem::ReportDecoyInteraction(int32 Slot, int32 DecoyId, int32 Tick, ECarthagoDecoyInteractionKind Kind, float AimErrorDeg, float DistanceM)
{
	if (!CurrentMatch || Slot < 0 || DecoyId <= 0 || Tick < 0)
	{
		return false;
	}
	return CurrentMatch.decoy_interaction(
		static_cast<uint32>(Slot),
		static_cast<uint32>(DecoyId),
		static_cast<uint32>(Tick),
		static_cast<uint32>(Kind),
		AimErrorDeg,
		DistanceM) == CARTHAGO_GS_OK;
}

void UCarthagoServerSubsystem::Tick(float DeltaTime)
{
	CarthagoGsEvent Event;
	while (Server.poll(Event))
	{
		const FString SessionId = UTF8_TO_TCHAR(Event.session_id);
		switch (Event.kind)
		{
		case CARTHAGO_GS_EVENT_KICK:
			OnKick.Broadcast(SessionId, UTF8_TO_TCHAR(Event.player_hash), UTF8_TO_TCHAR(Event.text));
			break;
		case CARTHAGO_GS_EVENT_TRUST:
			OnTrustChanged.Broadcast(SessionId, static_cast<int32>(Event.trust_level), static_cast<int64>(Event.attest_flags));
			break;
		case CARTHAGO_GS_EVENT_SESSION_UNKNOWN:
			OnSessionUnknown.Broadcast(SessionId);
			break;
		case CARTHAGO_GS_EVENT_LINK_UP:
			UE_LOG(LogCarthagoServer, Log, TEXT("the channel to the gateway is up"));
			break;
		case CARTHAGO_GS_EVENT_LINK_DOWN:
			UE_LOG(LogCarthagoServer, Warning, TEXT("the channel to the gateway is down: %s"), UTF8_TO_TCHAR(Event.text));
			break;
		case CARTHAGO_GS_EVENT_BATCH_REFUSED:
		case CARTHAGO_GS_EVENT_BATCH_WARNING:
			UE_LOG(LogCarthagoServer, Warning, TEXT("telemetry batch %llu of %s: %s"), Event.batch_seq, *SessionId, UTF8_TO_TCHAR(Event.text));
			break;
		default:
			break;
		}
	}
	if (CurrentMatch)
	{
		SinceFlush += DeltaTime;
		if (SinceFlush >= 1.f)
		{
			SinceFlush = 0.f;
			CurrentMatch.flush();
		}
	}
}
