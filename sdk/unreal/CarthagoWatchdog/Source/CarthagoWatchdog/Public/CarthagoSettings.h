#pragma once

#include "CoreMinimal.h"
#include "Engine/DeveloperSettings.h"
#include "CarthagoSettings.generated.h"

/** Project Settings > Plugins > Carthago Watchdog. Stored in DefaultGame.ini.
 *  The server API key is not a setting: it must never be in a client build. The server
 *  subsystem reads it from the CARTHAGO_SERVER_KEY environment variable. */
UCLASS(Config = Game, DefaultConfig, meta = (DisplayName = "Carthago Watchdog"))
class CARTHAGOWATCHDOG_API UCarthagoSettings : public UDeveloperSettings
{
	GENERATED_BODY()

public:
	UPROPERTY(Config, EditAnywhere, Category = "Gateway")
	FString TenantId = TEXT("demo");

	/** wss://host:port, without a path. */
	UPROPERTY(Config, EditAnywhere, Category = "Gateway")
	FString GatewayBaseUrl = TEXT("wss://gateway.example:8750");

	/** The gateway's identity key: public-keys.json, server_identity.public_key. */
	UPROPERTY(Config, EditAnywhere, Category = "Gateway")
	FString ServerIdentityKeyHex;

	/** Pinned TLS keys of the gateway, comma-separated hex. Required for wss://. */
	UPROPERTY(Config, EditAnywhere, Category = "Gateway")
	FString TlsPinsHex;

	/** How many times the client SDK restores a lost session by itself. 0 = never. */
	UPROPERTY(Config, EditAnywhere, Category = "Client")
	int32 ReconnectMaxAttempts = 8;

	/** Dedicated server: path of the gateway's public-keys.json, relative to the project
	 *  directory unless absolute. */
	UPROPERTY(Config, EditAnywhere, Category = "Server")
	FString PublicKeysFile = TEXT("Config/carthago-public-keys.json");

	/** Dedicated server: refuse tokens below this trust level. */
	UPROPERTY(Config, EditAnywhere, Category = "Server")
	int32 MinTrust = 0;

	/** Dedicated server: 0 admits on the token alone while the gateway is unreachable;
	 *  otherwise new players are refused once it has been unreachable this long. */
	UPROPERTY(Config, EditAnywhere, Category = "Server")
	int32 FailClosedAfterMs = 0;
};
