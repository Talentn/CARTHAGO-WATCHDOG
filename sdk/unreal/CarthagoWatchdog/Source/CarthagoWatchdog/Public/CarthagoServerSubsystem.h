#pragma once

#include "CoreMinimal.h"
#include "Subsystems/GameInstanceSubsystem.h"
#include "Tickable.h"
#include "carthago_gameserver.hpp"
#include "CarthagoServerSubsystem.generated.h"

DECLARE_DYNAMIC_MULTICAST_DELEGATE_ThreeParams(FCarthagoKickEvent, const FString&, SessionId, const FString&, PlayerIdHash, const FString&, Reason);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_ThreeParams(FCarthagoTrustEvent, const FString&, SessionId, int32, TrustLevel, int64, AttestFlags);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FCarthagoSessionEvent, const FString&, SessionId);

UENUM(BlueprintType)
enum class ECarthagoDecoyInteractionKind : uint8
{
	AimTrack = 1,
	AimSnap = 2,
	Fire = 3,
};

/** The game-server SDK for a dedicated server: created only there. It admits players on
 *  their session tokens, reports what the gateway decides, and records match telemetry.
 *  It makes no enforcement decision: bind OnKick and remove the player there. */
UCLASS()
class CARTHAGOWATCHDOG_API UCarthagoServerSubsystem : public UGameInstanceSubsystem, public FTickableGameObject
{
	GENERATED_BODY()

public:
	virtual bool ShouldCreateSubsystem(UObject* Outer) const override;
	virtual void Initialize(FSubsystemCollectionBase& Collection) override;
	virtual void Deinitialize() override;

	virtual void Tick(float DeltaTime) override;
	virtual TStatId GetStatId() const override { RETURN_QUICK_DECLARE_CYCLE_STAT(UCarthagoServerSubsystem, STATGROUP_Tickables); }
	virtual bool IsTickable() const override { return static_cast<bool>(Server); }

	/** Call from AGameModeBase::PreLogin with the token the client sent and the account the
	 *  connection authenticated as. False: refuse the login with OutReason
	 *  ("wrong_player", "expired", "gateway_unreachable", ...). True: OutSessionId names
	 *  the player in every later event. Call it again when the client sends a new token
	 *  after its session was restored. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	bool AdmitPlayer(const FString& Token, const FString& PlayerIdHash, FString& OutSessionId, int32& OutTrustLevel, FString& OutReason);

	/** Call from AGameModeBase::Logout. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	void ReleasePlayer(const FString& SessionId);

	/** Starts recording a match; ends the one in progress. False without an ingest URL. */
	bool BeginMatch(const FString& MatchId, uint32 TickRate);
	void EndMatch();
	/** Reports an authoritative server-observed interaction between a player slot and an
	 *  invisible phantom decoy entity placed outside legitimate visibility. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	bool ReportDecoyInteraction(int32 Slot, int32 DecoyId, int32 Tick, ECarthagoDecoyInteractionKind Kind, float AimErrorDeg, float DistanceM);
	/** The match in progress, for the game's own per-tick calls (aim, shots, visibility).
	 *  Check it with `if (Match())` first. Game thread only. */
	carthago::Match& Match() { return CurrentMatch; }

	/** The gateway ended a session: remove the player. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoKickEvent OnKick;

	/** A session's trust changed: apply the queue's rule. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoTrustEvent OnTrustChanged;

	/** The gateway does not know a session this server admitted: ask that client for its
	 *  current token and admit again, or remove the player. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoSessionEvent OnSessionUnknown;

private:
	carthago::GameServer Server;
	carthago::Match CurrentMatch;
	float SinceFlush = 0.f;
};
