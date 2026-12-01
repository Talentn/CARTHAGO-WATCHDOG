#pragma once

#include "CoreMinimal.h"
#include "Subsystems/GameInstanceSubsystem.h"
#include "Tickable.h"
#include "CarthagoClientSubsystem.generated.h"

DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FCarthagoTokenEvent, const FString&, Token);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FCarthagoReasonEvent, const FString&, Reason);
DECLARE_DYNAMIC_MULTICAST_DELEGATE(FCarthagoSimpleEvent);

/** The client SDK for a game client: started with the game instance, ticked every frame
 *  on the game thread, shut down with it. Not created on a dedicated server.
 *
 *  Everything is polled from Tick, so every delegate fires on the game thread. */
UCLASS()
class CARTHAGOWATCHDOG_API UCarthagoClientSubsystem : public UGameInstanceSubsystem, public FTickableGameObject
{
	GENERATED_BODY()

public:
	virtual bool ShouldCreateSubsystem(UObject* Outer) const override;
	virtual void Initialize(FSubsystemCollectionBase& Collection) override;
	virtual void Deinitialize() override;

	virtual void Tick(float DeltaTime) override;
	virtual TStatId GetStatId() const override { RETURN_QUICK_DECLARE_CYCLE_STAT(UCarthagoClientSubsystem, STATGROUP_Tickables); }
	virtual bool IsTickable() const override { return bStarted; }
	virtual bool IsTickableWhenPaused() const override { return true; }

	/** Call when the player is signed in. PlayerIdHash is a stable hash of the account id,
	 *  printable ASCII without spaces; the dedicated server must be given the same value. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	bool BeginSession(const FString& PlayerIdHash);

	/** Starts a session bound to a studio-issued single-use player ticket (cwt1.*).
	 *  Required by default unless the studio configured optional tickets. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	bool BeginSessionWithTicket(const FString& PlayerIdHash, const FString& PlayerTicket);

	/** Supplies a fresh single-use player ticket for the next automatic reconnect attempt
	 *  (pass an empty string to clear a pending ticket). */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	bool SetPlayerTicket(const FString& PlayerTicket);

	/** Hex id of this device's key (32 hex chars), empty until initialized. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	FString GetDeviceId() const;

	/** The current session token, empty when there is none. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	FString GetSessionToken() const;

	/** Tell the SDK what the game is doing, so it scans less during combat. */
	UFUNCTION(BlueprintCallable, Category = "Carthago")
	void SetInMatch(bool bInMatch);

	/** A session is established, or a lost one was replaced: send Token to the server. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoTokenEvent OnSessionToken;

	/** The gateway ended the session. Leave the match. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoReasonEvent OnKicked;

	/** The account or the device is banned; Reason is the reference to show. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoReasonEvent OnBanned;

	/** The session failed or is over for good; BeginSession may be called again. */
	UPROPERTY(BlueprintAssignable, Category = "Carthago")
	FCarthagoSimpleEvent OnSessionLost;

private:
	bool bStarted = false;
	uint32 LastState = 0;
	uint32 LastEpoch = 0;
};
