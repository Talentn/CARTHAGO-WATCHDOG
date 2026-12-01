// The client SDK as a component: put one on a GameObject in the first scene. It starts the
// SDK, ticks it every frame and raises the session's events on the main thread.
#if UNITY_5_3_OR_NEWER
using UnityEngine;
using UnityEngine.Events;

namespace Carthago
{
    [DisallowMultipleComponent]
    public sealed class CarthagoBehaviour : MonoBehaviour
    {
        [Header("Gateway")]
        public string tenantId = "demo";
        public string gatewayUrl = "wss://gateway.example:8750/v1/client";
        [Tooltip("The gateway's identity key: public-keys.json, server_identity.public_key")]
        public string serverIdentityKeyHex = "";
        [Tooltip("Pinned TLS keys of the gateway, comma-separated hex; required for wss://")]
        public string tlsPinsHex = "";
        [Tooltip("How many times the SDK restores a lost session by itself; 0 = never")]
        public uint reconnectMaxAttempts = 8;

        [Header("Events (main thread)")]
        [Tooltip("A session is established or was restored: send the token to the game server")]
        public UnityEvent<string> onSessionToken = new UnityEvent<string>();
        public UnityEvent<string> onKicked = new UnityEvent<string>();
        [Tooltip("The account or device is banned; the argument is the reference to show")]
        public UnityEvent<string> onBanned = new UnityEvent<string>();
        public UnityEvent onSessionLost = new UnityEvent();

        /// <summary>Every event, for code that wants more than the UnityEvents carry.</summary>
        public event System.Action<CarthagoClientEvent> SessionEvent;

        private void Awake()
        {
            DontDestroyOnLoad(gameObject);
            int r = CarthagoClient.Init(new CarthagoSettings
            {
                TenantId = tenantId,
                BuildId = Application.version,
                GatewayUrl = gatewayUrl,
                ServerIdentityKeyHex = serverIdentityKeyHex,
                TlsPinsHex = tlsPinsHex,
                ReconnectMaxAttempts = reconnectMaxAttempts,
            });
            if (r != CarthagoNative.Ok) Debug.LogError("Carthago: the SDK did not start (result " + r + ")");
        }

        /// <summary>Call when the player is signed in, with the stable hash of the account.</summary>
        public void BeginSession(string playerIdHash)
        {
            int r = CarthagoClient.BeginSession(playerIdHash);
            if (r != CarthagoNative.Ok) Debug.LogError("Carthago: no session was requested (result " + r + ")");
        }

        /// <summary>Call when the player is signed in, passing a studio-issued single-use
        /// player ticket (<see cref="CarthagoGameServer.IssueTicket"/>). Required by default.</summary>
        public void BeginSessionWithTicket(string playerIdHash, string playerTicket)
        {
            int r = CarthagoClient.BeginSessionWithTicket(playerIdHash, playerTicket);
            if (r != CarthagoNative.Ok) Debug.LogError("Carthago: no ticketed session was requested (result " + r + ")");
        }

        /// <summary>Supplies a fresh player ticket for the next automatic reconnect attempt
        /// (or clears a pending one when null or empty).</summary>
        public void SetPlayerTicket(string playerTicket)
        {
            int r = CarthagoClient.SetPlayerTicket(playerTicket);
            if (r != CarthagoNative.Ok) Debug.LogError("Carthago: player ticket was not set (result " + r + ")");
        }

        /// <summary>Hex id of this device's key (32 hex chars), or null until ready.</summary>
        public string DeviceId { get { return CarthagoClient.DeviceId; } }

        public void SetActivity(CarthagoActivity activity) { CarthagoClient.SetActivity(activity); }

        private void Update()
        {
            CarthagoClient.Tick();
            CarthagoClientEvent e;
            while (CarthagoClient.Poll(out e))
            {
                switch (e.Kind)
                {
                    case CarthagoClientEventKind.SessionStarted: onSessionToken.Invoke(CarthagoClient.Token); break;
                    case CarthagoClientEventKind.Kicked: onKicked.Invoke(e.Reason); break;
                    case CarthagoClientEventKind.Banned: onBanned.Invoke(e.Reason); break;
                    case CarthagoClientEventKind.Lost:
                    case CarthagoClientEventKind.Failed: onSessionLost.Invoke(); break;
                }
                if (SessionEvent != null) SessionEvent(e);
            }
        }

        private void OnApplicationQuit() { CarthagoClient.Shutdown(); }
    }
}
#endif
