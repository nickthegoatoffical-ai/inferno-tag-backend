import os
import json as _json
import base64
import time
import random
import requests
from datetime import datetime, timezone

from flask import Flask, jsonify, request

# Flask entrypoint must be defined at module scope for Vercel.
app = Flask(__name__)
application = app
handler = app


# ============================================================
# CONFIG
# ============================================================

class GameInfo:
    def __init__(self):
        # Deployment-specific settings are read from environment variables.
        self.TitleId = os.getenv("PLAYFAB_TITLE_ID", "1D1EA6")
        self.SecretKey = os.getenv("PLAYFAB_SECRET_KEY", "")
        self.ApiKey = os.getenv("META_API_KEY") or os.getenv("META_ACCESS_TOKEN") or ""
        self.DiscordWebhookUrl = os.getenv("DISCORD_WEBHOOK_URL", "")
        self.WebsiteUrl = os.getenv("WEBSITE_URL", "")
        self.GameName = os.getenv("GAME_NAME", "Inferno Tag")
        self.PhotonRealtimeAppId = os.getenv("PHOTON_REALTIME_APP_ID", "")
        self.PhotonVoiceAppId = os.getenv("PHOTON_VOICE_APP_ID", "")
        self.AdbBanHours = int(os.getenv("ADB_BAN_HOURS", "4"))
        self.AdbBanReason = os.getenv("ADB_BAN_REASON", "ADB USE DETECTED")
        self.AdbBanMessage = os.getenv(
            "ADB_BAN_MESSAGE", "U ARE BANNED UNTILL IT EXPIRES CUH"
        )

    def get_auth_headers(self):
        return {
            "Content-Type": "application/json",
            "X-SecretKey": self.SecretKey
        }


settings = GameInfo()


# Explicit Vercel Python entrypoint aliases.
application = app
handler = app


# ============================================================
# HELPERS
# ============================================================

def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For")

    if forwarded:
        return forwarded.split(",")[0].strip()

    return request.headers.get(
        "X-Real-IP",
        request.remote_addr or "Unknown"
    )


def get_json():
    data = request.get_json(silent=True)

    if isinstance(data, dict):
        return data

    return {}


def playfab_url(endpoint):
    return (
        f"https://{settings.TitleId}"
        f".playfabapi.com/{endpoint}"
    )


# ============================================================
# ANTI MOD: unknown native libraries (.so) inside the APK
# ============================================================

# Libraries that are allowed to exist in the game. Anything else = modded APK.
ALLOWED_LIBS = {
    "libwebrtc-audio.so",
    "libvrapi.so",
    "libunity.so",
    "libovrplugin.so",
    "libovrplatformloader.so",
    "linovrlipsync.so",
    "libovrlipsync.so",
    "libopus_egpv.so",
    "libopenxr_loader.so",
    "liboculusxrplugin.so",
    "libnative-lib.so",
    "libmain.so",
    "libinteractionsdk.so",
    "libil2cpp.so",
    "libcrashpad_handler.so",
    "libbacktrace-native.so",
    "libaudiopluginoculusspatializer.so",
}

# Extra allowed libs without editing code: Vercel variable EXTRA_ALLOWED_LIBS
# = comma separated names, e.g. "libfoo.so,libbar.so"
for _lib in os.getenv("EXTRA_ALLOWED_LIBS", "").split(","):
    if _lib.strip():
        ALLOWED_LIBS.add(_lib.strip().lower())

# "1" = a player whose game sends NO library list is blocked (no ban).
# Keep "0" until your game sends the list, otherwise everyone is blocked.
LIBS_REQUIRED = os.getenv("LIBS_REQUIRED", "0") == "1"

LIB_BAN_REASON = (
    "you have been banned by the anti mod:"
    "Modified game files detected. Please reinstall the official game!"
)


def get_reported_libs(data):
    """Returns the list of .so file names the game reported, or None if the
    game did not send a list at all."""
    raw = None

    for key in ("NativeLibs", "Libs", "InstalledLibs", "ApkLibs"):
        if key in data:
            raw = data.get(key)
            break

    if raw is None:
        return None

    if isinstance(raw, str):
        raw = raw.replace(";", ",").replace("|", ",").split(",")

    libs = []

    for item in raw if isinstance(raw, (list, tuple)) else []:
        name = str(item).strip().replace("\\", "/").split("/")[-1]

        if name.lower().endswith(".so"):
            libs.append(name)

    return libs


def find_unknown_libs(libs):
    return sorted(
        {name for name in libs if name.lower() not in ALLOWED_LIBS}
    )


LIB_BAN_HOURS = 600


def ban_playfab(playfab_id, reason, hours=None):
    ban = {
        "PlayFabId": playfab_id,
        "Reason": reason
    }

    if hours:
        ban["DurationInHours"] = hours

    try:
        requests.post(
            playfab_url("Server/BanUsers"),
            json={
                "Bans": [ban]
            },
            headers=settings.get_auth_headers(),
            timeout=15
        )
    except requests.RequestException as error:
        print("Ban error:", error)


# ============================================================
# DEVICE INTEGRITY CHECK (Meta platform integrity)
# ============================================================

# Strict-by-default Meta attestation. These can be explicitly relaxed only
# through Vercel environment variables when testing a development build.
INTEGRITY_REQUIRED = os.getenv("INTEGRITY_REQUIRED", "1") == "1"
INTEGRITY_REQUIRE_APP = os.getenv("INTEGRITY_REQUIRE_APP", "1") == "1"
META_EXPECTED_PACKAGE_ID = os.getenv(
    "META_EXPECTED_PACKAGE_ID", "com.Inferno.Inferno-Tag"
).strip()


def check_integrity(token):
    """Verify Meta's signed attestation response and enforce app/device claims."""
    if not token:
        return (False, "No Meta integrity token sent", "Unknown (no token)")

    if not settings.ApiKey:
        return (False, "Meta API credential is not configured", "Unknown")

    try:
        res = requests.get(
            "https://graph.oculus.com/platform_integrity/verify",
            params={"token": token, "access_token": settings.ApiKey},
            timeout=10
        )
        res.raise_for_status()
        payload = res.json()
        item = (payload.get("data") or [{}])[0]
    except Exception as error:
        print("Integrity verify error:", error)
        return (False, "Could not verify integrity token", "Unknown")

    if item.get("message") != "success":
        return (False, "Invalid integrity token", "Unknown (invalid token)")

    try:
        claims = item.get("claims", "")
        if not isinstance(claims, str) or not claims:
            raise ValueError("Missing claims")
        claims += "=" * (-len(claims) % 4)
        info = _json.loads(base64.b64decode(claims, validate=True).decode("utf-8"))
    except Exception:
        return (False, "Unreadable integrity claims", "Unknown")

    request_details = info.get("request_details") or {}
    now = time.time()
    exp = request_details.get("exp")
    issued = request_details.get("timestamp") or request_details.get("iat")

    # Missing or malformed time claims fail closed; tokens must be fresh.
    try:
        if exp is None or int(exp) <= now:
            return (False, "Integrity token expired or missing expiry", "Unknown")
        if issued is None or abs(now - int(issued)) > 86400:
            return (False, "Integrity token is too old or missing timestamp", "Unknown")
    except (TypeError, ValueError, OverflowError):
        return (False, "Invalid integrity token timestamps", "Unknown")

    device_state = info.get("device_state") or {}
    device = device_state.get("device_integrity_state")
    if device != "Advanced":
        return (
            False,
            "Device integrity: " + str(device) + " (device did not meet Advanced integrity)",
            "Yes (" + str(device) + ")"
        )

    app_state = info.get("app_state") or {}
    app_integrity = app_state.get("app_integrity_state")
    if INTEGRITY_REQUIRE_APP and app_integrity != "StoreRecognized":
        return (False, "App integrity: " + str(app_integrity), "No")

    reported_package = (
        app_state.get("package_id")
        or app_state.get("package_name")
        or request_details.get("package_id")
        or info.get("package_id")
    )
    if not META_EXPECTED_PACKAGE_ID:
        return (False, "Expected application ID is not configured", "No")
    if reported_package != META_EXPECTED_PACKAGE_ID:
        return (
            False,
            "Application ID mismatch: " + str(reported_package),
            "No"
        )

    return (True, "ok", "No")


# ============================================================
# ANTI ROOT APP
# ============================================================

# Comma-separated package names are configurable through ROOT_PACKAGES.
ROOT_PACKAGES = tuple(
    package.strip().lower()
    for package in os.getenv(
        "ROOT_PACKAGES",
        "com.lumi.singularity,com.sukisu.nova"
    ).split(",")
    if package.strip()
)

ROOT_BAN_REASON = "Blocked app detected. Uninstall it to continue playing."


def find_root_app(data):
    """Looks at the app list the game sends and returns the banned
    package name if one is present, otherwise None."""
    found = []

    for key in (
        "InstalledApps",
        "InstalledPackages",
        "Packages",
        "RootApps",
        "RootApp"
    ):
        value = data.get(key)

        if isinstance(value, (list, tuple)):
            found.extend(str(v) for v in value)
        elif value:
            found.extend(str(value).replace(";", ",").split(","))

    for item in found:
        item = item.strip().lower()

        for package in ROOT_PACKAGES:
            if package in item:
                return package

    return None


# ============================================================
# HOME PAGE
# ============================================================

@app.route("/", methods=["GET", "POST"])
def home():
    return """
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="application-name" content="Inferno Tag">
    <meta property="og:title" content="Inferno Tag">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>Inferno Tag</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;

            display: flex;
            align-items: center;
            justify-content: center;

            background: #0b0b0b;
            color: white;

            font-family:
                Arial,
                Helvetica,
                sans-serif;

            text-align: center;
        }

        .container {
            padding: 50px;

            background: #121212;

            border: 1px solid #292929;
            border-radius: 20px;

            box-shadow:
                0 0 40px
                rgba(0, 255, 100, 0.08);
        }

        h1 {
            margin: 0 0 18px;

            color: #00ff66;

            font-size: 42px;
            font-weight: 700;
        }

        p {
            margin: 8px 0;

            color: #aaa;

            font-size: 18px;
        }

        .author {
            color: #00c8ff;

            font-weight: bold;
        }

        .online {
            color: #00ff66;

            font-weight: bold;
        }
    </style>
</head>

<body>

    <div class="container">

        <h1>
            BACKEND IS RUNNING
        </h1>

        <p class="online">
            ● ONLINE
        </p>

        <p class="author">
            MADE BY UNBORN 
        </p>

    </div>

</body>
</html>
"""


# ============================================================
# STATUS
# ============================================================

@app.route("/api/status", methods=["GET"])
def status():
    return jsonify({
        "status": "BACKEND IS RUNNING",
        "online": True,
        "author": "UNBORN",
        "titleId": settings.TitleId,
        "website": settings.WebsiteUrl
    }), 200


# ============================================================
# META / OCULUS
# ============================================================

def GetOrgScopedId(oculus_id):
    if not settings.ApiKey:
        return None

    if not oculus_id:
        return None

    try:
        response = requests.get(
            f"https://graph.oculus.com/{oculus_id}",
            params={
                "access_token": settings.ApiKey,
                "fields": "org_scoped_id"
            },
            headers={
                "Content-Type": "application/json"
            },
            timeout=10
        )

        if response.status_code == 200:
            return response.json().get(
                "org_scoped_id"
            )

    except requests.RequestException as error:
        print(
            "GetOrgScopedId error:",
            error
        )

    return None


def GetMetaAlias(oculus_id):
    if not settings.ApiKey:
        return None

    if not oculus_id:
        return None

    try:
        response = requests.get(
            f"https://graph.oculus.com/{oculus_id}",
            params={
                "access_token": settings.ApiKey,
                "fields": "alias"
            },
            headers={
                "Content-Type": "application/json"
            },
            timeout=10
        )

        if response.status_code == 200:
            return response.json().get(
                "alias"
            )

    except requests.RequestException as error:
        print(
            "GetMetaAlias error:",
            error
        )

    return None


def GetIsNonceValid(nonce, oculus_id):
    if not settings.ApiKey:
        return False

    if not nonce or not oculus_id:
        return False

    try:
        response = requests.post(
            "https://graph.oculus.com/user_nonce_validate",
            params={
                "nonce": nonce,
                "user_id": oculus_id,
                "access_token": settings.ApiKey
            },
            headers={
                "Content-Type": "application/json"
            },
            timeout=10
        )

        if response.status_code == 200:
            return bool(
                response.json().get(
                    "is_valid"
                )
            )

    except requests.RequestException as error:
        print(
            "Nonce validation error:",
            error
        )

    return False


# ============================================================
# DISCORD AUTH LOGGING
# ============================================================

def send_auth_webhook(
    success,
    player_ip,
    custom_id=None,
    playfab_id=None,
    oculus_id=None,
    meta_alias=None,
    error_message=None,
    rooted=None,
    libs=None
):
    if not settings.DiscordWebhookUrl:
        return

    try:
        if success:
            title = "AUTHENTICATION SUCCESS"
            color = 65280
        else:
            title = "AUTHENTICATION FAILED"
            color = 16711680

        payload = {
            "embeds": [
                {
                    "title": title,
                    "color": color,

                    "fields": [
                        {
                            "name": "Authentication",
                            "value": (
                                "```ini\n"
                                f"[ IP ]: "
                                f"{player_ip}\n"

                                f"[ Custom ID ]: "
                                f"{custom_id or 'N/A'}\n"

                                f"[ PlayFab ID ]: "
                                f"{playfab_id or 'N/A'}\n"

                                f"[ Oculus ID ]: "
                                f"{oculus_id or 'N/A'}\n"

                                f"[ Meta Alias ]: "
                                f"{meta_alias or 'N/A'}\n"

                                f"[ Rooted ]: "
                                f"{rooted or 'Unknown'}\n"
                                + (
                                    f"[ Lib(s) Used ]: "
                                    f"{libs}\n"
                                    if libs else ""
                                ) +
                                f"[ Error ]: "
                                f"{error_message or 'None'}\n"

                                "```"
                            )
                        }
                    ],

                    "footer": {
                        "text":
                            "Inferno Tag Backend"
                    }
                }
            ]
        }

        requests.post(
            settings.DiscordWebhookUrl,
            json=payload,
            timeout=5
        )

    except requests.RequestException as error:
        print(
            "Discord webhook error:",
            error
        )


# ============================================================
# PLAYFAB AUTHENTICATION
# ============================================================

@app.route(
    "/api/PlayFabAuthentication",
    methods=["POST"]
)
def playfab_authentication():

    data = get_json()

    client_ip = get_client_ip()

    required_fields = [
        "Nonce",
        "AppId",
        "Platform",
        "OculusId"
    ]

    missing_fields = [
        field
        for field in required_fields
        if not data.get(field)
    ]

    if missing_fields:

        message = (
            "Missing parameter(s): "
            + ", ".join(missing_fields)
        )

        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            error_message=message
        )

        return jsonify({
            "Message": message,
            "Error":
                "BadRequest-MissingParameter"
        }), 400

    # Check Title ID
    # Accept the PlayFab Title ID or the Meta App ID (derived from the OC|appid|secret key)
    accepted_app_ids = {settings.TitleId}
    for extra in os.getenv("EXTRA_APP_IDS", "").split(","):
        if extra.strip():
            accepted_app_ids.add(extra.strip())
    try:
        accepted_app_ids.add(settings.ApiKey.split("|")[1])
    except Exception:
        pass

    if str(data.get("AppId")).strip() not in accepted_app_ids:

        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            oculus_id=data.get(
                "OculusId"
            ),
            error_message="App ID mismatch (game sent: [" + repr(data.get("AppId")) + "])"
        )

        return jsonify({
            "Message":
                "Request sent for the wrong App ID",

            "Error":
                "BadRequest-AppIdMismatch"
        }), 400

    oculus_id = data.get(
        "OculusId"
    )

    # --------------------------------------------------------
    # Oculus / Meta verification
    # --------------------------------------------------------

    org_scoped_id = GetOrgScopedId(
        oculus_id
    )

    if not org_scoped_id:

        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            oculus_id=oculus_id,
            error_message=
                "Oculus verification failed"
        )

        return jsonify({
            "Message":
                "Invalid Oculus ID",

            "Error":
                "BadRequest-InvalidOculusId"
        }), 400

    meta_alias = GetMetaAlias(
        oculus_id
    )

    if not meta_alias:

        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            oculus_id=oculus_id,
            error_message=
                "Meta alias verification failed"
        )

        return jsonify({
            "Message":
                "Invalid Meta alias",

            "Error":
                "BadRequest-InvalidMetaAlias"
        }), 400

    # --------------------------------------------------------
    # Nonce verification
    # --------------------------------------------------------

    nonce = data.get(
        "Nonce"
    )

    if not GetIsNonceValid(
        nonce,
        oculus_id
    ):

        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            oculus_id=oculus_id,
            meta_alias=meta_alias,
            error_message=
                "Invalid authentication nonce"
        )

        return jsonify({
            "Message":
                "Invalid authentication nonce",

            "Error":
                "BadRequest-InvalidNonce"
        }), 401

    # --------------------------------------------------------
    # Device integrity check
    # --------------------------------------------------------
    integrity_ok, integrity_reason, rooted_status = check_integrity(
        data.get("AttestationToken")
        or data.get("IntegrityToken")
    )

    if not integrity_ok:
        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            oculus_id=oculus_id,
            meta_alias=meta_alias,
            rooted=rooted_status,
            error_message=(
                "Failed integrity check: "
                + integrity_reason
            )
        )

        return jsonify({
            "Message":
                "Failed integrity check",
            "Error":
                "Forbidden-IntegrityFailed"
        }), 403

    # --------------------------------------------------------
    # PlayFab login
    # --------------------------------------------------------

    try:

        login_response = requests.post(
            playfab_url(
                "Server/LoginWithServerCustomId"
            ),

            json={
                "ServerCustomId":
                    "OCULUS" +
                    str(oculus_id),

                "CreateAccount":
                    True
            },

            headers=
                settings.get_auth_headers(),

            timeout=15
        )

        # ----------------------------------------------------
        # Successful login
        # ----------------------------------------------------

        if login_response.status_code == 200:

            result = login_response.json().get(
                "data",
                {}
            )

            playfab_id = result.get(
                "PlayFabId"
            )

            session_ticket = result.get(
                "SessionTicket"
            )

            entity_data = result.get(
                "EntityToken",
                {}
            )

            entity_token = entity_data.get(
                "EntityToken"
            )

            entity = entity_data.get(
                "Entity",
                {}
            )

            entity_id = entity.get(
                "Id"
            )

            entity_type = entity.get(
                "Type"
            )

            custom_id = data.get(
                "CustomId"
            )

            # Deny authentication when the client reports a blocked package.
            root_app = find_root_app(data)

            if root_app:
                send_auth_webhook(
                    False,
                    client_ip,
                    custom_id=data.get(
                        "CustomId"
                    ),
                    playfab_id=playfab_id,
                    oculus_id=oculus_id,
                    meta_alias=meta_alias,
                    rooted="Yes (root app: " + root_app + ")",
                    error_message=(
                        "Player has a blocked package ("
                        + root_app
                        + ") - authentication denied"
                    )
                )

                return jsonify({
                    "Error":
                        "AccountBanned",
                    "Message":
                        ROOT_BAN_REASON
                }), 403

            # Anti mod: unknown native libraries in the APK -> log + ban
            reported_libs = get_reported_libs(data)

            if reported_libs is None and LIBS_REQUIRED:
                send_auth_webhook(
                    False,
                    client_ip,
                    custom_id=data.get(
                        "CustomId"
                    ),
                    playfab_id=playfab_id,
                    oculus_id=oculus_id,
                    meta_alias=meta_alias,
                    rooted=rooted_status,
                    error_message=(
                        "Game did not send its library list "
                        "(modified or outdated game)"
                    )
                )

                return jsonify({
                    "Error":
                        "Forbidden-LibsMissing",
                    "Message":
                        "Please update to the latest version of the game"
                }), 403

            unknown_libs = (
                find_unknown_libs(reported_libs)
                if reported_libs else []
            )

            if unknown_libs:
                ban_playfab(
                    playfab_id,
                    LIB_BAN_REASON,
                    LIB_BAN_HOURS
                )

                send_auth_webhook(
                    False,
                    client_ip,
                    custom_id=data.get(
                        "CustomId"
                    ),
                    playfab_id=playfab_id,
                    oculus_id=oculus_id,
                    meta_alias=meta_alias,
                    rooted=rooted_status,
                    libs=(
                        ", ".join(unknown_libs[:10])
                        + (" ..." if len(unknown_libs) > 10 else "")
                    ),
                    error_message=(
                        "MODDED APK - banned for "
                        + str(LIB_BAN_HOURS)
                        + " hours by anti mod"
                    )
                )

                return jsonify({
                    "Error":
                        "AccountBanned",
                    "Message":
                        LIB_BAN_REASON
                }), 403

            # Link Custom ID
            if custom_id:

                requests.post(
                    playfab_url(
                        "Server/LinkServerCustomId"
                    ),

                    json={
                        "ForceLink":
                            True,

                        "PlayFabId":
                            playfab_id,

                        "ServerCustomId":
                            custom_id
                    },

                    headers=
                        settings.get_auth_headers(),

                    timeout=15
                )

            send_auth_webhook(
                True,
                client_ip,
                custom_id=custom_id,
                playfab_id=playfab_id,
                oculus_id=oculus_id,
                meta_alias=meta_alias,
                rooted=rooted_status
            )

            return jsonify({

                "PlayFabId":
                    playfab_id,

                "SessionTicket":
                    session_ticket,

                "EntityToken":
                    entity_token,

                "EntityId":
                    entity_id,

                "EntityType":
                    entity_type

            }), 200

        # ----------------------------------------------------
        # PlayFab error
        # ----------------------------------------------------

        try:
            error_data = (
                login_response.json()
            )
        except ValueError:
            error_data = {}

        error_message = error_data.get(
            "errorMessage",
            "PlayFab authentication failed."
        )

        send_auth_webhook(
            False,
            client_ip,
            custom_id=data.get(
                "CustomId"
            ),
            oculus_id=oculus_id,
            meta_alias=meta_alias,
            error_message=error_message
        )

        return jsonify({

            "Error":
                "PlayFab Error",

            "Message":
                error_message

        }), login_response.status_code

    except requests.RequestException as error:

        print(
            "PlayFab authentication error:",
            error
        )

        return jsonify({

            "Error":
                "BackendError",

            "Message":
                "Unable to contact PlayFab"

        }), 502


# ============================================================
# CACHE PLAYFAB ID
# ============================================================

@app.route(
    "/api/CachePlayFabId",
    methods=["POST"]
)
def cache_playfab_id():

    return jsonify({
        "Message": "Success"
    }), 200


# ============================================================
# DAILY COMMUNITY MESSAGE
# ============================================================

def _build_message_bank(openers, endings):
    return [opener + ' ' + ending for opener in openers for ending in endings]

_POSITIVE_OPENERS = [
    'Welcome to Inferno Tag!', 'Glad you are here!', 'Have a great match!',
    'Every player belongs here.', 'Keep the community welcoming.',
    'Make room for new players.', 'Good games start with respect.',
    'Bring positive energy.', 'Enjoy the adventure.', 'Thanks for playing!',
    'Celebrate everyones progress.', 'Be a good teammate.', 'Play fair and have fun.',
    'Your presence matters.', 'Help make today awesome.', 'Keep the good vibes going.',
    'A friendly lobby is a great lobby.', 'Cheer each other on.',
    'There is room for everyone.', 'Make every round enjoyable.',
    'Respect makes the game better.', 'Share the fun.', 'Try your best today.',
    'Welcome, we are happy you are playing!', 'Lets have a great session!'
]
_POSITIVE_ENDINGS = [
    'Lets make today a great day.', 'We are glad you are part of the game.',
    'Have fun and enjoy every round.', 'A little encouragement goes a long way.',
    'Thanks for helping our community grow.', 'Play with kindness and confidence.',
    'Good luck in your next match.', 'Make some great memories today.',
    'Everyone deserves a friendly welcome.', 'Keep learning and having fun.',
    'Your teammates appreciate you.', 'Make the lobby a better place.',
    'Enjoy the game at your own pace.', 'Teamwork makes every round better.',
    'Be proud of your progress.', 'Keep it fun for everyone.',
    'A positive attitude can change a match.', 'Thanks for being here.',
    'Invite others to join the fun.', 'Have an awesome time out there.'
]
_KIND_OPENERS = [
    'Choose kindness.', 'Keep chat respectful.', 'No bullying here.',
    'Treat every player fairly.', 'Think before you type.', 'Respect all players.',
    'Help stop toxicity.', 'Be patient with beginners.', 'Keep the lobby friendly.',
    'Disagreements can stay respectful.', 'Do not target other players.',
    'Encourage instead of insulting.', 'Let everyone enjoy the game.',
    'Respect boundaries.', 'Lead by example.', 'Keep competition healthy.',
    'Words matter.', 'Make space for different skill levels.',
    'Report problems calmly.', 'Do not ruin another players fun.',
    'Be welcoming to newcomers.', 'Stay cool when a round gets tough.',
    'Respect your teammates and opponents.', 'Choose teamwork over arguments.',
    'Help create a safe community.'
]
_KIND_ENDINGS = [
    'Everyone deserves to feel welcome.', 'Harassment and insults are not okay.',
    'A respectful game is better for everyone.', 'Support players instead of putting them down.',
    'Different skill levels are part of every community.', 'Keep feedback helpful and polite.',
    'Play the game, not the player.', 'Let people learn without pressure.',
    'Good sportsmanship matters.', 'Make the lobby comfortable for everyone.',
    'Disagree without being hurtful.', 'Give others the same respect you expect.',
    'Do not use slurs or hateful language.', 'Celebrate fair play.',
    'If there is a problem, use the proper report tools.', 'Everyone is here to have fun.',
    'Be the reason someone enjoys their match.', 'Keep jokes friendly and inclusive.',
    'Respect makes competition better.', 'Leave toxicity out of the lobby.'
]
_POSITIVE_MESSAGES = _build_message_bank(_POSITIVE_OPENERS, _POSITIVE_ENDINGS)
_KIND_MESSAGES = _build_message_bank(_KIND_OPENERS, _KIND_ENDINGS)

def get_daily_community_message():
    # UTC date keeps the selected message identical for all players worldwide.
    day_number = datetime.now(timezone.utc).date().toordinal()
    if day_number % 2 == 0:
        return _POSITIVE_MESSAGES[day_number % len(_POSITIVE_MESSAGES)], 'positive'
    return _KIND_MESSAGES[day_number % len(_KIND_MESSAGES)], 'kindness'

# ============================================================
# TITLE DATA
# ============================================================

@app.route(
    "/api/TitleData",
    methods=["GET", "POST"]
)
def titledata():

    return jsonify({

        "AutoMuteCheckedHours": {
            "hours": 169
        },

        "AutoName_Adverbs": [
            "Cool",
            "Fine",
            "Bald",
            "Bold",
            "Half",
            "Only",
            "Calm",
            "Fab",
            "Ice",
            "Mad",
            "Rad",
            "Big",
            "New",
            "Old",
            "Shy"
        ],

        "AutoName_Nouns": [
            "Gorilla",
            "Chicken",
            "Darling",
            "Sloth",
            "King",
            "Queen",
            "Royal",
            "Major",
            "Actor",
            "Agent",
            "Elder",
            "Honey",
            "Nurse",
            "Doctor",
            "Rebel",
            "Shape",
            "Ally",
            "Driver",
            "Deputy"
        ],

        "CreditsData": [

            {
                "Title":
                    "<color=red>OWNER</color>",

                "Entries": [
                    "UNBORN"
                ]
            },

            {
                "Title":
                    "<color=yellow>CREDITS</color>",

                "Entries": [
                    "UNBORN"
                ]
            }

        ],

        "BundleBoardSign":
            "<color=#ff4141>"
            "INFERNO TAG"
            "</color>",

        "BundleKioskButton":
            "<color=#ff4141>"
            "INFERNO TAG"
            "</color>",

        "BundleKioskSign":
            "<color=#ff4141>"
            "INFERNO TAG"
            "</color>",

        "BundleLargeSign":
            "<color=#ff4141>"
            "INFERNO TAG"
            "</color>",

        "EmptyFlashbackText":
            "FLOOR TWO NOW OPEN\n"
            "FOR BUSINESS",

        "EnableCustomAuthentication":
            True,

        "GorillanalyticsChance":
            4320,

        "LatestPrivacyPolicyVersion":
            "2024.09.20",

        "LatestTOSVersion":
            "2024.09.20",

        "MOTD":
            "<color=#FF5FC8>Welcome to Inferno Tag!</color>\n"
            "\n"
            "<color=#E27BFF>Have fun, be respectful, and enjoy the game.</color>",
        "SeasonalStoreBoardSign":
            "<color=yellow>"
            "INFERNO TAG"
            "</color>",

        "TOS_2024.09.20":
            settings.WebsiteUrl,

        "TOBAlreadyOwnCompTxt":
            "INFERNO TAG",

        "TOBAlreadyOwnPurchaseBundle":
            "INFERNO TAG",

        "TOBDefCompTxt":
            "INFERNO TAG",

        "TOBDefPurchaseBtnDefTxt":
            "INFERNO TAG",

        "UseLegacyIAP":
            False,

        "DailyCommunityMessage":
            get_daily_community_message()[0],

        "DailyCommunityMessageType":
            get_daily_community_message()[1],

        "BackendCredit":
            "<color=red>UNBORN MADE THIS BACKEND</color>"

    }), 200


# ============================================================
# OCULUS IAP
# ============================================================

@app.route(
    "/api/ConsumeOculusIAP",
    methods=["POST"]
)
def consume_oculus_iap():

    data = get_json()

    nonce = data.get(
        "nonce"
    )

    user_id = data.get(
        "userID"
    )

    sku = data.get(
        "sku"
    )

    if not nonce or not user_id or not sku:

        return jsonify({
            "error": True,
            "message":
                "Missing parameters"
        }), 400

    if not settings.ApiKey:

        return jsonify({
            "error": True,
            "message":
                "Meta API key not configured"
        }), 500

    try:

        response = requests.post(
            "https://graph.oculus.com/"
            "consume_entitlement",

            params={
                "nonce":
                    nonce,

                "user_id":
                    user_id,

                "sku":
                    sku,

                "access_token":
                    settings.ApiKey
            },

            headers={
                "Content-Type":
                    "application/json"
            },

            timeout=15
        )

        result = response.json()

        if result.get(
            "success"
        ):

            return jsonify({
                "result": True
            }), 200

        return jsonify({
            "error": True
        }), 400

    except requests.RequestException as error:

        print(
            "Oculus IAP error:",
            error
        )

        return jsonify({
            "error": True,
            "message":
                "Meta request failed"
        }), 502


# ============================================================
# AGREEMENTS
# ============================================================

@app.route(
    "/api/GetAcceptedAgreements",
    methods=["GET", "POST"]
)
def get_accepted_agreements():

    return jsonify({

        "PrivacyPolicy":
            "1.1.28",

        "TOS":
            "11.05.22.2"

    }), 200


@app.route(
    "/api/SubmitAcceptedAgreements",
    methods=["GET", "POST"]
)
def submit_accepted_agreements():

    return jsonify({}), 200


# ============================================================
# CODE ITEM
# ============================================================

@app.route(
    "/api/ConsumeCodeItem",
    methods=["POST"]
)
def consume_code_item():

    data = get_json()

    code = data.get(
        "itemGUID"
    )

    playfab_id = data.get(
        "playFabID"
    )

    session_ticket = data.get(
        "playFabSessionTicket"
    )

    if not code:
        return jsonify({
            "error":
                "Missing itemGUID"
        }), 400

    if not playfab_id:
        return jsonify({
            "error":
                "Missing playFabID"
        }), 400

    if not session_ticket:
        return jsonify({
            "error":
                "Missing playFabSessionTicket"
        }), 400

    # Add your private code database here.
    # Do not put redeemable codes in public files.

    return jsonify({
        "result":
            "CodeInvalid"
    }), 404


# ============================================================
# RANDOM NAME
# ============================================================

@app.route(
    "/api/v2/GetName",
    methods=["GET", "POST"]
)
def get_name():

    return jsonify({
        "result":
            f"GORILLA"
            f"{random.randint(1000, 9999)}"
    }), 200


# ============================================================
# PHOTON AUTH
# ============================================================

@app.route("/api/photon", methods=["GET", "POST"])
def photon_auth():
    data = get_json()
    ticket = data.get("Ticket") or data.get("SessionTicket")
    nonce = data.get("Nonce")
    platform = data.get("Platform")
    app_id = data.get("AppId") or data.get("AppID")

    allowed_app_ids = {
        settings.PhotonRealtimeAppId,
        settings.PhotonVoiceAppId,
    } - {""}

    if not ticket or not isinstance(ticket, str):
        return jsonify({"resultCode": 2, "message": "Invalid token", "userId": None, "nickname": None}), 400
    if platform and platform != "Quest":
        return jsonify({"Error": "Bad request", "Message": "Invalid platform!"}), 403
    if not nonce:
        return jsonify({"Error": "Bad request", "Message": "Not Authenticated!"}), 401
    if app_id and app_id not in allowed_app_ids:
        return jsonify({"resultCode": 2, "message": "Unknown Photon application", "userId": None, "nickname": None}), 403
    if not settings.SecretKey:
        return jsonify({"resultCode": 0, "message": "PlayFab server credentials are not configured", "userId": None, "nickname": None}), 503

    try:
        response = requests.post(
            playfab_url("Server/AuthenticateSessionTicket"),
            json={"SessionTicket": ticket},
            headers=settings.get_auth_headers(),
            timeout=15,
        )
        payload = response.json()
        if response.status_code != 200:
            return jsonify({"resultCode": 2, "message": "Invalid or expired PlayFab session ticket", "userId": None, "nickname": None}), 401

        account_info = payload.get("UserInfo") or {}
        user_id = account_info.get("PlayFabId")
        if not user_id:
            return jsonify({"resultCode": 2, "message": "Invalid PlayFab session ticket", "userId": None, "nickname": None}), 401

        nickname = account_info.get("TitleInfo", {}).get("DisplayName") or account_info.get("Username")
        return jsonify({
            "resultCode": 1,
            "message": f"Authenticated user {user_id.lower()} title {settings.TitleId.lower()}",
            "userId": user_id.upper(),
            "nickname": nickname,
        }), 200
    except (requests.RequestException, ValueError) as error:
        print("Photon auth error:", error)
        return jsonify({"resultCode": 0, "message": "Authentication service unavailable", "userId": None, "nickname": None}), 502

# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def not_found(error):

    return jsonify({
        "error":
            "Not Found",

        "message":
            "Endpoint does not exist"
    }), 404


@app.errorhandler(405)
def method_not_allowed(error):

    return jsonify({
        "error":
            "Method Not Allowed"
    }), 405


@app.errorhandler(500)
def internal_error(error):

    return jsonify({
        "error":
            "Internal Server Error"
    }), 500


# ============================================================
# START SERVER
# ============================================================

if __name__ == "__main__":

    port = int(
        os.getenv(
            "PORT",
            "9080"
        )
    )

    print(
        "======================================"
    )

    print(
        "       INFERNO TAG"
    )

    print(
        "======================================"
    )

    print(
        "STATUS: BACKEND IS RUNNING"
    )

    print(
        "MADE BY: UNBORN"
    )

    print(
        f"TITLE ID: {settings.TitleId}"
    )

    print(
        "WEBSITE: ",
        settings.WebsiteUrl
    )

    print(
        f"PORT: {port}"
    )

    print(
        "======================================"
    )

    app.run(
        host="0.0.0.0",
        port=port
    )
