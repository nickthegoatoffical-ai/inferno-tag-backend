# Inferno Tag Backend

Flask backend for Inferno Tag, deployed on Vercel.

## Environment variables

Configure values in Vercel Project Settings → Environment Variables. Never commit credentials.

- `GAME_NAME`: Inferno Tag
- `PLAYFAB_TITLE_ID`: `1D1EA6`
- `PLAYFAB_SECRET_KEY`: PlayFab secret key (add privately in Vercel)
- `META_API_KEY`: Meta app token (add privately in Vercel)
- `DISCORD_WEBHOOK_URL`: logging webhook (add privately in Vercel)
- `WEBSITE_URL`: public backend URL, to be added once known
- `ROOT_PACKAGES`: `com.lumi.singularity,com.sukisu.nova`
- `EXTRA_APP_IDS`: optional additional approved client App IDs
- `PHOTON_REALTIME_APP_ID`: Photon Realtime App ID
- `PHOTON_VOICE_APP_ID`: Photon Voice App ID
- `ADB_BAN_HOURS`: `4`
- `ADB_BAN_REASON`: `ADB USE DETECTED`
- `ADB_BAN_MESSAGE`: `U ARE BANNED UNTILL IT EXPIRES CUH`

The ADB ban settings are configuration only; actual ADB detection requires a trustworthy signal from the game client. Photon IDs are configured but must be wired to the client-specific Photon response contract before they can be used by the game.

## Status

Open `/api/status` to check backend availability.
