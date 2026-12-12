# Instagram Direct

The backend supports two Meta login flows, chosen with `INSTAGRAM_LOGIN_MODE`:

- `instagram` — **Instagram API with Instagram Login** (Meta marks it legacy, but it still works). The Instagram account owner signs in with the Instagram username and password. No Facebook Page or business portfolio is needed. This is the mode in production, because the `uzautotrailer_official` account sits in a business portfolio whose admin the team cannot reach.
- `unified` — **Instagram API with Unified Login** (described in the section below). It needs the person who signs in to have access to the business portfolio that holds the Instagram account.

Switching modes means reconnecting Instagram in the CRM: the stored token belongs to one flow only.

## Instagram Login mode (`INSTAGRAM_LOGIN_MODE=instagram`)

Meta app: **UzAuto CRM**, which has **Use cases → Instagram API → API setup with Instagram login**.

1. **Roles → Add People → Instagram Tester → `uzautotrailer_official`.** The account accepts it on instagram.com: **Settings → Website permissions → Apps and websites → Tester invites**. This is needed while the app is in Development mode.
2. **API setup with Instagram login → 4. Set up Instagram business login:** redirect URL `https://crm-api.uzautotrailer.uz/api/instagram/callback`.
3. **3. Configure webhooks:** callback `https://crm-api.uzautotrailer.uz/api/instagram/webhook`, verify token = `INSTAGRAM_WEBHOOK_VERIFY_TOKEN`, subscribe to `messages`.
4. Backend `.env`:
   - `INSTAGRAM_LOGIN_MODE=instagram`
   - `INSTAGRAM_APP_ID` — the **Instagram app ID** shown on that page (not the Meta app ID).
   - `INSTAGRAM_APP_SECRET` — the **Instagram app secret** shown on that page.
   - `INSTAGRAM_REDIRECT_URI`, `INSTAGRAM_WEBHOOK_VERIFY_TOKEN`, `INSTAGRAM_TOKEN_ENCRYPTION_KEY` as below.
5. Restart the app, then in the CRM: **Instagram Direct → Instagramni ulash**, sign in as `uzautotrailer_official`, approve.

The token lasts 60 days; the backend refreshes it automatically when fewer than 10 days are left and the inbox is used.

## Unified Login mode (`INSTAGRAM_LOGIN_MODE=unified`)

The CRM can use Meta's **Instagram API with Unified Login** through Facebook Login for Business. The account owner can sign in with Instagram or Facebook. A Facebook Page is not required. This is the setup shown for the existing `UAT CRM` app.

## Meta app configuration

1. In Meta Developers, open `UAT CRM` under the **Sherzod** profile. Keep the existing app and the **Manage messaging & content on Instagram** use case.
2. Open **Use cases → Manage messaging & content on Instagram → Customize → API setup with Unified login**. The app already has a selected configuration marked **Instagram Login Compatible**; the screenshot showed configuration ID `2282467869287683`.
3. Edit or create a configuration that asks only for the Instagram asset and these permissions:
   - `instagram_basic`
   - `instagram_manage_messages`

   Do not request ad account, publishing, comments, or insights permissions for this CRM inbox unless the product later needs them.
4. Register this exact HTTPS redirect URL in the selected configuration:
   `https://crm-api.uzautotrailer.uz/api/instagram/callback`
5. Add `uzautotrailer_official` as an **Instagram Tester** while the app is in Development mode. The Instagram account owner must accept the invite in Instagram on the web: **Settings → Website permissions → Apps and websites → Tester Invites**.
6. Under **Configure webhooks**, set the callback URL to:
   `https://crm-api.uzautotrailer.uz/api/instagram/webhook`

   Use the backend's `INSTAGRAM_WEBHOOK_VERIFY_TOKEN` and subscribe to `messages`.

The CRM generates the Business Login URL using the Meta App ID, selected `config_id`, callback URL, and a signed `state`. Meta returns a short-lived code; the backend exchanges it server-side for a Business Integration System User Access Token and reads the Instagram account shared in that login.

## Backend environment

Set these values in the backend's production environment. Never commit app secrets or access tokens:

- `INSTAGRAM_APP_ID` — Meta App ID from **App settings → Basic**.
- `INSTAGRAM_APP_SECRET` — Meta App Secret from **App settings → Basic**.
- `INSTAGRAM_CONFIG_ID` — configuration ID shown in **API setup with Unified login**. The current selected ID is `2282467869287683`.
- `INSTAGRAM_ACCOUNT_ID` — optional guard restricting the CRM to one specific Instagram professional account. Leave blank if the selected configuration shares exactly one account.
- `INSTAGRAM_REDIRECT_URI` — must exactly match the URL registered in Meta.
- `INSTAGRAM_WEBHOOK_VERIFY_TOKEN` — random value used by Meta to verify the callback.
- `INSTAGRAM_TOKEN_ENCRYPTION_KEY` — 32-byte key in 64-character hexadecimal form. Generate with `openssl rand -hex 32`.
- `INSTAGRAM_GRAPH_API_VERSION` — defaults to `v27.0`.
- `FRONTEND_ORIGIN` — the real HTTPS CRM origin; it is where OAuth returns after connecting.

The backend stores the access token encrypted with AES-256-GCM. Keep the encryption key stable. If a configuration returns an expiring token, the CRM reports it disconnected after expiry and the Instagram account must be reconnected. Prefer a configuration with the appropriate token lifetime for the business's operational needs.

## Database and deployment

After deploying the backend, run the additive database migration once from the backend app root:

```sh
node dist/database.js migrate
```

Then sign in to the CRM as an administrator and choose **Instagram Direct → Instagramni ulash**. During Meta login, choose the Instagram login option, select the Instagram account, and approve the two requested permissions.

The app must be Live to receive webhook notifications. Production access also requires Meta's stated business verification and any applicable App Review/Advanced Access. Standard Access can be used for users with a role on the app; accounts without an app role require Advanced Access. For initial testing, add the Instagram account as an Instagram Tester and accept the invite.

## Messaging behavior

The CRM only enables replies for conversations where the Instagram user has messaged the connected account, and disables replies after the ordinary 24-hour response window. Group conversations are not supported.

Official Meta references:

- [Instagram API with Unified Login](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login)
- [Get started with Unified Login](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/get-started)
- [Unified Login permissions](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/permissions)
- [Unified Login authentication and tokens](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/authentication)
- [Instagram webhook setup](https://developers.facebook.com/documentation/instagram-platform/webhooks/setup)
