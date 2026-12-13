# Meta App Review: UzAuto CRM (Instagram Login)

Ready-to-paste texts and a screencast plan for requesting **Advanced Access**, so the CRM receives Direct messages from all customers and not only from app testers.

- **App:** UzAuto CRM (App ID 3651461171682783)
- **Use case:** Instagram API → API setup with Instagram login
- **Business:** UzAuto Trailer portfolio. Business verification must be approved before submitting.

## Permissions to request

| Permission | Request? | Why |
|---|---|---|
| `instagram_business_basic` | Yes | Reads the connected account's id and username after login |
| `instagram_business_manage_messages` | Yes | Receives Direct messages by webhook and sends replies |
| `instagram_business_manage_comments` | **No** | The CRM does not use comments. Remove it from the request. Unused permissions are a common reason for rejection. |

## App settings to check before submitting

- App icon, category, privacy policy URL (`https://crm-api.uzautotrailer.uz/api/privacy`) and data deletion URL (`https://crm-api.uzautotrailer.uz/api/data-deletion`) are filled in.
- Webhook callback `https://crm-api.uzautotrailer.uz/api/instagram/webhook` is verified, and the `messages` field is subscribed.
- A **reviewer login for the CRM** exists. Create a separate user (for example `meta-review`) with the admin role and a strong password. Put it **only** in the App Review "Test instructions" field. Never put it in this file or in git. Delete the user once the review is approved.

## App description

> UzAuto CRM is the internal sales CRM of UzAuto Trailer LLC, a manufacturer of trailers and semi-trailers in Uzbekistan. Our sales managers use it to handle customer enquiries. The app connects the company's own Instagram professional account (@uzautotrailer_official) so that customers' Direct messages appear in the CRM inbox, where managers can read them and reply. The app is used only by our employees. It manages only the company's own Instagram account and never posts content or reads other accounts.

## `instagram_business_basic`: how the app uses it

> After the company administrator logs in with Instagram, the app calls the /me endpoint to read the connected professional account's Instagram user ID and username. The username is shown in the CRM header ("@uzautotrailer_official") so staff can see which account is connected, and the ID is used to match incoming webhook messages to that account and to send replies from it. No other profile data is read or stored.

## `instagram_business_manage_messages`: how the app uses it

> Customers send Direct messages to our Instagram account to ask about trailers, prices and delivery. The app receives these messages through the messages webhook and stores them in the CRM inbox. There, a sales manager opens the conversation and types a reply, which the app sends with the Send API from the company's account. Replies are written by people and sent only within the 24-hour messaging window; after it the reply box is disabled. The app sends no automated, promotional or bulk messages. Message data is used only to answer the customer and is deleted on request (see our data deletion page).

## Test instructions (for the reviewers)

> 1. Open https://crm.uzautotrailer.uz and sign in with the test credentials provided below.
> 2. In the left menu click "Instagram Direct". The header shows the connected account @uzautotrailer_official.
> 3. From any Instagram account, send a Direct message to @uzautotrailer_official. Within a few seconds it appears in the "Suhbatlar" (Conversations) list.
> 4. Open the conversation, type a reply in the "Xabar yozing..." (Write a message) box and press Enter. The reply is delivered to the sender in Instagram.
> 5. To see the login flow: as admin, click "Instagramni uzish" (Disconnect), then "Instagramni ulash" (Connect), and log in with Instagram.
>
> The interface is in Uzbek. The screencast has English captions explaining each step.
>
> Test login: (filled in on the submission form only)

## Screencast plan (about 2–3 minutes, 1080p, English captions)

Meta wants to see the **whole flow** for each permission: login, the permission grant, then the feature that uses the data. Record one video and upload it for both permissions.

1. **Caption: "UzAuto CRM: internal sales CRM of UzAuto Trailer."** Open crm.uzautotrailer.uz and sign in.
2. **Caption: "Admin connects the company Instagram account."** Click Instagram Direct, then *Instagramni ulash* (Connect).
3. **Caption: "Instagram Login: the account owner logs in and grants access."** Show the Instagram login page and the permission screen listing *basic* and *manage messages*, then click Allow. Hide passwords: type them off-screen or blur them afterwards.
4. **Caption: "instagram_business_basic: connected username is displayed."** Show the success banner and the **@uzautotrailer_official** badge.
5. **Caption: "A customer sends a Direct message."** On a phone or a second browser window, send a message from another Instagram account to @uzautotrailer_official.
6. **Caption: "instagram_business_manage_messages: message received in the CRM inbox."** The conversation appears in the list (refresh if needed). Open it.
7. **Caption: "Manager replies from the CRM."** Type a reply and send it.
8. **Caption: "Reply delivered in Instagram."** Show the reply arriving in the customer's Instagram chat.
9. **Caption: "Disconnect is available at any time."** Point at *Instagramni uzish* without clicking it.

Recording tips:
- Use a screen recorder that can add text captions (for example Clipchamp, which comes with Windows 11), or record first and add captions while editing.
- Steps 5–8 need the app to be **Published**, because webhooks are not delivered while the app is unpublished. Record after business verification and Publish.
- The customer account in steps 5–8 must be an **Instagram Tester** until Advanced Access is approved, for example `khaydarov_sh`.

## Common rejection reasons to avoid

- The video does not show the login and permission grant. Steps 2–4 cover it.
- Permissions are requested but never shown in use. That is why comments is dropped.
- Reviewers cannot log in. Test the reviewer account before submitting.
- No English. Captions cover it.
