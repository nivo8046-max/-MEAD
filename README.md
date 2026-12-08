# MEAD API

The mobile app's API service. It stores account, friendship, community, alarm, and alarm-event data in PostgreSQL.

## Run locally

Requirements: Node.js 22.13+ and PostgreSQL 14+.

1. Create a PostgreSQL database named `mead`.
2. Copy `.env.example` to `.env`, then set `DATABASE_URL` and a random `JWT_SECRET` of at least 32 bytes.
3. Run `npm ci` and `npm start` from this directory.
4. Check `http://localhost:4000/health`; a healthy response includes `"database":"ok"`.

The service creates its tables at startup. Keep PostgreSQL data in a persistent database; the service's filesystem is not used for application data.

The current Railway test deployment is available at `https://mead-api-production.up.railway.app/health`.

For Gmail on Railway, prefer the Gmail API because SMTP connections may time out. Enable the Gmail API in Google Cloud, configure OAuth for the sender mailbox with the `https://www.googleapis.com/auth/gmail.send` scope, and obtain an offline refresh token. Set `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_REFRESH_TOKEN`, and `GMAIL_USER` as Railway service variables; set `MAIL_FROM` to that mailbox or an authorized Gmail alias. Never put OAuth credentials in the app or repository, and do not send them in chat. Google OAuth consent in testing mode may issue refresh tokens that expire after seven days; configure the consent screen appropriately for ongoing use.

SMTP remains a fallback when the Gmail API variables are not configured. If using it, set `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`, `SMTP_SECURE=true`, `SMTP_USER` to the full Gmail address, `SMTP_PASS` to a Google App Password, and `MAIL_FROM` to a sender using that same address. Registration returns as soon as the account is saved and starts email delivery in the background, so the app can open the code-entry screen without waiting on the provider. Delivery failures are logged and clear the resend cooldown so the user can retry. SMTP and Gmail API requests have bounded waits. New accounts remain unverified until the six-digit code is confirmed; codes expire after 10 minutes and allow up to five attempts. Existing accounts retain their current sign-in status.

## Deploy on Railway

1. Create a Railway project and add a PostgreSQL service.
2. Add a service from this repository. If the repository contains only the server files at its root, leave **Root Directory** at `/`. If deploying from the full monorepo, set it to `/backend`.
3. Add `DATABASE_URL` to the API service as a reference to the PostgreSQL service's `DATABASE_URL`.
4. Set `JWT_SECRET` to a new, private random value of at least 32 bytes. Never put it in the mobile app or commit it to source control.
5. Deploy the API service, then create a public domain for it. Railway uses `/health` as its health check.
6. Put the resulting HTTPS URL in `mobile/.env` as `EXPO_PUBLIC_MEAD_API_URL`, then rebuild and reinstall the Android app. This value is embedded into the mobile bundle when it is built.

Railway may charge for running services. Review its current plan and estimated costs before creating or enabling billable resources.

## API

- `POST /api/auth/register`, `POST /api/auth/login` use email and password; registration also requires a display name.
- `POST /api/auth/verify-email` confirms a six-digit code; `POST /api/auth/resend-verification` sends a replacement code after a one-minute cooldown.
- Registration requires acceptance of privacy policy version `2026-11-26`; `DELETE /api/account` removes the account and related PostgreSQL rows by cascading through friendships, communities, alarms, and events.
- `GET /api/alarms`, `POST /api/alarms`
- `PATCH /api/alarms/:alarmId`, `PATCH /api/alarms/:alarmId/enabled`
- `POST /api/alarms/:alarmId/cancel`, `/respond`, and `/events`
- Friend invitations and friend list at `/api/friends`
- Community creation, membership, and invitations at `/api/communities`

Authenticated endpoints require `Authorization: Bearer <token>`. Invitation secrets are stored as SHA-256 hashes, account passwords use bcrypt, and all SQL values are parameterized.
