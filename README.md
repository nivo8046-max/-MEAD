# MEAD API

The mobile app's API service. It stores account, friendship, community, alarm, and alarm-event data in PostgreSQL.

## Run locally

Requirements: Node.js 22.13+ and PostgreSQL 14+.

1. Create a PostgreSQL database named `mead`.
2. Copy `.env.example` to `.env`, then set `DATABASE_URL` and a random `JWT_SECRET` of at least 32 bytes.
3. Run `npm ci` and `npm start` from this directory.
4. Check `http://localhost:4000/health`; a healthy response includes `"database":"ok"`.

The service creates its tables at startup. Keep PostgreSQL data in a persistent database; the service's filesystem is not used for application data.

The current Railway deployment is available at `https://mead-production.up.railway.app/health`.

Email verification and login OTP use Gmail SMTP. In the Google Account that sends the messages, enable 2-Step Verification and create an App Password. Set `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`, `SMTP_SECURE=true`, `SMTP_USER` to the full Gmail address, `SMTP_PASS` to the App Password, and `MAIL_FROM` to a sender using that same address. Store the App Password only in Railway's private service variables or a local `.env`; never commit it or send it in chat. This does not require configuring an OAuth app or requesting Gmail API verification.

Railway SMTP connectivity and Gmail delivery must be tested after these variables are set; some SMTP connections may time out. Registration returns as soon as the account is saved and starts email delivery in the background, so the app can open the code-entry screen without waiting on the provider. Delivery failures are logged and clear the resend cooldown so the user can retry. SMTP requests have bounded waits. New accounts remain unverified until the six-digit code is confirmed; codes expire after 10 minutes and allow up to five attempts. Existing accounts retain their current sign-in status.

## Deploy on Railway

1. Create a Railway project and add a PostgreSQL service.
2. Add a service from this repository. If the repository contains only the server files at its root, leave **Root Directory** at `/`. If deploying from the full monorepo, set it to `/backend`.
3. Add `DATABASE_URL` to the API service as a reference to the PostgreSQL service's `DATABASE_URL`.
4. Set `JWT_SECRET` to a new, private random value of at least 32 bytes. Never put it in the mobile app or commit it to source control.
5. Deploy the API service, then create a public domain for it. Railway uses `/health` as its health check.
6. Put the resulting HTTPS URL in `mobile/.env` as `EXPO_PUBLIC_MEAD_API_URL`, then rebuild and reinstall the Android app. This value is embedded into the mobile bundle when it is built.

Railway may charge for running services. Review its current plan and estimated costs before creating or enabling billable resources.

## API

- `POST /api/auth/register` creates an account and sends a verification code. `POST /api/auth/login` checks the password and sends a one-time login code.
- `POST /api/auth/verify-login` completes sign-in with the six-digit code; `POST /api/auth/resend-login-code` resends it after a one-minute cooldown.
- `POST /api/auth/verify-email` confirms a six-digit code; `POST /api/auth/resend-verification` sends a replacement code after a one-minute cooldown.
- Registration requires acceptance of privacy policy version `2026-11-26`; `DELETE /api/account` removes the account and related PostgreSQL rows by cascading through friendships, communities, alarms, and events.
- `GET /api/alarms`, `POST /api/alarms`
- `PATCH /api/alarms/:alarmId`, `PATCH /api/alarms/:alarmId/enabled`
- `POST /api/alarms/:alarmId/cancel`, `/respond`, and `/events`
- Friend invitations and friend list at `/api/friends`
- Community creation, membership, and invitations at `/api/communities`

Authenticated endpoints require `Authorization: Bearer <token>`. Invitation secrets are stored as SHA-256 hashes, account passwords use bcrypt, and all SQL values are parameterized.
