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

Railway Trial, Free, and Hobby plans block outbound SMTP. For the Railway deployment, use Resend's HTTPS API: create a free Resend account, verify a sending domain, create an API key, then set `RESEND_API_KEY` and `MAIL_FROM` (for example, `MEAD <noreply@your-verified-domain.com>`) in Railway's private service variables. The Resend free plan currently includes up to 3,000 emails per month, with a 100-email daily limit. Never commit the API key or send it in chat.

For local development or a host that permits SMTP, Gmail SMTP can be used as a fallback by setting `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`, `SMTP_SECURE=true`, `SMTP_USER`, `SMTP_PASS` (a Google App Password), and `MAIL_FROM` to a sender using that Gmail address. When `RESEND_API_KEY` is set, the API takes precedence over SMTP. Registration and login codes expire after 10 minutes and allow up to five attempts. Delivery failures are logged and the app can request another code.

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
