# Card Application — Go API

A Go implementation of the Card Transaction System. It provides user registration/login, JWT-protected card management, transaction processing, transaction search and summaries. MySQL is the source of truth; Redis is an optional cache dependency and the API continues to run if Redis is unavailable.

## Requirements
- Go 1.26+
- MySQL 8+
- Redis 7+ (optional)

## Run locally
1. Create a MySQL database named `cardapp_go`.
2. Copy `.env.example` to `.env` and export the values in your shell. The application reads environment variables; it does not load the file itself.
3. Set `JWT_SECRET` to a random value of at least 32 characters.
4. Run:

```sh
go mod tidy
go run ./cmd/api
```

The API and embedded Cardspace web interface are served from the same origin at `http://localhost:8080`. The API listens on port 8080 and automatically creates its tables on startup. Open the root URL to register or sign in; no separate frontend deployment is required.

## Tests
Run the unit tests with:

```sh
go test ./...
```

The MySQL lifecycle integration test runs when `TEST_DATABASE_DSN` is set. It creates its own uniquely named test accounts and removes them after the test. For example, with a local MySQL instance and an empty test database:

```sh
TEST_DATABASE_DSN='user:password@tcp(127.0.0.1:3306)/cardapp_go?parseTime=true&loc=UTC' go test -v ./...
```

GitHub Actions starts a disposable MySQL service and runs both normal and race-enabled integration tests, static analysis, builds both Go commands, builds the Docker image, and validates Compose.

## Docker Compose (recommended local setup)
From this directory:

```sh
cp .env.example .env
```

Edit `.env` and set a unique secret (at least 32 characters), then start the full stack:

```sh
docker compose up --build
```

The API is available at `http://localhost:8080`; MySQL data is persisted in the `card_mysql_data` volume. Stop the stack with `docker compose down`. To remove the local database volume as well, use `docker compose down -v` (this permanently deletes local data).

For a standalone image build:

```sh
docker build -t card-application-go .
```

When running outside Compose, set `DATABASE_ADDRESS` to the MySQL host and port reachable from the API process. `DATABASE_DSN` can be used instead of the individual `DATABASE_*` settings. Redis is optional; if it is unavailable at startup, the API runs without caching.

## Web interface

The responsive web app is embedded into the Go binary and served from `/`. It supports registration/login, card listing and activation, adding/removing cards, transaction creation, description and date search, CSV export, date-range spending reports with card/day breakdowns, optional authenticator-based two-step verification, and an administrator dashboard for user roles, spending limits, approvals, risk alerts, security events, and audit history. The admin dashboard is visible only to accounts with the `ADMIN` role. Session tokens are kept in browser `sessionStorage` and cleared on sign out.

## Encrypted automated database backups

The repository includes a GitHub Actions workflow at `.github/workflows/database-backup.yml`. It runs daily at 02:30 UTC and can also be started manually from the Actions tab. Backups are compressed, encrypted with GPG AES-256, and uploaded as GitHub Actions artifacts with a 30-day retention period.

Configure these repository Actions secrets before enabling the workflow:

- `CARDSPACE_DB_HOST`
- `CARDSPACE_DB_PORT` (optional; defaults to 3306)
- `CARDSPACE_DB_NAME`
- `CARDSPACE_DB_USER`
- `CARDSPACE_DB_PASSWORD`
- `CARDSPACE_BACKUP_PASSPHRASE` (use a long, unique passphrase and store it separately; it is required to restore backups)

The workflow does not print database credentials or the backup passphrase. The Cardspace repository is currently public, so assume encrypted workflow artifacts may be accessible to other repository readers. The database dump is encrypted, but use a long, unique passphrase and keep it outside GitHub; if backups must be private, use a private repository or private external object storage. A restore drill is still required before treating these backups as a recovery guarantee. Railway-native scheduled backups are unavailable on the current workspace plan, so this workflow is the alternative.

## Migrating existing data

Read [MIGRATION.md](MIGRATION.md) before importing your existing Python/MySQL records. The importer requires a separate empty target database and refuses to overwrite target rows.

## API
All endpoints are under `/api/v1`. Send JSON and use `Authorization: Bearer <token>` for protected routes.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| POST | `/api/v1/auth/register` | Register; creates a SYSTEM CARD |
| POST | `/api/v1/auth/login` | Login |
| POST | `/api/v1/auth/mfa/setup` | Generate an encrypted authenticator setup secret (authenticated) |
| POST | `/api/v1/auth/mfa/enable` | Enable authenticator verification using a six-digit code |
| POST | `/api/v1/auth/mfa/disable` | Disable authenticator verification with password and code |
| GET | `/api/v1/users/me` | Current user |
| GET | `/api/v1/cards` | List cards |
| POST | `/api/v1/cards` | Create card |
| GET | `/api/v1/cards/{id}` | Get card |
| PUT | `/api/v1/cards/{id}` | Update card |
| DELETE | `/api/v1/cards/{id}` | Delete non-system card |
| POST | `/api/v1/cards/{id}/activate` | Activate card |
| POST | `/api/v1/cards/{id}/deactivate` | Deactivate card |
| GET | `/api/v1/transactions` | List transactions; optional `?keyword=` |
| POST | `/api/v1/transactions` | Create transaction |
| GET | `/api/v1/transactions/summary` | Spending summary |
| GET | `/api/v1/transactions/report?from=YYYY-MM-DD&to=YYYY-MM-DD` | Date-range report totals, per-card breakdown and daily totals (maximum 367 calendar days) |

### Register
```json
{"email":"person@example.com","password":"a-strong-password"}
```

### Create a card
```json
{"label":"Everyday","card_no":"CARD-000123"}
```

### Create a transaction
```json
{"card_id":1,"amount":2500,"description":"Office supplies"}
```

Amounts are stored as integer minor units, matching the original project's integer amount field. A transaction can only be created against an active card owned by the authenticated user.

## Security notes
- Passwords are hashed with bcrypt.
- JWTs use HS256 and expire after 24 hours.
- Card and transaction queries are scoped to the authenticated user.
- Request bodies are size-limited and reject unknown fields.
- Configure a restrictive `CORS_ORIGIN` before production use; do not leave the wildcard default for a public browser client.
- Use a strong, unique `JWT_SECRET` and keep database credentials out of source control.
- Put the API behind HTTPS and a reverse proxy/load balancer for public production use.
- The API currently uses a single 24-hour bearer token; there is no refresh-token or password-reset flow.
- Optional authenticator-based two-step verification (TOTP) can be enabled in Account Security. Secrets are encrypted at rest using a key derived from `JWT_SECRET`; keep that secret stable or existing authenticator setups will need to be reset. Save the authenticator setup secret securely so it can be restored if the authenticator device is lost.
- Amounts are integer minor units; the API does not perform currency conversion.
- The legacy Python implementation remains in the repository; this Go service is isolated in `go-backend/` and defaults to a separate `cardapp_go` database. Existing Python records are not automatically migrated. See [MIGRATION.md](MIGRATION.md) for the one-time, read-only-source importer.

## Administrative controls (new)

The controls migration creates role, spending-limit, approval, audit, and risk-alert tables automatically on startup. Existing accounts remain `USER` by default.

Set `ADMIN_EMAIL` to the email address of an already registered account and restart the API to promote that account to `ADMIN`. Keep this value private and configure it through the hosting provider's environment-variable settings. Do not expose an admin bootstrap email in a public deployment configuration.

### Control endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/cards/{id}/limit` | Read the signed-in user's card limit |
| POST | `/api/v1/approvals` | Submit an expense for approval |
| GET | `/api/v1/approvals` | List the signed-in user's requests |
| GET | `/api/v1/admin/users` | List users and roles (ADMIN only) |
| PUT | `/api/v1/admin/users/{id}/role` | Change a user's role (ADMIN only) |
| PUT | `/api/v1/admin/cards/{id}/limit` | Set a DAILY or MONTHLY card limit (ADMIN only) |
| GET | `/api/v1/admin/approvals` | Review all requests (ADMIN only) |
| POST | `/api/v1/admin/approvals/{id}/approve` | Approve and record the requested transaction |
| POST | `/api/v1/admin/approvals/{id}/reject` | Reject a request |
| GET | `/api/v1/admin/audit-logs` | Read audit events (ADMIN only) |
| GET | `/api/v1/admin/risk-alerts` | Read risk alerts (ADMIN only) |
| PUT | `/api/v1/admin/risk-alerts/{id}` | Mark an alert REVIEWED or DISMISSED (ADMIN only) |

Example card limit:

```json
{"limit_amount":50000,"period":"DAILY"}
```

Amounts use the same integer minor-unit convention as transactions. A transaction that would exceed a configured card limit is not recorded immediately; it creates a pending approval request. An administrator can approve it, which records the transaction, or reject it. High-value requests at or above `RISK_ALERT_THRESHOLD` create a HIGH-severity risk alert. The default threshold is 100000 minor units.

The initial risk rules are deliberately simple and explainable; they are not a machine-learning fraud detector. The approval and audit APIs are available now, but the current embedded browser interface has not yet been extended with administration screens. Payment gateway or card-network processing is not enabled: it requires a separately selected provider, merchant account, credentials, and sandbox certification.


## Personal wallet foundation

The Go API includes a KES-denominated internal wallet ledger for authenticated Cardspace users.

- `GET /api/v1/wallet` creates the user's wallet account if needed and returns the ledger-derived balance.
- `GET /api/v1/wallet/transfers` returns the latest 100 incoming and outgoing internal transfers.
- `POST /api/v1/wallet/transfers` sends an internal transfer to another registered Cardspace user by email, username (`@name`), or registered Kenyan phone number.
- `GET /api/v1/wallet/profile` reads the signed-in user's wallet username and phone number.
- `PUT /api/v1/wallet/profile` saves a unique username and/or Kenyan phone number.
- `POST /api/v1/wallet/recipients/resolve` resolves a username or registered phone number to a Cardspace account for recipient lookup.
- `GET /api/v1/wallet/statements?from=YYYY-MM-DD&to=YYYY-MM-DD` returns an authenticated, date-filtered statement with opening/closing balances, sent/received totals, and up to 5,000 posted transfers.

Transfer requests require an `Idempotency-Key` header. Amounts are whole Kenyan shillings (KES), between KES 1 and KES 70,000 per transfer. The ledger posts equal-and-opposite debit and credit entries in one database transaction, locks both accounts in a stable order, rejects self-transfers and insufficient balances, and prevents reuse of an idempotency key for a different request.

**Important:** This is an internal ledger foundation, not a live money service. Wallets start with a zero balance. There is currently no M-Pesa deposit/withdrawal, bank payout, cash-out, or live payment-provider settlement. Do not manually credit production wallets. Real-money funding and redemption must be integrated through an appropriately authorised payment provider and reviewed against applicable CBK requirements before public launch.


### Wallet security, disputes and operations

- Wallet transfer limits default to KES 70,000 per transfer, KES 150,000 per day and KES 500,000 per week. `GET /api/v1/wallet/limits` returns the signed-in user's limits. Administrators can set per-user values with `PUT /api/v1/admin/wallets/{userID}/limits`.
- New sign-ins are recorded as device sessions. `GET /api/v1/wallet/sessions` lists sessions and `DELETE /api/v1/wallet/sessions/{sessionID}` revokes one device. Signing out continues to revoke all sessions.
- `GET /api/v1/wallet/transfers/{transferID}/receipt` returns an account-scoped receipt. The web interface provides Print / Save as PDF.
- Users can submit and track transfer disputes with `POST /api/v1/wallet/disputes` and `GET /api/v1/wallet/disputes`. Administrators review them at `GET /api/v1/admin/wallet/disputes` and update status with `PUT /api/v1/admin/wallet/disputes/{id}`. A dispute does not automatically reverse a posted transfer. Administrators can explicitly reverse a posted transfer with `POST /api/v1/admin/wallet/transfers/{id}/reverse`. Reversals create a compensating ledger transfer, mark the original as REVERSED, and require the recipient wallet to still hold the full amount; they are audited and cannot be applied twice.
- Administrators can freeze or unfreeze a wallet with `PUT /api/v1/admin/wallets/{userID}/freeze` or `/unfreeze`. A frozen wallet cannot send or receive internal transfers.
- Simple, explainable risk signals flag transfers of KES 50,000 or more and five or more transfers in a rolling ten-minute window. Review them at `GET /api/v1/admin/wallet/risk-events`. These heuristics are signals for review, not a guarantee of fraud detection.
- `GET /api/v1/admin/wallet/reconciliation` checks posted transfers for missing or unbalanced ledger entries. Reconciliation reports inconsistencies; it does not silently modify financial records.

### Transaction PIN and notifications

- `GET /api/v1/wallet/pin` reports whether a transaction PIN is configured.
- `PUT /api/v1/wallet/pin` creates a six-digit PIN; changing an existing PIN requires the current PIN.
- Every wallet transfer requires the six-digit PIN. Five incorrect attempts trigger a 15-minute lock.
- `GET /api/v1/notifications` returns the latest 50 account-scoped notifications and unread count.
- `POST /api/v1/notifications/{id}/read` marks one notification as read; `POST /api/v1/notifications/read-all` marks all as read.
- Posted internal transfers create sender and recipient notifications in the same database transaction as the ledger entries.
- Notifications are in-app only; push and SMS delivery are not configured.
