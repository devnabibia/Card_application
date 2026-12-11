# Cardspace

Cardspace is a card and transaction management application built with Go, MySQL, and a lightweight browser interface. Users can manage card records, record transactions, review spending summaries, and submit requests for administrator approval. Administrators can manage roles, spending limits, approvals, risk alerts, and audit history.

> **Important:** Cardspace currently records and manages transaction data. It is not connected to a card network, bank, mobile-money provider, or payment processor. A transaction record in Cardspace does not move money.

## Technology

- **Backend:** Go 1.26, standard `net/http`
- **Database:** MySQL
- **Optional cache:** Redis (the API continues without Redis)
- **Authentication:** JWT bearer tokens and bcrypt password hashes
- **Frontend:** HTML, CSS, and vanilla JavaScript embedded into the Go binary
- **Hosting:** Railway

## Repository layout

```text
go-backend/
  cmd/api/
    main.go
    controls.go
    web/
      index.html
      app.js
      styles.css
```

## Requirements

- Go 1.26 or newer
- MySQL 8-compatible database
- Redis is optional
- A JWT signing secret containing at least 32 characters

## Configuration

Set the following environment variables for the API:

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_DSN` | One database option required | Full MySQL DSN. If omitted, the individual database settings below are used. |
| `DATABASE_USERNAME` | If no DSN | MySQL username |
| `DATABASE_PASSWORD` | If no DSN | MySQL password |
| `DATABASE_ADDRESS` | If no DSN | MySQL host and port, for example `127.0.0.1:3306` |
| `DATABASE_NAME` | If no DSN | Database name |
| `JWT_SECRET` | Yes | Random secret of at least 32 characters |
| `PORT` | No | HTTP port; defaults to `8080` |
| `REDIS_ADDRESS` | No | Redis host and port; Redis is optional |
| `REDIS_PASSWORD` | No | Redis password, if configured |
| `CORS_ORIGIN` | Recommended | Exact trusted frontend origin. The default is `*`; set a specific origin in production. |
| `ADMIN_EMAIL` | Optional | Email address to promote to administrator when that account exists during API startup. |

Do not commit production secrets to Git. Configure them as service environment variables in Railway or your local environment.

To generate a JWT secret locally:

```sh
openssl rand -hex 32
```

## Run locally

1. Create a MySQL database and user, then grant the user access to that database.
2. Set the required environment variables.
3. Start the API:

```sh
cd go-backend
go mod download
go run ./cmd/api
```

The API applies its database migrations at startup and serves the web interface and API from the same process. Open `http://localhost:8080` (or the port configured in `PORT`).

## Run tests

From the `go-backend` directory:

```sh
go test ./...
```

## Main API routes

All routes except registration, login, and health require an `Authorization: Bearer <token>` header.

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/health` | API and database health |
| POST | `/api/v1/auth/register` | Register an account |
| POST | `/api/v1/auth/login` | Sign in |
| GET | `/api/v1/users/me` | Current account |
| GET, POST | `/api/v1/cards` | List and create cards |
| GET, PUT, DELETE | `/api/v1/cards/{id}` | Read, update, and delete a card |
| POST | `/api/v1/cards/{id}/activate` | Activate a card |
| POST | `/api/v1/cards/{id}/deactivate` | Deactivate a card |
| GET, POST | `/api/v1/transactions` | List and record transactions |
| GET | `/api/v1/transactions/summary` | Spending summary |
| GET | `/api/v1/transactions/{id}` | Transaction details |
| GET | `/api/v1/approvals` | List the current user's approval requests |
| POST | `/api/v1/approvals` | Request approval |

Administrator routes are under `/api/v1/admin` and require the `ADMIN` role. They cover user roles, card limits, approvals, risk alerts, and audit logs.

## Security notes

- Passwords are hashed with bcrypt.
- API sessions use signed JWT bearer tokens with a 24-hour expiry.
- The API validates ownership before exposing user card and transaction records.
- HTTP server read, write, header, and idle timeouts are configured.
- Responses include basic browser security headers.
- Request JSON bodies are size-limited and reject unknown fields.
- Configure a specific `CORS_ORIGIN` for production rather than relying on the permissive local default.
- Use HTTPS in production and rotate secrets if they are exposed.

## Railway deployment

Deploy the Go API service from the `go-backend` directory (or configure the service root directory accordingly). Attach a MySQL service and provide its connection settings to the API. Set `JWT_SECRET`, `CORS_ORIGIN`, and, if required, `ADMIN_EMAIL` in the API service variables. Redis is optional.

The application runs migrations during startup. Back up the MySQL database before deploying schema changes, and verify the deployment health endpoint after each release:

```text
GET https://YOUR-API-DOMAIN/health
```

## Product status and next steps

Current capabilities include card records, activation controls, transaction records, summaries, CSV export in the browser, spending limits, approval requests, administrator controls, risk alerts, and audit history.

Before treating this as a production financial service, the next work should include persistent rate limiting for authentication, stronger session lifecycle controls, idempotency for transaction creation, comprehensive database-backed integration tests, backup/restore drills, monitoring, and a separately authorised payment-provider integration.


## PayFlow-managed customer identity

When `PAYFLOW_SERVICE_SECRET` is configured, PayFlow is the customer identity provider for the integrated experience:

- Customers register and verify their email in PayFlow, then use that same PayFlow login to open Cardspace inside the PayFlow dashboard.
- Cardspace creates or links an internal user row using the immutable Supabase user UUID. The internal row remains because Cardspace's wallet, card, notification, and audit tables use a local user key; customers do not create a second Cardspace login.
- Existing Cardspace data is retained when an account is linked by the exact verified email. The old local password is rotated and existing sessions are revoked.
- New standalone Cardspace registration is disabled while the PayFlow bridge secret is configured. Existing Cardspace administrator login remains available.
- Configure `PAYFLOW_SERVICE_SECRET` in Railway and set the exact same secret as `CARDSPACE_SERVICE_SECRET` on the PayFlow API service. Generate a random value with `openssl rand -hex 32`; do not commit it or expose it to browser code.
- The private bridge endpoint is `POST /internal/v1/payflow/dashboard`. It must only be called by the PayFlow backend over HTTPS with the service secret.

PayFlow and Cardspace continue to use separate databases and ledgers. This identity bridge does not make Cardspace wallet balances part of PayFlow's merchant balance and does not create real card-network or bank connectivity.

### PayFlow identity environment

Add `PAYFLOW_SERVICE_SECRET` to the Cardspace API environment when enabling the PayFlow bridge. It must match `CARDSPACE_SERVICE_SECRET` on the PayFlow API service and contain at least 32 random characters. Use a server secret store only; do not place it in the embedded browser app or commit the production value.
