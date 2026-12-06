# Card Application — Go API

A Go implementation of the Card Transaction System. It provides user registration/login, JWT-protected card management, transaction processing, transaction search and summaries. MySQL is the source of truth; Redis is an optional cache dependency and the API continues to run if Redis is unavailable.

## Requirements
- Go 1.26+
- MySQL 8+
- Redis 7+ (optional)

## Run locally
1. Create a MySQL database named `cardapp`.
2. Copy `.env.example` to `.env` and export the values in your shell. The application reads environment variables; it does not load the file itself.
3. Set `JWT_SECRET` to a random value of at least 32 characters.
4. Run:

```sh
go mod tidy
go run ./cmd/api
```

The API listens on port 8080 and automatically creates its tables on startup.

## Docker
From this directory:

```sh
docker build -t card-application-go .
```

Run with MySQL and (optionally) Redis using your preferred Compose/orchestration configuration. Set `DATABASE_ADDRESS` to the MySQL host and port reachable from the API container.

## API
All endpoints are under `/api/v1`. Send JSON and use `Authorization: Bearer <token>` for protected routes.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| POST | `/api/v1/auth/register` | Register; creates a SYSTEM CARD |
| POST | `/api/v1/auth/login` | Login |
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
- Configure a restrictive `CORS_ORIGIN` before production use.
- The legacy Python implementation remains in the repository; this Go service is isolated in `go-backend/`.
