# Migrating legacy Python/MySQL data to the Go application

The Go service intentionally uses a separate database. This importer copies the legacy tables without modifying the source database.

## Before running

1. Stop writes to the old Python application for the duration of the migration.
2. Take a verified backup of the old MySQL database.
3. Create a **new, empty** MySQL database for the Go service.
4. Confirm the Go service has not already created users/cards/transactions in that target database.
5. Use a database account that can read the old schema and write to the new schema.

The importer preserves user, card, and transaction IDs; copies the existing bcrypt password hashes; maps legacy `SYSTEM_CARD` labels to `SYSTEM CARD`; converts the legacy numeric card number to a string; and retains creation/modification timestamps where supported.

## Run from PowerShell

Open a terminal in `go-backend` and set the two MySQL DSNs. Use URL-safe/driver-safe credentials and do not commit them to Git.

```powershell
$env:LEGACY_DATABASE_DSN = "legacy_user:password@tcp(OLD_DB_HOST:3306)/legacy_database?parseTime=true&loc=UTC"
$env:DATABASE_DSN = "go_user:password@tcp(NEW_DB_HOST:3306)/cardapp_go?parseTime=true&loc=UTC"
go run ./cmd/migrate-legacy
```

On Linux/macOS, export the same variables and run the same Go command.

The importer refuses to run if source and target DSNs are identical or if any target application table already contains rows. It runs the copy in one target transaction: on failure, the copied rows roll back. Run it once only.

## After migration

1. Compare the reported counts with the old database.
2. Start the Go API using the **same** target database DSN.
3. Test login with an existing account, card visibility, and transaction history.
4. Keep the old database and its backup untouched until verification is complete.
5. Only then update your app's public endpoint and retire the old Python service if desired.

## Compatibility notes

- Existing bcrypt hashes are copied unchanged so existing passwords should remain valid.
- Existing user IDs and card IDs are preserved, which also preserves transaction-to-card relationships.
- The old Redis cache is not migrated; it is disposable cache data, not the source of truth.
- The legacy schema uses integer amounts and numeric card numbers. The Go API keeps amounts as integer units and stores card numbers as text.
- This migration does not migrate active sessions/tokens.
