package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// This one-shot importer copies the legacy Python/MySQL data into an EMPTY
// Go database. It preserves IDs and bcrypt hashes so existing credentials
// continue to work. It never writes to the legacy database.
func main() {
	legacyDSN := os.Getenv("LEGACY_DATABASE_DSN")
	targetDSN := os.Getenv("DATABASE_DSN")
	if legacyDSN == "" || targetDSN == "" {
		log.Fatal("set LEGACY_DATABASE_DSN and DATABASE_DSN")
	}
	if legacyDSN == targetDSN {
		log.Fatal("source and target DSNs must be different")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	source, err := sql.Open("mysql", legacyDSN)
	if err != nil { log.Fatal(err) }
	defer source.Close()
	target, err := sql.Open("mysql", targetDSN)
	if err != nil { log.Fatal(err) }
	defer target.Close()
	if err = source.PingContext(ctx); err != nil { log.Fatalf("legacy database: %v", err) }
	if err = target.PingContext(ctx); err != nil { log.Fatalf("Go database: %v", err) }

	schema := []string{
		`CREATE TABLE IF NOT EXISTS users (id BIGINT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(190) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP)`,
		`CREATE TABLE IF NOT EXISTS cards (id BIGINT AUTO_INCREMENT PRIMARY KEY, label VARCHAR(100) NOT NULL DEFAULT 'SYSTEM CARD', card_no VARCHAR(32) NOT NULL, status ENUM('ACTIVE','PASSIVE') NOT NULL DEFAULT 'PASSIVE', user_id BIGINT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, UNIQUE KEY unique_user_card(user_id,card_no), CONSTRAINT fk_cards_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`,
		`CREATE TABLE IF NOT EXISTS transactions (id BIGINT AUTO_INCREMENT PRIMARY KEY, card_id BIGINT NOT NULL, amount BIGINT NOT NULL, description VARCHAR(200) NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT fk_transactions_card FOREIGN KEY(card_id) REFERENCES cards(id) ON DELETE CASCADE, INDEX idx_transactions_created(created_at))`,
	}
	for _, statement := range schema {
		if _, err := target.ExecContext(ctx, statement); err != nil { log.Fatalf("prepare Go schema: %v", err) }
	}
	for _, table := range []string{"users", "cards", "transactions"} {
		var count int64
		if err := target.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil { log.Fatal(err) }
		if count != 0 { log.Fatalf("target table %s is not empty (%d rows); refusing to risk overwriting data", table, count) }
	}

	tx, err := target.BeginTx(ctx, nil)
	if err != nil { log.Fatal(err) }
	defer tx.Rollback()

	userRows, err := source.QueryContext(ctx, "SELECT id,email,password,date_created,date_modified FROM users ORDER BY id")
	if err != nil { log.Fatalf("read legacy users: %v", err) }
	var users int64
	for userRows.Next() {
		var id int64
		var email, passwordHash string
		var created, updated time.Time
		if err := userRows.Scan(&id, &email, &passwordHash, &created, &updated); err != nil { userRows.Close(); log.Fatal(err) }
		if _, err := tx.ExecContext(ctx, "INSERT INTO users(id,email,password_hash,created_at,updated_at) VALUES(?,?,?,?,?)", id, email, passwordHash, created, updated); err != nil { userRows.Close(); log.Fatalf("copy user %d: %v", id, err) }
		users++
	}
	if err := userRows.Err(); err != nil { userRows.Close(); log.Fatal(err) }
	userRows.Close()

	cardRows, err := source.QueryContext(ctx, "SELECT id,label,card_no,status,user_id,date_created,date_modified FROM cards ORDER BY id")
	if err != nil { log.Fatalf("read legacy cards: %v", err) }
	var cards int64
	for cardRows.Next() {
		var id, number, userID int64
		var label, status string
		var created, updated time.Time
		if err := cardRows.Scan(&id, &label, &number, &status, &userID, &created, &updated); err != nil { cardRows.Close(); log.Fatal(err) }
		if strings.EqualFold(strings.ReplaceAll(strings.TrimSpace(label), "_", " "), "SYSTEM CARD") { label = "SYSTEM CARD" }
		status = strings.ToUpper(strings.TrimSpace(status))
		if status != "ACTIVE" && status != "PASSIVE" { cardRows.Close(); log.Fatalf("card %d has unsupported status %q", id, status) }
		if _, err := tx.ExecContext(ctx, "INSERT INTO cards(id,label,card_no,status,user_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", id, label, fmt.Sprintf("%d", number), status, userID, created, updated); err != nil { cardRows.Close(); log.Fatalf("copy card %d: %v", id, err) }
		cards++
	}
	if err := cardRows.Err(); err != nil { cardRows.Close(); log.Fatal(err) }
	cardRows.Close()

	transactionRows, err := source.QueryContext(ctx, "SELECT id,card_id,amount,description,date_created FROM transactions ORDER BY id")
	if err != nil { log.Fatalf("read legacy transactions: %v", err) }
	var transactions int64
	for transactionRows.Next() {
		var id, cardID, amount int64
		var description string
		var created time.Time
		if err := transactionRows.Scan(&id, &cardID, &amount, &description, &created); err != nil { transactionRows.Close(); log.Fatal(err) }
		if _, err := tx.ExecContext(ctx, "INSERT INTO transactions(id,card_id,amount,description,created_at) VALUES(?,?,?,?,?)", id, cardID, amount, description, created); err != nil { transactionRows.Close(); log.Fatalf("copy transaction %d: %v", id, err) }
		transactions++
	}
	if err := transactionRows.Err(); err != nil { transactionRows.Close(); log.Fatal(err) }
	transactionRows.Close()

	if err := tx.Commit(); err != nil { log.Fatalf("commit migration: %v", err) }
	fmt.Printf("Migration complete: %d users, %d cards, %d transactions copied.\n", users, cards, transactions)
	fmt.Println("Legacy database was read-only; keep its backup until the new app is verified.")
}
