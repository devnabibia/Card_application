package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/mail"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type walletAccount struct {
	ID int64 `json:"id"`
	UserID int64 `json:"user_id"`
	Currency string `json:"currency"`
	Balance int64 `json:"balance"`
	CreatedAt time.Time `json:"created_at"`
	Frozen bool `json:"frozen"`
}

type walletTransfer struct {
	ID int64 `json:"id"`
	Reference string `json:"reference"`
	Direction string `json:"direction"`
	Amount int64 `json:"amount"`
	Currency string `json:"currency"`
	Counterparty string `json:"counterparty"`
	Memo string `json:"memo"`
	Status string `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

func migrateWallet(ctx context.Context, db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS wallet_accounts (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			user_id BIGINT NOT NULL UNIQUE,
			currency CHAR(3) NOT NULL DEFAULT 'KES',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT fk_wallet_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT
		)`,
		`CREATE TABLE IF NOT EXISTS wallet_transfers (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			reference VARCHAR(40) NOT NULL UNIQUE,
			sender_account_id BIGINT NOT NULL,
			recipient_account_id BIGINT NOT NULL,
			amount BIGINT NOT NULL,
			currency CHAR(3) NOT NULL DEFAULT 'KES',
			memo VARCHAR(140) NOT NULL DEFAULT '',
			status ENUM('POSTED','REVERSED') NOT NULL DEFAULT 'POSTED',
			idempotency_key VARCHAR(100) NOT NULL,
			request_hash CHAR(64) NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE KEY unique_wallet_request(sender_account_id,idempotency_key),
			INDEX idx_wallet_sender(sender_account_id,created_at),
			INDEX idx_wallet_recipient(recipient_account_id,created_at),
			CONSTRAINT fk_wallet_transfer_sender FOREIGN KEY(sender_account_id) REFERENCES wallet_accounts(id) ON DELETE RESTRICT,
			CONSTRAINT fk_wallet_transfer_recipient FOREIGN KEY(recipient_account_id) REFERENCES wallet_accounts(id) ON DELETE RESTRICT,
			CONSTRAINT chk_wallet_transfer_amount CHECK(amount > 0)
		)`,
		`CREATE TABLE IF NOT EXISTS wallet_security (
			user_id BIGINT NOT NULL PRIMARY KEY,
			pin_hash VARCHAR(255) NOT NULL,
			failed_attempts INT NOT NULL DEFAULT 0,
			locked_until TIMESTAMP NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			CONSTRAINT fk_wallet_security_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS notifications (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			user_id BIGINT NOT NULL,
			kind VARCHAR(40) NOT NULL,
			title VARCHAR(120) NOT NULL,
			message VARCHAR(255) NOT NULL,
			reference VARCHAR(40) NOT NULL DEFAULT '',
			read_at TIMESTAMP NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			INDEX idx_notifications_user_created(user_id,created_at),
			INDEX idx_notifications_user_read(user_id,read_at),
			CONSTRAINT fk_notification_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS wallet_entries (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			transfer_id BIGINT NOT NULL,
			account_id BIGINT NOT NULL,
			amount_signed BIGINT NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE KEY unique_wallet_posting(transfer_id,account_id),
			INDEX idx_wallet_entries_account(account_id,created_at),
			CONSTRAINT fk_wallet_entry_transfer FOREIGN KEY(transfer_id) REFERENCES wallet_transfers(id) ON DELETE RESTRICT,
			CONSTRAINT fk_wallet_entry_account FOREIGN KEY(account_id) REFERENCES wallet_accounts(id) ON DELETE RESTRICT
		)`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil { return err }
	}
	return nil
}

func (a *app) ensureWallet(ctx context.Context, tx *sql.Tx, userID int64) (int64, error) {
	if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO wallet_accounts(user_id,currency) VALUES(?,'KES')", userID); err != nil { return 0, err }
	var id int64
	err := tx.QueryRowContext(ctx, "SELECT id FROM wallet_accounts WHERE user_id=?", userID).Scan(&id)
	return id, err
}

func (a *app) walletBalance(w http.ResponseWriter, r *http.Request) {
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil { writeError(w, 500, "could not load wallet"); return }
	defer tx.Rollback()
	accountID, err := a.ensureWallet(r.Context(), tx, uid(r))
	if err != nil { writeError(w, 500, "could not prepare wallet account"); return }
	var balance int64
	if err := tx.QueryRowContext(r.Context(), "SELECT COALESCE(SUM(amount_signed),0) FROM wallet_entries WHERE account_id=?", accountID).Scan(&balance); err != nil {
		writeError(w, 500, "could not calculate wallet balance"); return
	}
	var created time.Time
	var frozen bool
	if err := tx.QueryRowContext(r.Context(), "SELECT created_at,is_frozen FROM wallet_accounts WHERE id=?", accountID).Scan(&created,&frozen); err != nil {
		writeError(w, 500, "could not read wallet account"); return
	}
	if err := tx.Commit(); err != nil { writeError(w, 500, "could not load wallet"); return }
	writeJSON(w, 200, walletAccount{ID:accountID, UserID:uid(r), Currency:"KES", Balance:balance, CreatedAt:created, Frozen:frozen})
}

func (a *app) sendWalletTransfer(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RecipientEmail string `json:"recipient_email"`
		RecipientIdentifier string `json:"recipient_identifier"`
		Amount int64 `json:"amount"`
		Memo string `json:"memo"`
		PIN string `json:"pin"`
}
	if !decode(w, r, &in) { return }
	if err := a.verifyWalletPIN(r.Context(), uid(r), in.PIN); err != nil { writeError(w, http.StatusUnauthorized, err.Error()); return }
	in.RecipientEmail = strings.ToLower(strings.TrimSpace(in.RecipientEmail))
	in.RecipientIdentifier = strings.TrimSpace(in.RecipientIdentifier)
	in.Memo = strings.TrimSpace(in.Memo)
	identifier := in.RecipientIdentifier
	if identifier == "" { identifier = in.RecipientEmail }
	if identifier == "" || len(identifier) > 190 {
		writeError(w, 400, "a recipient email, username or registered phone number is required"); return
	}
	if in.Amount < 1 || in.Amount > 70000 {
		writeError(w, 400, "amount must be between KES 1 and KES 70,000"); return
	}
	if len(in.Memo) > 140 { writeError(w, 400, "memo must be 140 characters or fewer"); return }
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" || len(key) > 100 { writeError(w, 400, "a unique Idempotency-Key header is required"); return }

	var recipientUserID int64
	var lookupErr error
	if strings.Contains(identifier, "@") && !strings.HasPrefix(identifier, "@") {
		normalizedEmail := strings.ToLower(identifier)
		parsed, emailErr := mail.ParseAddress(normalizedEmail)
		if emailErr != nil || parsed.Address != normalizedEmail {
			writeError(w, 400, "enter a valid email, username or registered phone number"); return
		}
		lookupErr = a.db.QueryRowContext(r.Context(), "SELECT id FROM users WHERE email=?", normalizedEmail).Scan(&recipientUserID)
	} else {
		phone := normalizeKenyaPhone(identifier)
		if kenyaPhonePattern.MatchString(phone) {
			lookupErr = a.db.QueryRowContext(r.Context(), "SELECT user_id FROM wallet_profiles WHERE phone_number=?", phone).Scan(&recipientUserID)
		} else {
			username := strings.ToLower(strings.TrimPrefix(identifier, "@"))
			if !usernamePattern.MatchString(username) {
				writeError(w, 400, "enter a valid email, username or registered Kenyan phone number"); return
			}
			lookupErr = a.db.QueryRowContext(r.Context(), "SELECT user_id FROM wallet_profiles WHERE username=?", username).Scan(&recipientUserID)
		}
	}
	if lookupErr != nil {
		if lookupErr == sql.ErrNoRows { writeError(w, 404, "no Cardspace account matches that recipient"); return }
		writeError(w, 500, "could not find recipient"); return
	}
	if recipientUserID == uid(r) { writeError(w, 400, "you cannot transfer money to your own wallet"); return }

	hashInput := fmt.Sprintf("%d|%d|KES|%s", recipientUserID, in.Amount, in.Memo)
	sum := sha256.Sum256([]byte(hashInput))
	requestHash := hex.EncodeToString(sum[:])

	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil { writeError(w, 500, "could not start transfer"); return }
	defer tx.Rollback()

	senderAccountID, err := a.ensureWallet(r.Context(), tx, uid(r))
	if err != nil { writeError(w, 500, "could not prepare sender wallet"); return }
	recipientAccountID, err := a.ensureWallet(r.Context(), tx, recipientUserID)
	if err != nil { writeError(w, 500, "could not prepare recipient wallet"); return }

	// Lock both account rows in a stable order so opposite-direction transfers cannot deadlock.
	accountIDs := []int64{senderAccountID, recipientAccountID}
	sort.Slice(accountIDs, func(i, j int) bool { return accountIDs[i] < accountIDs[j] })
	for _, accountID := range accountIDs {
		var lockedID int64
		if err := tx.QueryRowContext(r.Context(), "SELECT id FROM wallet_accounts WHERE id=? FOR UPDATE", accountID).Scan(&lockedID); err != nil {
			writeError(w, 500, "could not lock wallet accounts"); return
		}
	}
	var senderFrozen, recipientFrozen bool
	if err := tx.QueryRowContext(r.Context(), "SELECT is_frozen FROM wallet_accounts WHERE id=?", senderAccountID).Scan(&senderFrozen); err != nil {
		writeError(w,500,"could not verify sender wallet status"); return
	}
	if err := tx.QueryRowContext(r.Context(), "SELECT is_frozen FROM wallet_accounts WHERE id=?", recipientAccountID).Scan(&recipientFrozen); err != nil {
		writeError(w,500,"could not verify recipient wallet status"); return
	}
	if senderFrozen { writeError(w,http.StatusForbidden,"your wallet is frozen; transfers are disabled"); return }
	if recipientFrozen { writeError(w,http.StatusConflict,"the recipient wallet is temporarily unable to receive transfers"); return }

	var existingID int64
	var existingHash string
	err = tx.QueryRowContext(r.Context(), "SELECT id,request_hash FROM wallet_transfers WHERE sender_account_id=? AND idempotency_key=?", senderAccountID, key).Scan(&existingID, &existingHash)
	if err == nil {
		if existingHash != requestHash { writeError(w, 409, "Idempotency-Key was already used for a different transfer"); return }
		if err := tx.Commit(); err != nil { writeError(w, 500, "could not confirm previous transfer"); return }
		a.writeWalletTransfer(w, r, existingID, uid(r), http.StatusOK)
		return
	}
	if err != sql.ErrNoRows { writeError(w, 500, "could not check transfer request key"); return }

	if err := checkWalletTransferLimits(r.Context(), tx, uid(r), senderAccountID, in.Amount); err != nil {
		writeError(w,http.StatusConflict,err.Error()); return
	}
	var balance int64
	if err := tx.QueryRowContext(r.Context(), "SELECT COALESCE(SUM(amount_signed),0) FROM wallet_entries WHERE account_id=?", senderAccountID).Scan(&balance); err != nil {
		writeError(w, 500, "could not check wallet balance"); return
	}
	if balance < in.Amount { writeError(w, 409, "insufficient wallet balance"); return }

	reference := fmt.Sprintf("CS-%d-%d", time.Now().UTC().Unix(), time.Now().UTC().Nanosecond())
	result, err := tx.ExecContext(r.Context(), `INSERT INTO wallet_transfers(reference,sender_account_id,recipient_account_id,amount,currency,memo,status,idempotency_key,request_hash)
		VALUES(?,?,?,?,'KES',?,'POSTED',?,?)`, reference, senderAccountID, recipientAccountID, in.Amount, in.Memo, key, requestHash)
	if err != nil { writeError(w, 409, "transfer could not be created; retry with a new Idempotency-Key"); return }
	transferID, err := result.LastInsertId()
	if err != nil { writeError(w, 500, "could not identify transfer"); return }
	if _, err := tx.ExecContext(r.Context(), "INSERT INTO wallet_entries(transfer_id,account_id,amount_signed) VALUES(?,?,?)", transferID, senderAccountID, -in.Amount); err != nil {
		writeError(w, 500, "could not post sender ledger entry"); return
	}
	if _, err := tx.ExecContext(r.Context(), "INSERT INTO wallet_entries(transfer_id,account_id,amount_signed) VALUES(?,?,?)", transferID, recipientAccountID, in.Amount); err != nil {
		writeError(w, 500, "could not post recipient ledger entry"); return
	}
	if err := a.walletRiskCheck(r.Context(),tx,uid(r),transferID,senderAccountID,in.Amount); err != nil {
		writeError(w,500,"could not evaluate transfer risk"); return
	}
	if _, err := tx.ExecContext(r.Context(), `INSERT INTO notifications(user_id,kind,title,message,reference) VALUES(?,?,?,?,?),(?,?,?,?,?)`,
		uid(r), "WALLET_TRANSFER_SENT", "Transfer sent", fmt.Sprintf("You sent KES %d to a Cardspace user.", in.Amount), reference,
		recipientUserID, "WALLET_TRANSFER_RECEIVED", "Money received", fmt.Sprintf("You received KES %d from a Cardspace user.", in.Amount), reference); err != nil {
		writeError(w, 500, "could not create transfer notifications"); return
	}
	if err := tx.Commit(); err != nil { writeError(w, 500, "transfer could not be committed"); return }
	a.audit(r, "WALLET_TRANSFER_POSTED", "WALLET_TRANSFER", transferID, fmt.Sprintf(`{"amount":%d,"currency":"KES","reference":%q}`, in.Amount, reference))
	a.writeWalletTransfer(w, r, transferID, uid(r), http.StatusCreated)
}

func (a *app) writeWalletTransfer(w http.ResponseWriter, r *http.Request, transferID, viewerID int64, status int) {
	var item walletTransfer
	err := a.db.QueryRowContext(r.Context(), `SELECT t.id,t.reference,
		CASE WHEN t.sender_account_id=viewer.id THEN 'SENT' ELSE 'RECEIVED' END,
		t.amount,t.currency,
		CASE WHEN t.sender_account_id=viewer.id THEN COALESCE(NULLIF(recipient_profile.username,''), recipient_profile.phone_number, recipient_user.email) ELSE COALESCE(NULLIF(sender_profile.username,''), sender_profile.phone_number, sender_user.email) END,
		t.memo,t.status,t.created_at
		FROM wallet_transfers t
		JOIN wallet_accounts viewer ON (viewer.id=t.sender_account_id OR viewer.id=t.recipient_account_id) AND viewer.user_id=?
		JOIN wallet_accounts sender ON sender.id=t.sender_account_id
		JOIN users sender_user ON sender_user.id=sender.user_id
		JOIN wallet_accounts recipient ON recipient.id=t.recipient_account_id
		JOIN users recipient_user ON recipient_user.id=recipient.user_id
		LEFT JOIN wallet_profiles sender_profile ON sender_profile.user_id=sender.user_id
		LEFT JOIN wallet_profiles recipient_profile ON recipient_profile.user_id=recipient.user_id
		WHERE t.id=? LIMIT 1`, viewerID, transferID).Scan(&item.ID,&item.Reference,&item.Direction,&item.Amount,&item.Currency,&item.Counterparty,&item.Memo,&item.Status,&item.CreatedAt)
	if err != nil { writeError(w, 500, "transfer was posted but could not be loaded"); return }
	writeJSON(w, status, item)
}

type walletStatement struct {
	From string `json:"from"`
	To string `json:"to"`
	OpeningBalance int64 `json:"opening_balance"`
	TotalSent int64 `json:"total_sent"`
	TotalReceived int64 `json:"total_received"`
	ClosingBalance int64 `json:"closing_balance"`
	Transactions []walletTransfer `json:"transactions"`
}

func (a *app) walletStatement(w http.ResponseWriter, r *http.Request) {
	from := strings.TrimSpace(r.URL.Query().Get("from"))
	to := strings.TrimSpace(r.URL.Query().Get("to"))
	start, err := time.Parse("2006-01-02", from)
	if err != nil { writeError(w, 400, "from must use YYYY-MM-DD"); return }
	end, err := time.Parse("2006-01-02", to)
	if err != nil { writeError(w, 400, "to must use YYYY-MM-DD"); return }
	if end.Before(start) { writeError(w, 400, "to must be on or after from"); return }
	if end.Sub(start) > 366*24*time.Hour { writeError(w, 400, "statement range cannot exceed 366 days"); return }
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil { writeError(w, 500, "could not prepare wallet statement"); return }
	defer tx.Rollback()
	accountID, err := a.ensureWallet(r.Context(), tx, uid(r))
	if err != nil { writeError(w, 500, "could not prepare wallet statement"); return }
	if err := tx.Commit(); err != nil { writeError(w, 500, "could not prepare wallet statement"); return }
	var out walletStatement
	out.From, out.To = from, to
	if err := a.db.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(amount_signed),0) FROM wallet_entries e
		JOIN wallet_transfers t ON t.id=e.transfer_id WHERE e.account_id=? AND t.status='POSTED' AND t.created_at < ?`, accountID, start).Scan(&out.OpeningBalance); err != nil {
		writeError(w, 500, "could not calculate opening balance"); return
	}
	if err := a.db.QueryRowContext(r.Context(), `SELECT
		COALESCE(SUM(CASE WHEN t.sender_account_id=? THEN t.amount ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN t.recipient_account_id=? THEN t.amount ELSE 0 END),0)
		FROM wallet_transfers t WHERE (t.sender_account_id=? OR t.recipient_account_id=?)
		AND t.status='POSTED' AND t.created_at >= ? AND t.created_at < DATE_ADD(?, INTERVAL 1 DAY)`,
		accountID, accountID, accountID, accountID, start, end).Scan(&out.TotalSent,&out.TotalReceived); err != nil {
		writeError(w, 500, "could not calculate statement totals"); return
	}
	out.ClosingBalance = out.OpeningBalance - out.TotalSent + out.TotalReceived
	rows, err := a.db.QueryContext(r.Context(), `SELECT t.id,t.reference,
		CASE WHEN mine.id=t.sender_account_id THEN 'SENT' ELSE 'RECEIVED' END,
		t.amount,t.currency,
		CASE WHEN mine.id=t.sender_account_id THEN COALESCE(NULLIF(recipient_profile.username,''), recipient_profile.phone_number, recipient_user.email) ELSE COALESCE(NULLIF(sender_profile.username,''), sender_profile.phone_number, sender_user.email) END,
		t.memo,t.status,t.created_at
		FROM wallet_transfers t
		JOIN wallet_accounts mine ON (mine.id=t.sender_account_id OR mine.id=t.recipient_account_id) AND mine.user_id=?
		JOIN wallet_accounts sender ON sender.id=t.sender_account_id
		JOIN users sender_user ON sender_user.id=sender.user_id
		JOIN wallet_accounts recipient ON recipient.id=t.recipient_account_id
		JOIN users recipient_user ON recipient_user.id=recipient.user_id
		LEFT JOIN wallet_profiles sender_profile ON sender_profile.user_id=sender.user_id
		LEFT JOIN wallet_profiles recipient_profile ON recipient_profile.user_id=recipient.user_id
		WHERE t.status='POSTED' AND t.created_at >= ? AND t.created_at < DATE_ADD(?, INTERVAL 1 DAY)
		ORDER BY t.created_at ASC,t.id ASC LIMIT 5000`, uid(r), start, end)
	if err != nil { writeError(w, 500, "could not load statement transactions"); return }
	defer rows.Close()
	out.Transactions = []walletTransfer{}
	for rows.Next() {
		var item walletTransfer
		if err := rows.Scan(&item.ID,&item.Reference,&item.Direction,&item.Amount,&item.Currency,&item.Counterparty,&item.Memo,&item.Status,&item.CreatedAt); err != nil {
			writeError(w, 500, "could not read statement transactions"); return
		}
		out.Transactions = append(out.Transactions,item)
	}
	if err := rows.Err(); err != nil { writeError(w, 500, "could not finish statement"); return }
	writeJSON(w,200,out)
}

func (a *app) walletHistory(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT t.id,t.reference,
		CASE WHEN mine.id=t.sender_account_id THEN 'SENT' ELSE 'RECEIVED' END,
		t.amount,t.currency,
		CASE WHEN mine.id=t.sender_account_id THEN COALESCE(NULLIF(recipient_profile.username,''), recipient_profile.phone_number, recipient_user.email) ELSE COALESCE(NULLIF(sender_profile.username,''), sender_profile.phone_number, sender_user.email) END,
		t.memo,t.status,t.created_at
		FROM wallet_transfers t
		JOIN wallet_accounts mine ON (mine.id=t.sender_account_id OR mine.id=t.recipient_account_id) AND mine.user_id=?
		JOIN wallet_accounts sender ON sender.id=t.sender_account_id
		JOIN users sender_user ON sender_user.id=sender.user_id
		JOIN wallet_accounts recipient ON recipient.id=t.recipient_account_id
		JOIN users recipient_user ON recipient_user.id=recipient.user_id
		LEFT JOIN wallet_profiles sender_profile ON sender_profile.user_id=sender.user_id
		LEFT JOIN wallet_profiles recipient_profile ON recipient_profile.user_id=recipient.user_id
		ORDER BY t.created_at DESC,t.id DESC LIMIT 100`, uid(r))
	if err != nil { writeError(w, 500, "could not load wallet history"); return }
	defer rows.Close()
	out := []walletTransfer{}
	for rows.Next() {
		var item walletTransfer
		if err := rows.Scan(&item.ID,&item.Reference,&item.Direction,&item.Amount,&item.Currency,&item.Counterparty,&item.Memo,&item.Status,&item.CreatedAt); err != nil {
			writeError(w, 500, "could not read wallet history"); return
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil { writeError(w, 500, "could not finish wallet history"); return }
	writeJSON(w, 200, out)
}


type walletNotification struct {
	ID int64 `json:"id"`
	Kind string `json:"kind"`
	Title string `json:"title"`
	Message string `json:"message"`
	Reference string `json:"reference"`
	ReadAt *time.Time `json:"read_at"`
	CreatedAt time.Time `json:"created_at"`
}
func validTransactionPIN(pin string) bool {
	if len(pin) != 6 { return false }
	for _, digit := range pin { if digit < '0' || digit > '9' { return false } }
	return true
}
func (a *app) walletPIN(w http.ResponseWriter, r *http.Request) {
	userID := uid(r)
	if r.Method == http.MethodGet {
		var exists bool
		if err := a.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM wallet_security WHERE user_id=?)", userID).Scan(&exists); err != nil { writeError(w, 500, "could not check transaction PIN"); return }
		writeJSON(w, 200, map[string]bool{"has_pin": exists}); return
	}
	var in struct { PIN string `json:"pin"`; CurrentPIN string `json:"current_pin"` }
	if !decode(w, r, &in) { return }
	if !validTransactionPIN(in.PIN) { writeError(w, 400, "transaction PIN must contain exactly six digits"); return }
	var existingHash string
	err := a.db.QueryRowContext(r.Context(), "SELECT pin_hash FROM wallet_security WHERE user_id=?", userID).Scan(&existingHash)
	if err == nil {
		if verifyErr := a.verifyWalletPIN(r.Context(), userID, in.CurrentPIN); verifyErr != nil { writeError(w, 401, verifyErr.Error()); return }
	} else if err != sql.ErrNoRows { writeError(w, 500, "could not verify current transaction PIN"); return }
	hash, err := bcrypt.GenerateFromPassword([]byte(in.PIN), bcrypt.DefaultCost)
	if err != nil { writeError(w, 500, "could not secure transaction PIN"); return }
	_, err = a.db.ExecContext(r.Context(), `INSERT INTO wallet_security(user_id,pin_hash,failed_attempts,locked_until) VALUES(?,?,0,NULL)
		ON DUPLICATE KEY UPDATE pin_hash=VALUES(pin_hash),failed_attempts=0,locked_until=NULL`, userID, string(hash))
	if err != nil { writeError(w, 500, "could not save transaction PIN"); return }
	writeJSON(w, 200, map[string]string{"status":"saved","message":"Transaction PIN saved"})
}
func (a *app) verifyWalletPIN(ctx context.Context, userID int64, pin string) error {
	if !validTransactionPIN(pin) { return fmt.Errorf("enter your six-digit transaction PIN") }
	tx, err := a.db.BeginTx(ctx, nil); if err != nil { return fmt.Errorf("could not verify transaction PIN") }; defer tx.Rollback()
	var hash string; var attempts int; var lockedUntil sql.NullTime
	err = tx.QueryRowContext(ctx, "SELECT pin_hash,failed_attempts,locked_until FROM wallet_security WHERE user_id=? FOR UPDATE", userID).Scan(&hash,&attempts,&lockedUntil)
	if err == sql.ErrNoRows { return fmt.Errorf("set up a transaction PIN in Account Security before sending money") }
	if err != nil { return fmt.Errorf("could not verify transaction PIN") }
	if lockedUntil.Valid && lockedUntil.Time.After(time.Now().UTC()) { return fmt.Errorf("transaction PIN is temporarily locked after repeated incorrect attempts; try again in 15 minutes") }
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pin)) != nil {
		attempts++
		if attempts >= 5 { _, err = tx.ExecContext(ctx, "UPDATE wallet_security SET failed_attempts=0,locked_until=DATE_ADD(UTC_TIMESTAMP(), INTERVAL 15 MINUTE) WHERE user_id=?", userID)
		} else { _, err = tx.ExecContext(ctx, "UPDATE wallet_security SET failed_attempts=? WHERE user_id=?", attempts, userID) }
		if err != nil { return fmt.Errorf("could not record transaction PIN attempt") }
		if err = tx.Commit(); err != nil { return fmt.Errorf("could not verify transaction PIN") }
		return fmt.Errorf("incorrect transaction PIN")
	}
	if _, err = tx.ExecContext(ctx, "UPDATE wallet_security SET failed_attempts=0,locked_until=NULL WHERE user_id=?", userID); err != nil { return fmt.Errorf("could not reset transaction PIN attempts") }
	return tx.Commit()
}
func (a *app) listNotifications(w http.ResponseWriter, r *http.Request) {
	var unread int
	if err := a.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM notifications WHERE user_id=? AND read_at IS NULL", uid(r)).Scan(&unread); err != nil { writeError(w, 500, "could not count notifications"); return }
	rows, err := a.db.QueryContext(r.Context(), "SELECT id,kind,title,message,reference,read_at,created_at FROM notifications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 50", uid(r))
	if err != nil { writeError(w, 500, "could not load notifications"); return }; defer rows.Close()
	items := []walletNotification{}
	for rows.Next() {
		var item walletNotification; var readAt sql.NullTime
		if err := rows.Scan(&item.ID,&item.Kind,&item.Title,&item.Message,&item.Reference,&readAt,&item.CreatedAt); err != nil { writeError(w, 500, "could not read notifications"); return }
		if readAt.Valid { t := readAt.Time; item.ReadAt = &t }; items = append(items,item)
	}
	if err := rows.Err(); err != nil { writeError(w, 500, "could not finish notifications"); return }
	writeJSON(w, 200, map[string]any{"items":items,"unread_count":unread})
}
func (a *app) markNotificationRead(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w,r); if !ok { return }
	result, err := a.db.ExecContext(r.Context(), "UPDATE notifications SET read_at=COALESCE(read_at,UTC_TIMESTAMP()) WHERE id=? AND user_id=?", id, uid(r))
	if err != nil { writeError(w, 500, "could not update notification"); return }
	changed, _ := result.RowsAffected(); if changed == 0 { writeError(w, 404, "notification not found"); return }
	writeJSON(w, 200, map[string]string{"status":"read"})
}
func (a *app) markAllNotificationsRead(w http.ResponseWriter, r *http.Request) {
	if _, err := a.db.ExecContext(r.Context(), "UPDATE notifications SET read_at=UTC_TIMESTAMP() WHERE user_id=? AND read_at IS NULL", uid(r)); err != nil { writeError(w, 500, "could not mark notifications as read"); return }
	writeJSON(w, 200, map[string]string{"status":"read"})
}
