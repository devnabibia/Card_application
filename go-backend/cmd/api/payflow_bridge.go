package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type payflowIdentityRequest struct {
	Subject string `json:"subject"`
	Email   string `json:"email"`
}

type payflowCard struct {
	ID        int64     `json:"id"`
	Label     string    `json:"label"`
	Number    string    `json:"card_no"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type payflowTransfer struct {
	ID          int64     `json:"id"`
	Reference   string    `json:"reference"`
	Direction   string    `json:"direction"`
	Amount      int64     `json:"amount"`
	Currency    string    `json:"currency"`
	Counterparty string   `json:"counterparty"`
	Memo        string    `json:"memo"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

type payflowNotification struct {
	ID        int64      `json:"id"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Message   string     `json:"message"`
	Reference string     `json:"reference"`
	ReadAt    *time.Time `json:"read_at"`
	CreatedAt time.Time  `json:"created_at"`
}

func migratePayflowIdentity(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS external_identities (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		provider VARCHAR(32) NOT NULL,
		external_subject VARCHAR(128) NOT NULL,
		user_id BIGINT NOT NULL,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE KEY unique_external_identity(provider,external_subject),
		UNIQUE KEY unique_external_user(provider,user_id),
		CONSTRAINT fk_external_identity_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	)`)
	return err
}

func (a *app) payflowDashboard(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(a.payflowSecret)
	provided := strings.TrimSpace(r.Header.Get("X-PayFlow-Service-Secret"))
	if len(secret) < 32 || len(provided) != len(secret) || subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid service credentials")
		return
	}

	var in payflowIdentityRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid identity request")
		return
	}
	in.Subject = strings.TrimSpace(in.Subject)
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Subject) != 36 || len(in.Email) > 190 {
		writeError(w, http.StatusBadRequest, "verified PayFlow identity is required")
		return
	}
	parsed, err := mail.ParseAddress(in.Email)
	if err != nil || parsed.Address != in.Email {
		writeError(w, http.StatusBadRequest, "valid email is required")
		return
	}

	userID, err := a.ensurePayflowIdentity(r.Context(), in)
	if err != nil {
		writeError(w, http.StatusConflict, "could not link PayFlow identity to Cardspace")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load Cardspace wallet")
		return
	}
	defer tx.Rollback()
	accountID, err := a.ensureWallet(ctx, tx, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not prepare Cardspace wallet")
		return
	}
	var balance int64
	var frozen bool
	var walletCreated time.Time
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT SUM(amount_signed) FROM wallet_entries WHERE account_id=?),0),is_frozen,created_at FROM wallet_accounts WHERE id=?", accountID, accountID).Scan(&balance, &frozen, &walletCreated); err != nil {
		writeError(w, http.StatusInternalServerError, "could not read Cardspace wallet")
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not load Cardspace wallet")
		return
	}

	cards := []payflowCard{}
	rows, err := a.db.QueryContext(ctx, "SELECT id,label,card_no,status,created_at FROM cards WHERE user_id=? ORDER BY created_at DESC,id DESC", userID)
	if err != nil {
		writeError(w, 500, "could not load Cardspace cards")
		return
	}
	for rows.Next() {
		var item payflowCard
		if err := rows.Scan(&item.ID, &item.Label, &item.Number, &item.Status, &item.CreatedAt); err != nil {
			rows.Close()
			writeError(w, 500, "could not read Cardspace cards")
			return
		}
		cards = append(cards, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeError(w, 500, "could not finish loading Cardspace cards")
		return
	}
	rows.Close()

	transfers := []payflowTransfer{}
	rows, err = a.db.QueryContext(ctx, `SELECT t.id,t.reference,
		CASE WHEN mine.id=t.sender_account_id THEN 'SENT' ELSE 'RECEIVED' END,
		t.amount,t.currency,
		CASE WHEN mine.id=t.sender_account_id THEN recipient_user.email ELSE sender_user.email END,
		t.memo,t.status,t.created_at
		FROM wallet_transfers t
		JOIN wallet_accounts mine ON (mine.id=t.sender_account_id OR mine.id=t.recipient_account_id) AND mine.user_id=?
		JOIN wallet_accounts sender ON sender.id=t.sender_account_id
		JOIN users sender_user ON sender_user.id=sender.user_id
		JOIN wallet_accounts recipient ON recipient.id=t.recipient_account_id
		JOIN users recipient_user ON recipient_user.id=recipient.user_id
		ORDER BY t.created_at DESC,t.id DESC LIMIT 50`, userID)
	if err != nil {
		writeError(w, 500, "could not load Cardspace wallet history")
		return
	}
	for rows.Next() {
		var item payflowTransfer
		if err := rows.Scan(&item.ID, &item.Reference, &item.Direction, &item.Amount, &item.Currency, &item.Counterparty, &item.Memo, &item.Status, &item.CreatedAt); err != nil {
			rows.Close()
			writeError(w, 500, "could not read Cardspace wallet history")
			return
		}
		transfers = append(transfers, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeError(w, 500, "could not finish Cardspace wallet history")
		return
	}
	rows.Close()

	notifications := []payflowNotification{}
	var unread int
	if err := a.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM notifications WHERE user_id=? AND read_at IS NULL", userID).Scan(&unread); err != nil {
		writeError(w, 500, "could not count Cardspace notifications")
		return
	}
	rows, err = a.db.QueryContext(ctx, "SELECT id,kind,title,message,reference,read_at,created_at FROM notifications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 30", userID)
	if err != nil {
		writeError(w, 500, "could not load Cardspace notifications")
		return
	}
	for rows.Next() {
		var item payflowNotification
		var readAt sql.NullTime
		if err := rows.Scan(&item.ID, &item.Kind, &item.Title, &item.Message, &item.Reference, &readAt, &item.CreatedAt); err != nil {
			rows.Close()
			writeError(w, 500, "could not read Cardspace notifications")
			return
		}
		if readAt.Valid {
			t := readAt.Time
			item.ReadAt = &t
		}
		notifications = append(notifications, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeError(w, 500, "could not finish Cardspace notifications")
		return
	}
	rows.Close()

	writeJSON(w, http.StatusOK, map[string]any{
		"identity": map[string]any{"provider": "payflow", "linked": true},
		"wallet": map[string]any{"id": accountID, "currency": "KES", "balance": balance, "frozen": frozen, "created_at": walletCreated},
		"cards": cards,
		"transfers": transfers,
		"notifications": map[string]any{"items": notifications, "unread_count": unread},
	})
}

func (a *app) ensurePayflowIdentity(ctx context.Context, in payflowIdentityRequest) (int64, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var userID int64
	err = tx.QueryRowContext(ctx, "SELECT user_id FROM external_identities WHERE provider='payflow' AND external_subject=? FOR UPDATE", in.Subject).Scan(&userID)
	if err == nil {
		return userID, tx.Commit()
	}
	if err != sql.ErrNoRows {
		return 0, err
	}

	err = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE email=? FOR UPDATE", in.Email).Scan(&userID)
	if err == sql.ErrNoRows {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return 0, err
		}
		hash, err := bcrypt.GenerateFromPassword(raw, bcrypt.DefaultCost)
		if err != nil {
			return 0, err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO users(email,password_hash) VALUES(?,?)", in.Email, string(hash))
		if err != nil {
			return 0, err
		}
		userID, err = result.LastInsertId()
		if err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	} else {
		// A linked account is managed by PayFlow. Rotate any old local password so
		// users cannot end up with two independent login identities.
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return 0, err
		}
		hash, err := bcrypt.GenerateFromPassword(raw, bcrypt.DefaultCost)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash=?,token_version=token_version+1 WHERE id=?", string(hash), userID); err != nil {
			return 0, err
		}
	}

	if _, err := tx.ExecContext(ctx, "UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL", userID); err != nil { return 0, err }
	if _, err := tx.ExecContext(ctx, "INSERT INTO external_identities(provider,external_subject,user_id) VALUES('payflow',?,?)", in.Subject, userID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO wallet_accounts(user_id,currency) VALUES(?,'KES')", userID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE cards SET status='ACTIVE' WHERE user_id=? AND label='SYSTEM CARD'", userID); err != nil {
		return 0, err
	}
	var cardCount int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM cards WHERE user_id=?", userID).Scan(&cardCount); err != nil {
		return 0, err
	}
	if cardCount == 0 {
		if _, err := tx.ExecContext(ctx, "INSERT INTO cards(label,card_no,status,user_id) VALUES('SYSTEM CARD',CONCAT('SYS-',LPAD(?,10,'0')),'ACTIVE',?)", userID, userID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return userID, nil
}

func (a *app) payflowIdentityHealth() string {
	if len(strings.TrimSpace(a.payflowSecret)) < 32 {
		return fmt.Sprintf("disabled: PAYFLOW_SERVICE_SECRET must contain at least 32 characters")
	}
	return "enabled"
}
