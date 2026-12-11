package main

import (
	"context"
	"database/sql"
	"net/http"
	"regexp"
	"strings"
)

func migratePaymentIdentity(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS wallet_profiles (
		user_id BIGINT NOT NULL PRIMARY KEY,
		username VARCHAR(24) NULL UNIQUE,
		phone_number VARCHAR(16) NULL UNIQUE,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
		CONSTRAINT fk_wallet_profile_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	)`)
	return err
}

var usernamePattern = regexp.MustCompile(`^[a-z0-9_]{3,24}$`)
var kenyaPhonePattern = regexp.MustCompile(`^254[17][0-9]{8}$`)

func normalizeKenyaPhone(value string) string {
	value = strings.TrimSpace(value)
	value = strings.ReplaceAll(value, " ", "")
	value = strings.ReplaceAll(value, "-", "")
	if strings.HasPrefix(value, "+") { value = strings.TrimPrefix(value, "+") }
	if strings.HasPrefix(value, "0") && len(value) == 10 { value = "254" + value[1:] }
	return value
}

func (a *app) walletProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		var username, phone sql.NullString
		err := a.db.QueryRowContext(r.Context(), "SELECT username,phone_number FROM wallet_profiles WHERE user_id=?", uid(r)).Scan(&username,&phone)
		if err == sql.ErrNoRows { writeJSON(w,200,map[string]any{"username":"","phone_number":""}); return }
		if err != nil { writeError(w,500,"could not load wallet profile"); return }
		writeJSON(w,200,map[string]string{"username":username.String,"phone_number":phone.String})
		return
	}
	var in struct { Username string `json:"username"`; PhoneNumber string `json:"phone_number"` }
	if !decode(w,r,&in) { return }
	in.Username = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(in.Username,"@")))
	in.PhoneNumber = normalizeKenyaPhone(in.PhoneNumber)
	if in.Username != "" && !usernamePattern.MatchString(in.Username) { writeError(w,400,"username must be 3–24 characters using lowercase letters, numbers or underscores"); return }
	if in.PhoneNumber != "" && !kenyaPhonePattern.MatchString(in.PhoneNumber) { writeError(w,400,"enter a valid Kenyan mobile number, e.g. 0712345678"); return }
	_, err := a.db.ExecContext(r.Context(), `INSERT INTO wallet_profiles(user_id,username,phone_number) VALUES(?,?,?)
		ON DUPLICATE KEY UPDATE username=VALUES(username),phone_number=VALUES(phone_number)`,uid(r),nullableString(in.Username),nullableString(in.PhoneNumber))
	if err != nil { writeError(w,409,"username or phone number is already linked to another account"); return }
	writeJSON(w,200,map[string]string{"username":in.Username,"phone_number":in.PhoneNumber})
}

func nullableString(s string) any { if s == "" { return nil }; return s }

func (a *app) resolveWalletRecipient(w http.ResponseWriter, r *http.Request) {
	var in struct { Identifier string `json:"identifier"` }
	if !decode(w,r,&in) { return }
	value := strings.TrimSpace(in.Identifier)
	if value == "" || len(value) > 190 { writeError(w,400,"enter a Cardspace username or registered phone number"); return }
	var email string
	var err error
	if strings.HasPrefix(value,"@") {
		err = a.db.QueryRowContext(r.Context(), "SELECT u.email FROM wallet_profiles p JOIN users u ON u.id=p.user_id WHERE p.username=?", strings.ToLower(strings.TrimPrefix(value,"@"))).Scan(&email)
	} else {
		phone := normalizeKenyaPhone(value)
		if kenyaPhonePattern.MatchString(phone) {
			err = a.db.QueryRowContext(r.Context(), "SELECT u.email FROM wallet_profiles p JOIN users u ON u.id=p.user_id WHERE p.phone_number=?", phone).Scan(&email)
		} else {
			err = a.db.QueryRowContext(r.Context(), "SELECT u.email FROM wallet_profiles p JOIN users u ON u.id=p.user_id WHERE p.username=?", strings.ToLower(value)).Scan(&email)
		}
	}
	if err == sql.ErrNoRows { writeError(w,404,"no Cardspace account matches that username or phone number"); return }
	if err != nil { writeError(w,500,"could not resolve recipient"); return }
	writeJSON(w,200,map[string]string{"recipient_email":email})
}

func (a *app) mpesaUnavailable(w http.ResponseWriter, r *http.Request) {
	writeJSON(w,http.StatusServiceUnavailable,map[string]string{
		"status":"not_configured",
		"message":"M-Pesa is not connected yet. Configure Cardspace Daraja sandbox credentials before initiating real payment requests.",
	})
}
