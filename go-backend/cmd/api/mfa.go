package main

import (
	"context"
	"log"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func migrateMFA(ctx context.Context, db *sql.DB) error {
	columns := []struct {
		name string
		definition string
	}{
		{"mfa_enabled", "TINYINT(1) NOT NULL DEFAULT 0"},
		{"mfa_secret_enc", "VARBINARY(512) NULL"},
		{"mfa_last_used_step", "BIGINT NOT NULL DEFAULT 0"},
	}
	for _, column := range columns {
		var count int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME=?", column.name).Scan(&count); err != nil {
			return fmt.Errorf("check %s column: %w", column.name, err)
		}
		if count == 0 {
			if _, err := db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN "+column.name+" "+column.definition); err != nil {
				return fmt.Errorf("add %s column: %w", column.name, err)
			}
		}
	}
	return nil
}

func (a *app) mfaCipher() (cipher.AEAD, error) {
	material := append([]byte("cardspace-mfa-secret-v1:"), a.jwtKey...)
	key := sha256.Sum256(material)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (a *app) encryptMFASecret(secret string) (string, error) {
	aead, err := a.mfaCipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, []byte(secret), nil)
	return base64.RawURLEncoding.EncodeToString(append(nonce, sealed...)), nil
}

func (a *app) decryptMFASecret(value string) (string, error) {
	encoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	aead, err := a.mfaCipher()
	if err != nil {
		return "", err
	}
	if len(encoded) < aead.NonceSize()+aead.Overhead() {
		return "", fmt.Errorf("invalid encrypted authenticator secret")
	}
	nonce, ciphertext := encoded[:aead.NonceSize()], encoded[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func newTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func totpCode(secret string, at time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("invalid authenticator secret")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := int(sum[len(sum)-1] & 0x0f)
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000), nil
}

func verifyTOTP(secret, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	for offset := -1; offset <= 1; offset++ {
		expected, err := totpCode(secret, at.Add(time.Duration(offset)*30*time.Second))
		if err == nil && hmac.Equal([]byte(expected), []byte(code)) {
			return true
		}
	}
	return false
}

func (a *app) consumeTOTP(r *http.Request, userID int64, secret, code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	currentStep := time.Now().UTC().Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		step := currentStep + offset
		expected, err := totpCode(secret, time.Unix(step*30, 0).UTC())
		if err != nil || !hmac.Equal([]byte(expected), []byte(code)) {
			continue
		}
		result, err := a.db.ExecContext(r.Context(),
			"UPDATE users SET mfa_last_used_step=? WHERE id=? AND mfa_last_used_step<?",
			step, userID, step,
		)
		if err != nil {
			log.Printf("MFA replay guard update failed for user %d: %v", userID, err)
			return false
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			log.Printf("MFA code was already used or could not be consumed for user %d (changed=%d, err=%v)", userID, changed, err)
			return false
		}
		return true
	}
	return false
}

func (a *app) setupMFA(w http.ResponseWriter, r *http.Request) {
	var email string
	var enabled bool
	if err := a.db.QueryRowContext(r.Context(), "SELECT email,mfa_enabled FROM users WHERE id=?", uid(r)).Scan(&email, &enabled); err != nil {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if enabled {
		writeError(w, http.StatusConflict, "authenticator verification is already enabled")
		return
	}
	secret, err := newTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate authenticator secret")
		return
	}
	encrypted, err := a.encryptMFASecret(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not protect authenticator secret")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), "UPDATE users SET mfa_secret_enc=?,mfa_enabled=0,mfa_last_used_step=0 WHERE id=?", encrypted, uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save authenticator setup")
		return
	}
	label := url.PathEscape("Cardspace:" + email)
	uri := "otpauth://totp/" + label + "?secret=" + secret + "&issuer=Cardspace&algorithm=SHA1&digits=6&period=30"
	writeJSON(w, http.StatusOK, map[string]string{
		"secret": secret,
		"otpauth_url": uri,
		"issuer": "Cardspace",
		"instructions": "Add this account to an authenticator app, then enter the current six-digit code to enable verification. Keep the secret private.",
	})
}

func (a *app) enableMFA(w http.ResponseWriter, r *http.Request) {
	var in struct { Code string `json:"code"` }
	if !decode(w, r, &in) { return }
	var encrypted sql.NullString
	var enabled bool
	if err := a.db.QueryRowContext(r.Context(), "SELECT mfa_secret_enc,mfa_enabled FROM users WHERE id=?", uid(r)).Scan(&encrypted, &enabled); err != nil {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if enabled {
		writeError(w, http.StatusConflict, "authenticator verification is already enabled")
		return
	}
	if !encrypted.Valid || encrypted.String == "" {
		writeError(w, http.StatusConflict, "start authenticator setup first")
		return
	}
	secret, err := a.decryptMFASecret(encrypted.String)
	if err != nil || !verifyTOTP(secret, in.Code, time.Now().UTC()) {
		writeError(w, http.StatusUnauthorized, "authenticator code is invalid")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), "UPDATE users SET mfa_enabled=1,token_version=token_version+1 WHERE id=?", uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not enable authenticator verification")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status":"enabled","message":"Authenticator verification enabled. Sign in again to use your six-digit code."})
}

func (a *app) disableMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		Code string `json:"code"`
	}
	if !decode(w, r, &in) { return }
	var hash string
	var encrypted sql.NullString
	var enabled bool
	if err := a.db.QueryRowContext(r.Context(), "SELECT password_hash,mfa_secret_enc,mfa_enabled FROM users WHERE id=?", uid(r)).Scan(&hash, &encrypted, &enabled); err != nil {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if !enabled || !encrypted.Valid {
		writeError(w, http.StatusConflict, "authenticator verification is not enabled")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "password is incorrect")
		return
	}
	secret, err := a.decryptMFASecret(encrypted.String)
	if err != nil || !a.consumeTOTP(r, uid(r), secret, in.Code) {
		writeError(w, http.StatusUnauthorized, "authenticator code is invalid")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), "UPDATE users SET mfa_enabled=0,mfa_secret_enc=NULL,mfa_last_used_step=0,token_version=token_version+1 WHERE id=?", uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not disable authenticator verification")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status":"disabled","message":"Authenticator verification disabled. Sign in again."})
}
