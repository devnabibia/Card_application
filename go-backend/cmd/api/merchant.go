package main

import (
	"bytes"
	"context"
	"database/sql"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

type merchantProfile struct {
	ID int64 `json:"id"`
	UserID int64 `json:"user_id"`
	BusinessName string `json:"business_name"`
	MerchantCode string `json:"merchant_code"`
	QRPayload string `json:"qr_payload"`
	CreatedAt time.Time `json:"created_at"`
}

func migrateMerchantPayments(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS merchant_profiles (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		user_id BIGINT NOT NULL UNIQUE,
		business_name VARCHAR(100) NOT NULL,
		merchant_code VARCHAR(24) NOT NULL UNIQUE,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		CONSTRAINT fk_merchant_profile_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT
	)`)
	return err
}

func merchantCode() (string, error) {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil { return "", err }
	return "PF-" + strings.ToUpper(hex.EncodeToString(raw)), nil
}

func (a *app) merchantMe(w http.ResponseWriter, r *http.Request) {
	var item merchantProfile
	err := a.db.QueryRowContext(r.Context(), `SELECT id,user_id,business_name,merchant_code,created_at
		FROM merchant_profiles WHERE user_id=?`, uid(r)).Scan(&item.ID,&item.UserID,&item.BusinessName,&item.MerchantCode,&item.CreatedAt)
	if err == sql.ErrNoRows { writeJSON(w,http.StatusOK,map[string]any{"merchant":nil}); return }
	if err != nil { writeError(w,500,"could not load merchant profile"); return }
	item.QRPayload = "PAYFLOW-MERCHANT:" + item.MerchantCode
	writeJSON(w,http.StatusOK,map[string]any{"merchant":item})
}

func (a *app) registerMerchant(w http.ResponseWriter, r *http.Request) {
	var in struct { BusinessName string `json:"business_name"` }
	if !decode(w,r,&in) { return }
	in.BusinessName = strings.TrimSpace(in.BusinessName)
	if len(in.BusinessName) < 2 || len(in.BusinessName) > 100 {
		writeError(w,400,"business name must contain 2–100 characters"); return
	}
	var existing merchantProfile
	err := a.db.QueryRowContext(r.Context(), `SELECT id,user_id,business_name,merchant_code,created_at
		FROM merchant_profiles WHERE user_id=?`, uid(r)).Scan(&existing.ID,&existing.UserID,&existing.BusinessName,&existing.MerchantCode,&existing.CreatedAt)
	if err == nil {
		existing.QRPayload = "PAYFLOW-MERCHANT:" + existing.MerchantCode
		writeJSON(w,http.StatusOK,map[string]any{"merchant":existing}); return
	}
	if err != sql.ErrNoRows { writeError(w,500,"could not check merchant profile"); return }
	code, err := merchantCode()
	if err != nil { writeError(w,500,"could not create merchant code"); return }
	tx, err := a.db.BeginTx(r.Context(),nil)
	if err != nil { writeError(w,500,"could not create merchant account"); return }
	defer tx.Rollback()
	if _, err := a.ensureWallet(r.Context(),tx,uid(r)); err != nil { writeError(w,500,"could not prepare merchant wallet"); return }
	result, err := tx.ExecContext(r.Context(), `INSERT INTO merchant_profiles(user_id,business_name,merchant_code) VALUES(?,?,?)`,uid(r),in.BusinessName,code)
	if err != nil { writeError(w,409,"merchant account could not be created; refresh and try again"); return }
	id, err := result.LastInsertId()
	if err != nil { writeError(w,500,"could not identify merchant account"); return }
	if err := tx.Commit(); err != nil { writeError(w,500,"could not finish merchant registration"); return }
	item := merchantProfile{ID:id,UserID:uid(r),BusinessName:in.BusinessName,MerchantCode:code,QRPayload:"PAYFLOW-MERCHANT:"+code,CreatedAt:time.Now().UTC()}
	a.audit(r,"MERCHANT_REGISTERED","MERCHANT",id,"{}")
	writeJSON(w,http.StatusCreated,map[string]any{"merchant":item})
}

func (a *app) resolveMerchant(w http.ResponseWriter, r *http.Request) {
	var in struct { MerchantCode string `json:"merchant_code"` }
	if !decode(w,r,&in) { return }
	code := strings.ToUpper(strings.TrimSpace(in.MerchantCode))
	if len(code) != 15 || !strings.HasPrefix(code,"PF-") {
		writeError(w,400,"enter a valid merchant code"); return
	}
	var item struct {
		BusinessName string `json:"business_name"`
		MerchantCode string `json:"merchant_code"`
	}
	err := a.db.QueryRowContext(r.Context(),`SELECT business_name,merchant_code FROM merchant_profiles WHERE merchant_code=?`,code).Scan(&item.BusinessName,&item.MerchantCode)
	if err == sql.ErrNoRows { writeError(w,404,"merchant account not found"); return }
	if err != nil { writeError(w,500,"could not find merchant account"); return }
	writeJSON(w,http.StatusOK,item)
}

func (a *app) payMerchant(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MerchantCode string `json:"merchant_code"`
		Amount int64 `json:"amount"`
		Memo string `json:"memo"`
		PIN string `json:"pin"`
	}
	if !decode(w,r,&in) { return }
	code := strings.ToUpper(strings.TrimSpace(in.MerchantCode))
	if len(code) != 15 || !strings.HasPrefix(code,"PF-") {
		writeError(w,400,"enter a valid merchant code"); return
	}
	if in.Amount < 1 || in.Amount > 70000 { writeError(w,400,"amount must be between KES 1 and KES 70,000"); return }
	if strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" { writeError(w,400,"a unique Idempotency-Key header is required"); return }
	var merchantUserID int64
	var merchantEmail string
	err := a.db.QueryRowContext(r.Context(),`SELECT m.user_id,u.email FROM merchant_profiles m JOIN users u ON u.id=m.user_id WHERE m.merchant_code=?`,code).Scan(&merchantUserID,&merchantEmail)
	if err == sql.ErrNoRows { writeError(w,404,"merchant account not found"); return }
	if err != nil { writeError(w,500,"could not load merchant account"); return }
	if merchantUserID == uid(r) { writeError(w,400,"you cannot pay your own merchant account"); return }
	memo := strings.TrimSpace(in.Memo)
	if memo == "" { memo = "Merchant payment" } else if len(memo) <= 120 { memo = "Merchant payment: " + memo }
	payload, err := json.Marshal(map[string]any{
		"recipient_email": merchantEmail,
		"amount": in.Amount,
		"memo": memo,
		"pin": in.PIN,
	})
	if err != nil { writeError(w,500,"could not prepare merchant payment"); return }
	proxyRequest := r.Clone(r.Context())
	proxyRequest.Body = io.NopCloser(bytes.NewReader(payload))
	proxyRequest.ContentLength = int64(len(payload))
	proxyRequest.Header = r.Header.Clone()
	a.sendWalletTransfer(w,proxyRequest)
}
