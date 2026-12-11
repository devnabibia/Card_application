package main

import (
	"context"
	"database/sql"
	cryptorand "crypto/rand"
	"encoding/hex"
	"database/sql"
	"encoding/json"
	"errors"
	"embed"
	"io/fs"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

//go:embed web/*
var webFiles embed.FS

const summaryCacheTTL = 30 * time.Second

func summaryCacheKey(userID int64) string { return fmt.Sprintf("summary:%d", userID) }

type app struct {
	db *sql.DB
	cache *redis.Client
	jwtKey []byte
	authLimiter *rateLimiter
	payflowSecret string
	customerHandler http.Handler
}

type claims struct {
	UserID int64 `json:"user_id"`
	TokenVersion int64 `json:"token_version"`
	SessionID string `json:"session_id,omitempty"`
	jwt.RegisteredClaims
}

type user struct {
	ID int64 `json:"id"`
	Email string `json:"email"`
	Role string `json:"role"`
	CreatedAt time.Time `json:"date_created"`
	UpdatedAt time.Time `json:"date_modified"`
	MFAEnabled bool `json:"mfa_enabled"`
}

type card struct {
	ID int64 `json:"id"`
	Label string `json:"label"`
	Number string `json:"card_no"`
	Status string `json:"status"`
	UserID int64 `json:"user_id"`
	CreatedAt time.Time `json:"date_created"`
	UpdatedAt time.Time `json:"date_modified"`
}

type transaction struct {
	ID int64 `json:"id"`
	CardID int64 `json:"card_id"`
	Amount int64 `json:"amount"`
	Description string `json:"description"`
	CreatedAt time.Time `json:"date_created"`
}

func main() {
	dsn := env("DATABASE_DSN", "")
	if dsn == "" {
		cfg := mysql.Config{User:env("DATABASE_USERNAME","user"), Passwd:env("DATABASE_PASSWORD","password"), Net:"tcp", Addr:env("DATABASE_ADDRESS","127.0.0.1:3306"), DBName:env("DATABASE_NAME","cardapp_go"), ParseTime:true, Loc:time.UTC, Collation:"utf8mb4_unicode_ci"}
		dsn = cfg.FormatDSN()
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil { log.Fatal(err) }
	db.SetMaxOpenConns(20); db.SetMaxIdleConns(5); db.SetConnMaxLifetime(5*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second); defer cancel()
	if err = db.PingContext(ctx); err != nil { log.Fatalf("database connection: %v", err) }
	if err = migrate(ctx, db); err != nil { log.Fatalf("database migration: %v", err) }
	if err = migrateControls(ctx, db); err != nil { log.Fatalf("controls migration: %v", err) }
	if err = migrateMFA(ctx, db); err != nil { log.Fatalf("MFA migration: %v", err) }
	if err = migrateWallet(ctx, db); err != nil { log.Fatalf("wallet migration: %v", err) }
	if err = migratePaymentIdentity(ctx, db); err != nil { log.Fatalf("wallet identity migration: %v", err) }
	if err = migrateHardening(ctx, db); err != nil { log.Fatalf("wallet hardening migration: %v", err) }
	if err = migratePayflowIdentity(ctx, db); err != nil { log.Fatalf("PayFlow identity migration: %v", err) }
	if err = migrateMerchantPayments(ctx, db); err != nil { log.Fatalf("merchant payments migration: %v", err) }

	cache := redis.NewClient(&redis.Options{Addr:env("REDIS_ADDRESS","127.0.0.1:6379"), Password:os.Getenv("REDIS_PASSWORD")})
	if err := cache.Ping(ctx).Err(); err != nil { log.Printf("Redis unavailable; continuing without cache: %v", err); cache = nil }

	key := os.Getenv("JWT_SECRET")
	if len(key) < 32 { log.Fatal("JWT_SECRET must be set and contain at least 32 characters") }
	a := &app{db:db, cache:cache, jwtKey:[]byte(key), authLimiter:newRateLimiter(12, 15*time.Minute), payflowSecret:os.Getenv("PAYFLOW_SERVICE_SECRET")}
	a.authLimiter.redis = cache
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", a.health)
	mux.HandleFunc("POST /internal/v1/payflow/dashboard", a.payflowDashboard)
	mux.HandleFunc("POST /internal/v1/payflow/proxy", a.payflowProxy)
	mux.Handle("POST /api/v1/auth/register", a.authLimiter.middleware(http.HandlerFunc(a.register)))
	mux.Handle("POST /api/v1/auth/login", a.authLimiter.middleware(http.HandlerFunc(a.login)))
	mux.Handle("POST /api/v1/auth/logout", a.auth(http.HandlerFunc(a.logout)))
	mux.Handle("POST /api/v1/auth/password/change", a.authLimiter.middleware(a.auth(http.HandlerFunc(a.changePassword))))
	mux.Handle("GET /api/v1/auth/activity", a.auth(http.HandlerFunc(a.securityActivity)))
	mux.Handle("POST /api/v1/auth/mfa/setup", a.authLimiter.middleware(a.auth(http.HandlerFunc(a.setupMFA))))
	mux.Handle("POST /api/v1/auth/mfa/enable", a.authLimiter.middleware(a.auth(http.HandlerFunc(a.enableMFA))))
	mux.Handle("POST /api/v1/auth/mfa/disable", a.authLimiter.middleware(a.auth(http.HandlerFunc(a.disableMFA))))
	mux.Handle("GET /api/v1/users/me", a.auth(http.HandlerFunc(a.me)))
	mux.Handle("GET /api/v1/wallet", a.auth(http.HandlerFunc(a.walletBalance)))
	mux.Handle("GET /api/v1/wallet/limits", a.auth(http.HandlerFunc(a.walletLimits)))
	mux.Handle("GET /api/v1/wallet/sessions", a.auth(http.HandlerFunc(a.listWalletSessions)))
	mux.Handle("DELETE /api/v1/wallet/sessions/{id}", a.auth(http.HandlerFunc(a.revokeWalletSession)))
	mux.Handle("POST /api/v1/wallet/disputes", a.auth(http.HandlerFunc(a.createWalletDispute)))
	mux.Handle("GET /api/v1/wallet/disputes", a.auth(http.HandlerFunc(a.listWalletDisputes)))
	mux.Handle("GET /api/v1/wallet/transfers/{id}/receipt", a.auth(http.HandlerFunc(a.walletReceipt)))
	mux.Handle("GET /api/v1/wallet/transfers", a.auth(http.HandlerFunc(a.walletHistory)))
	mux.Handle("GET /api/v1/wallet/statements", a.auth(http.HandlerFunc(a.walletStatement)))
	mux.Handle("POST /api/v1/wallet/transfers", a.auth(http.HandlerFunc(a.sendWalletTransfer)))
	mux.Handle("GET /api/v1/wallet/merchant/me", a.auth(http.HandlerFunc(a.merchantMe)))
	mux.Handle("POST /api/v1/wallet/merchant/register", a.auth(http.HandlerFunc(a.registerMerchant)))
	mux.Handle("POST /api/v1/wallet/merchant/resolve", a.auth(http.HandlerFunc(a.resolveMerchant)))
	mux.Handle("POST /api/v1/wallet/merchant/pay", a.auth(http.HandlerFunc(a.payMerchant)))
	mux.Handle("GET /api/v1/wallet/profile", a.auth(http.HandlerFunc(a.walletProfile)))
	mux.Handle("PUT /api/v1/wallet/profile", a.auth(http.HandlerFunc(a.walletProfile)))
	mux.Handle("POST /api/v1/wallet/recipients/resolve", a.auth(http.HandlerFunc(a.resolveWalletRecipient)))
	mux.Handle("GET /api/v1/wallet/pin", a.auth(http.HandlerFunc(a.walletPIN)))
	mux.Handle("PUT /api/v1/wallet/pin", a.auth(http.HandlerFunc(a.walletPIN)))
	mux.Handle("GET /api/v1/notifications", a.auth(http.HandlerFunc(a.listNotifications)))
	mux.Handle("POST /api/v1/notifications/read-all", a.auth(http.HandlerFunc(a.markAllNotificationsRead)))
	mux.Handle("POST /api/v1/notifications/{id}/read", a.auth(http.HandlerFunc(a.markNotificationRead)))
	mux.Handle("GET /api/v1/cards", a.auth(http.HandlerFunc(a.listCards)))
	mux.Handle("POST /api/v1/cards", a.auth(http.HandlerFunc(a.createCard)))
	mux.Handle("GET /api/v1/cards/{id}", a.auth(http.HandlerFunc(a.getCard)))
	mux.Handle("PUT /api/v1/cards/{id}", a.auth(http.HandlerFunc(a.updateCard)))
	mux.Handle("DELETE /api/v1/cards/{id}", a.auth(http.HandlerFunc(a.deleteCard)))
	mux.Handle("POST /api/v1/cards/{id}/activate", a.auth(http.HandlerFunc(a.activateCard)))
	mux.Handle("POST /api/v1/cards/{id}/deactivate", a.auth(http.HandlerFunc(a.deactivateCard)))
	mux.Handle("GET /api/v1/transactions/summary", a.auth(http.HandlerFunc(a.transactionSummary)))
	mux.Handle("GET /api/v1/transactions/trend", a.auth(http.HandlerFunc(a.transactionTrend)))
	mux.Handle("GET /api/v1/transactions/report", a.auth(http.HandlerFunc(a.spendingReport)))
	mux.Handle("GET /api/v1/transactions", a.auth(http.HandlerFunc(a.listTransactions)))
	mux.Handle("GET /api/v1/transactions/{id}", a.auth(http.HandlerFunc(a.getTransaction)))
	mux.Handle("POST /api/v1/transactions", a.auth(http.HandlerFunc(a.createTransaction)))
	mux.Handle("GET /api/v1/cards/{id}/limit", a.auth(http.HandlerFunc(a.getCardLimit)))
	mux.Handle("POST /api/v1/approvals", a.auth(http.HandlerFunc(a.requestApproval)))
	mux.Handle("GET /api/v1/approvals", a.auth(http.HandlerFunc(a.listMyApprovals)))
	mux.Handle("GET /api/v1/admin/users", a.adminOnly(http.HandlerFunc(a.listUsers)))
	mux.Handle("PUT /api/v1/admin/users/{id}/role", a.adminOnly(http.HandlerFunc(a.setUserRole)))
	mux.Handle("PUT /api/v1/admin/cards/{id}/limit", a.adminOnly(http.HandlerFunc(a.setCardLimit)))
	mux.Handle("GET /api/v1/admin/approvals", a.adminOnly(http.HandlerFunc(a.listApprovals)))
	mux.Handle("POST /api/v1/admin/approvals/{id}/approve", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.reviewApproval(w,r,"APPROVED") })))
	mux.Handle("POST /api/v1/admin/approvals/{id}/reject", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.reviewApproval(w,r,"REJECTED") })))
	mux.Handle("GET /api/v1/admin/audit-logs", a.adminOnly(http.HandlerFunc(a.listAuditLogs)))
	mux.Handle("GET /api/v1/admin/security-events", a.adminOnly(http.HandlerFunc(a.listSecurityEvents)))
	mux.Handle("GET /api/v1/admin/metrics", a.adminOnly(http.HandlerFunc(a.adminMetrics)))
	mux.Handle("GET /api/v1/admin/risk-alerts", a.adminOnly(http.HandlerFunc(a.listRiskAlerts)))
	mux.Handle("PUT /api/v1/admin/wallets/{id}/limits", a.adminOnly(http.HandlerFunc(a.setWalletLimits)))
	mux.Handle("PUT /api/v1/admin/wallets/{id}/freeze", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.setWalletFrozen(w,r,true) })))
	mux.Handle("PUT /api/v1/admin/wallets/{id}/unfreeze", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.setWalletFrozen(w,r,false) })))
	mux.Handle("GET /api/v1/admin/wallet/disputes", a.adminOnly(http.HandlerFunc(a.adminWalletDisputes)))
	mux.Handle("PUT /api/v1/admin/wallet/disputes/{id}", a.adminOnly(http.HandlerFunc(a.reviewWalletDispute)))
	mux.Handle("GET /api/v1/admin/wallet/risk-events", a.adminOnly(http.HandlerFunc(a.adminWalletRiskEvents)))
	mux.Handle("GET /api/v1/admin/wallet/reconciliation", a.adminOnly(http.HandlerFunc(a.walletReconciliation)))
	mux.Handle("POST /api/v1/admin/wallet/transfers/{id}/reverse", a.adminOnly(http.HandlerFunc(a.reverseWalletTransfer)))
	mux.Handle("PUT /api/v1/admin/risk-alerts/{id}", a.adminOnly(http.HandlerFunc(a.updateRiskAlert)))

	a.customerHandler = mux

	webFS, err := fs.Sub(webFiles, "web")
	if err != nil { log.Fatalf("load web interface: %v", err) }
	mux.Handle("GET /", http.FileServer(http.FS(webFS)))

	handler := securityHeaders(cors(logging(mux)))
	addr := ":"+env("PORT","8080")
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	log.Printf("Card Application Go API listening on %s", addr)
	log.Fatal(server.ListenAndServe())
}

func migrate(ctx context.Context, db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS users (id BIGINT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(190) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP)`,
		`CREATE TABLE IF NOT EXISTS cards (id BIGINT AUTO_INCREMENT PRIMARY KEY, label VARCHAR(100) NOT NULL DEFAULT 'SYSTEM CARD', card_no VARCHAR(32) NOT NULL, status ENUM('ACTIVE','PASSIVE') NOT NULL DEFAULT 'PASSIVE', user_id BIGINT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, UNIQUE KEY unique_user_card(user_id,card_no), CONSTRAINT fk_cards_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`,
		`CREATE TABLE IF NOT EXISTS transactions (id BIGINT AUTO_INCREMENT PRIMARY KEY, card_id BIGINT NOT NULL, amount BIGINT NOT NULL, description VARCHAR(200) NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT fk_transactions_card FOREIGN KEY(card_id) REFERENCES cards(id) ON DELETE CASCADE, INDEX idx_transactions_created(created_at))`,
	}
	for _, q := range statements { if _, err := db.ExecContext(ctx,q); err != nil { return err } }
	return nil
}

func (a *app) health(w http.ResponseWriter,r *http.Request) {
	ctx,cancel:=context.WithTimeout(r.Context(),2*time.Second); defer cancel()
	if err:=a.db.PingContext(ctx); err!=nil { writeError(w,503,"database unavailable"); return }
	writeJSON(w,200,map[string]any{"status":"ok","service":"card-application-go","database":"connected","time":time.Now().UTC()})
}

func (a *app) register(w http.ResponseWriter,r *http.Request) {
	var in struct{ Email string `json:"email"`; Password string `json:"password"` }
	if !decode(w,r,&in) { return }; in.Email=strings.ToLower(strings.TrimSpace(in.Email))
	if len(a.payflowSecret) >= 32 { writeError(w, http.StatusForbidden, "Cardspace accounts are provisioned automatically from PayFlow; please use your PayFlow sign-in"); return }
	parsedEmail, emailErr := mail.ParseAddress(in.Email)
	if emailErr != nil || parsedEmail.Address != in.Email || len(in.Email)>190 || len(in.Password)<8 || len(in.Password)>72 { writeError(w,400,"valid email and password of 8–72 characters are required"); return }
	hash,err:=bcrypt.GenerateFromPassword([]byte(in.Password),bcrypt.DefaultCost); if err!=nil { writeError(w,500,"could not secure password"); return }
	tx,err:=a.db.BeginTx(r.Context(),nil); if err!=nil { writeError(w,500,"could not create account"); return }; defer tx.Rollback()
	res,err:=tx.ExecContext(r.Context(),"INSERT INTO users(email,password_hash) VALUES(?,?)",in.Email,string(hash))
	if err!=nil { writeError(w,409,"an account with this email already exists"); return }
	id,_:=res.LastInsertId()
	number:=fmt.Sprintf("SYS-%010d",id)
	_,err=tx.ExecContext(r.Context(),"INSERT INTO cards(label,card_no,status,user_id) VALUES('SYSTEM CARD',?,'PASSIVE',?)",number,id)
	if err!=nil { writeError(w,500,"could not create the default card"); return }
	if err=tx.Commit(); err!=nil { writeError(w,500,"could not finish account creation"); return }
	u:=user{ID:id,Email:in.Email,Role:"USER",CreatedAt:time.Now().UTC(),UpdatedAt:time.Now().UTC()}
	token,err:=a.token(id,r); if err!=nil { writeError(w,500,"could not create session"); return }
	writeJSON(w,201,map[string]any{"user":u,"access_token":token,"token_type":"bearer"})
}

func (a *app) login(w http.ResponseWriter,r *http.Request) {
	var in struct{ Email string `json:"email"`; Password string `json:"password"`; MFACode string `json:"mfa_code"` }
	if !decode(w,r,&in) { return }
	var id int64; var hash, role string; var mfaEnabled bool; var mfaSecret sql.NullString
	email := strings.ToLower(strings.TrimSpace(in.Email))
	err:=a.db.QueryRowContext(r.Context(),"SELECT id,password_hash,role,mfa_enabled,mfa_secret_enc FROM users WHERE email=?",email).Scan(&id,&hash,&role,&mfaEnabled,&mfaSecret)
	if err!=nil || bcrypt.CompareHashAndPassword([]byte(hash),[]byte(in.Password))!=nil {
		_, _ = a.db.ExecContext(r.Context(), "INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,?)", email, r.RemoteAddr, "LOGIN_FAILED")
		writeError(w,401,"invalid email or password")
		return
	}
	if role != "ADMIN" && len(a.payflowSecret) >= 32 {
		var linked bool
		if err := a.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM external_identities WHERE provider='payflow' AND user_id=?)", id).Scan(&linked); err != nil || !linked {
			writeError(w, http.StatusForbidden, "use your verified PayFlow account to access Cardspace")
			return
		}
	}
	if mfaEnabled {
		if strings.TrimSpace(in.MFACode) == "" {
			writeJSON(w, http.StatusOK, map[string]bool{"mfa_required": true})
			return
		}
		if !mfaSecret.Valid {
			writeError(w, http.StatusUnauthorized, "authenticator is not configured correctly; contact support")
			return
		}
		secret, secretErr := a.decryptMFASecret(mfaSecret.String)
		if secretErr != nil || !a.consumeTOTP(r, id, secret, in.MFACode) {
			_, _ = a.db.ExecContext(r.Context(), "INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,?)", email, r.RemoteAddr, "LOGIN_MFA_FAILED")
			writeError(w, http.StatusUnauthorized, "authenticator code is invalid")
			return
		}
	}
	_, _ = a.db.ExecContext(r.Context(), "INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,?)", email, r.RemoteAddr, "LOGIN_SUCCESS")
	_,_=a.db.ExecContext(r.Context(),"UPDATE cards SET status='ACTIVE' WHERE user_id=? AND label='SYSTEM CARD'",id)
	if a.cache!=nil { _=a.cache.Del(r.Context(),summaryCacheKey(id)).Err() }
	token,err:=a.token(id,r); if err!=nil { writeError(w,500,"could not create session"); return }
	writeJSON(w,200,map[string]any{"access_token":token,"token_type":"bearer","role":role})
}

func (a *app) token(id int64, r *http.Request)(string,error) {
	var version int64
	if a.db != nil {
		if err := a.db.QueryRowContext(r.Context(), "SELECT token_version FROM users WHERE id=?", id).Scan(&version); err != nil { return "", err }
	}
	expires := time.Now().UTC().Add(24*time.Hour)
	sessionID := ""
	if a.db != nil {
		raw := make([]byte, 32)
		if _, err := cryptorand.Read(raw); err != nil { return "", err }
		sessionID = hex.EncodeToString(raw)
		userAgent := r.UserAgent()
		if len(userAgent)>255 { userAgent=userAgent[:255] }
		ip := r.RemoteAddr
		if len(ip)>64 { ip=ip[:64] }
		if _,err:=a.db.ExecContext(r.Context(), "INSERT INTO login_sessions(session_id,user_id,user_agent,ip_address,expires_at) VALUES(?,?,?,?,?)",sessionID,id,userAgent,ip,expires); err!=nil { return "",err }
	}
	c:=claims{UserID:id,TokenVersion:version,SessionID:sessionID,RegisteredClaims:jwt.RegisteredClaims{ID:sessionID,ExpiresAt:jwt.NewNumericDate(expires),IssuedAt:jwt.NewNumericDate(time.Now()),Issuer:"card-application"}}
	return jwt.NewWithClaims(jwt.SigningMethodHS256,c).SignedString(a.jwtKey)
}

func (a *app) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword string `json:"new_password"`
	}
	if !decode(w, r, &in) { return }
	if len(in.NewPassword) < 10 || len(in.NewPassword) > 72 {
		writeError(w, http.StatusBadRequest, "new password must be 10–72 characters")
		return
	}
	if in.CurrentPassword == in.NewPassword {
		writeError(w, http.StatusBadRequest, "new password must be different from your current password")
		return
	}
	var currentHash, email string
	if err := a.db.QueryRowContext(r.Context(), "SELECT password_hash,email FROM users WHERE id=?", uid(r)).Scan(&currentHash, &email); err != nil {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(in.CurrentPassword)) != nil {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(in.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not secure new password")
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not change password"); return }
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), "UPDATE users SET password_hash=?,token_version=token_version+1 WHERE id=?", string(newHash), uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not change password")
		return
	}
	if _, err = tx.ExecContext(r.Context(), "UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL", uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not revoke existing sessions")
		return
	}
	if _, err = tx.ExecContext(r.Context(), "INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,?)", email, r.RemoteAddr, "PASSWORD_CHANGED"); err != nil {
		writeError(w, http.StatusInternalServerError, "could not record password security event")
		return
	}
	if err = tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not finish password change")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status":"password_changed","message":"Password changed. All devices have been signed out; sign in again."})
}

func (a *app) securityActivity(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT e.event_type,e.ip_address,e.created_at
		FROM security_events e JOIN users u ON LOWER(u.email)=LOWER(e.email)
		WHERE u.id=? ORDER BY e.created_at DESC,e.id DESC LIMIT 20`, uid(r))
	if err != nil { writeError(w, http.StatusInternalServerError, "could not load account security activity"); return }
	defer rows.Close()
	type item struct {
		EventType string `json:"event_type"`
		IPAddress string `json:"ip_address"`
		CreatedAt time.Time `json:"created_at"`
	}
	out := []item{}
	for rows.Next() {
		var v item
		if err := rows.Scan(&v.EventType,&v.IPAddress,&v.CreatedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "could not read account security activity")
			return
		}
		out = append(out,v)
	}
	if err := rows.Err(); err != nil { writeError(w, http.StatusInternalServerError, "could not finish account security activity"); return }
	writeJSON(w, http.StatusOK, out)
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if _, err := a.db.ExecContext(r.Context(), "UPDATE users SET token_version=token_version+1 WHERE id=?", uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not revoke sessions")
		return
	}
	_, _ = a.db.ExecContext(r.Context(), "UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL", uid(r))
	writeJSON(w, http.StatusOK, map[string]string{"status":"signed_out","message":"All active sessions have been revoked"})
}

type contextKey string
const userIDKey contextKey="userID"
const sessionIDKey contextKey="sessionID"
func currentSessionID(r *http.Request) string { v,_:=r.Context().Value(sessionIDKey).(string); return v }
func (a *app) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		h:=strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"),"Bearer "))
		if h=="" || h==r.Header.Get("Authorization") { writeError(w,401,"bearer token required"); return }
		t,err:=jwt.ParseWithClaims(h,&claims{},func(t *jwt.Token)(any,error){ if t.Method.Alg()!=jwt.SigningMethodHS256.Alg(){return nil,errors.New("unexpected signing method")}; return a.jwtKey,nil })
		if err!=nil || !t.Valid { writeError(w,401,"invalid or expired token"); return }
		c,ok:=t.Claims.(*claims); if !ok || c.UserID<1 { writeError(w,401,"invalid token claims"); return }
		if a.db != nil {
			var currentVersion int64
			if err := a.db.QueryRowContext(r.Context(), "SELECT token_version FROM users WHERE id=?", c.UserID).Scan(&currentVersion); err != nil || currentVersion != c.TokenVersion {
				writeError(w, http.StatusUnauthorized, "session has been revoked; sign in again")
				return
			}
		}
		if c.SessionID != "" {
			var active bool
			if err := a.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM login_sessions WHERE session_id=? AND user_id=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP())", c.SessionID, c.UserID).Scan(&active); err != nil || !active {
				writeError(w, http.StatusUnauthorized, "this device session has been revoked or expired; sign in again")
				return
			}
			_, _ = a.db.ExecContext(r.Context(), "UPDATE login_sessions SET last_seen_at=UTC_TIMESTAMP() WHERE session_id=?", c.SessionID)
		}
		ctx := context.WithValue(r.Context(), userIDKey, c.UserID)
		ctx = context.WithValue(ctx, sessionIDKey, c.SessionID)
		next.ServeHTTP(w,r.WithContext(ctx))
	})
}
func uid(r *http.Request) int64 { v,_:=r.Context().Value(userIDKey).(int64); return v }

func (a *app) me(w http.ResponseWriter,r *http.Request) {
	var u user; err:=a.db.QueryRowContext(r.Context(),"SELECT id,email,role,created_at,updated_at,mfa_enabled FROM users WHERE id=?",uid(r)).Scan(&u.ID,&u.Email,&u.Role,&u.CreatedAt,&u.UpdatedAt,&u.MFAEnabled)
	if err!=nil { writeError(w,404,"user not found"); return }; writeJSON(w,200,u)
}
func (a *app) listCards(w http.ResponseWriter,r *http.Request) {
	rows,err:=a.db.QueryContext(r.Context(),"SELECT id,label,card_no,status,user_id,created_at,updated_at FROM cards WHERE user_id=? ORDER BY id DESC",uid(r)); if err!=nil { writeError(w,500,"could not list cards"); return }; defer rows.Close()
	out:=[]card{}; for rows.Next(){ var c card; if err:=rows.Scan(&c.ID,&c.Label,&c.Number,&c.Status,&c.UserID,&c.CreatedAt,&c.UpdatedAt); err!=nil { writeError(w,500,"could not read cards"); return }; out=append(out,c) }; if err:=rows.Err(); err!=nil { writeError(w,500,"could not finish reading cards"); return }; writeJSON(w,200,out)
}
func (a *app) createCard(w http.ResponseWriter,r *http.Request) {
	var in struct{ Label string `json:"label"`; Number string `json:"card_no"` }
	if !decode(w,r,&in){return}; in.Label=strings.TrimSpace(in.Label); in.Number=strings.TrimSpace(in.Number)
	if in.Label=="" || strings.EqualFold(in.Label,"SYSTEM CARD") || len(in.Label)>100 || in.Number=="" || len(in.Number)>32 { writeError(w,400,"a non-reserved label and card_no are required"); return }
	res,err:=a.db.ExecContext(r.Context(),"INSERT INTO cards(label,card_no,status,user_id) VALUES(?,?,'PASSIVE',?)",in.Label,in.Number,uid(r))
	if err!=nil { writeError(w,409,"card could not be created; card number may already exist"); return }; id,_:=res.LastInsertId()
	a.audit(r,"CARD_CREATED","CARD",id,fmt.Sprintf(`{"label":%q}`,in.Label))
	if a.cache!=nil { _=a.cache.Del(r.Context(),summaryCacheKey(uid(r))).Err() }
	c,err:=a.cardByID(r,id,uid(r)); if err!=nil { writeError(w,500,"could not read created card"); return }; writeJSON(w,201,c)
}
func (a *app) getCard(w http.ResponseWriter,r *http.Request) { id,ok:=pathID(w,r); if !ok{return}; c,err:=a.cardByID(r,id,uid(r)); if err!=nil { writeError(w,404,"card not found"); return }; writeJSON(w,200,c) }
func (a *app) updateCard(w http.ResponseWriter,r *http.Request) {
	id,ok:=pathID(w,r); if !ok{return}; var in struct{Label string `json:"label"`; Number string `json:"card_no"`; Status string `json:"status"`}
	if !decode(w,r,&in){return}; in.Label=strings.TrimSpace(in.Label); in.Number=strings.TrimSpace(in.Number); in.Status=strings.ToUpper(strings.TrimSpace(in.Status))
	if in.Label=="" || strings.EqualFold(in.Label,"SYSTEM CARD") || len(in.Label)>100 || in.Number=="" || len(in.Number)>32 || (in.Status!="ACTIVE" && in.Status!="PASSIVE") { writeError(w,400,"a non-reserved label, card_no and status (ACTIVE or PASSIVE) are required"); return }
	res,err:=a.db.ExecContext(r.Context(),"UPDATE cards SET label=?,card_no=?,status=? WHERE id=? AND user_id=? AND label<>'SYSTEM CARD'",in.Label,in.Number,in.Status,id,uid(r)); if err!=nil { writeError(w,409,"card update failed; card number may already exist"); return }; n,_:=res.RowsAffected(); if n==0 { writeError(w,404,"card not found or system card cannot be edited"); return }
	a.audit(r,"CARD_UPDATED","CARD",id,fmt.Sprintf(`{"label":%q,"status":%q}`,in.Label,in.Status))
	if a.cache!=nil { _=a.cache.Del(r.Context(),summaryCacheKey(uid(r))).Err() }
	c,err:=a.cardByID(r,id,uid(r)); if err!=nil { writeError(w,500,"could not read updated card"); return }; writeJSON(w,200,c)
}
func (a *app) deleteCard(w http.ResponseWriter,r *http.Request) {
	id,ok:=pathID(w,r); if !ok{return}; res,err:=a.db.ExecContext(r.Context(),"DELETE FROM cards WHERE id=? AND user_id=? AND label<>'SYSTEM CARD'",id,uid(r)); if err!=nil { writeError(w,500,"could not delete card"); return }; n,_:=res.RowsAffected(); if n==0 { writeError(w,404,"card not found or system card cannot be deleted"); return }; a.audit(r,"CARD_DELETED","CARD",id,"{}"); if a.cache!=nil { _=a.cache.Del(r.Context(),summaryCacheKey(uid(r))).Err() }; writeJSON(w,200,map[string]string{"message":"card deleted successfully"})
}
func (a *app) setCardStatus(w http.ResponseWriter,r *http.Request,status string) {
	id,ok:=pathID(w,r); if !ok{return}; res,err:=a.db.ExecContext(r.Context(),"UPDATE cards SET status=? WHERE id=? AND user_id=?",status,id,uid(r)); if err!=nil { writeError(w,500,"could not update card status"); return }; n,_:=res.RowsAffected(); if n==0 { c,e:=a.cardByID(r,id,uid(r)); if e!=nil { writeError(w,404,"card not found"); return }; writeJSON(w,200,c); return }; a.audit(r,"CARD_STATUS_CHANGED","CARD",id,fmt.Sprintf(`{"status":%q}`,status)); if a.cache!=nil { _=a.cache.Del(r.Context(),fmt.Sprintf("summary:%d",uid(r))).Err() }; c,err:=a.cardByID(r,id,uid(r)); if err!=nil { writeError(w,500,"could not read card"); return }; writeJSON(w,200,c)
}
func (a *app) activateCard(w http.ResponseWriter,r *http.Request){a.setCardStatus(w,r,"ACTIVE")}
func (a *app) deactivateCard(w http.ResponseWriter,r *http.Request){a.setCardStatus(w,r,"PASSIVE")}
func (a *app) cardByID(r *http.Request,id,owner int64)(card,error){var c card; err:=a.db.QueryRowContext(r.Context(),"SELECT id,label,card_no,status,user_id,created_at,updated_at FROM cards WHERE id=? AND user_id=?",id,owner).Scan(&c.ID,&c.Label,&c.Number,&c.Status,&c.UserID,&c.CreatedAt,&c.UpdatedAt); return c,err}

func (a *app) createTransaction(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CardID int64 `json:"card_id"`
		Amount int64 `json:"amount"`
		Description string `json:"description"`
	}
	if !decode(w, r, &in) { return }
	in.Description = strings.TrimSpace(in.Description)
	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idempotencyKey != "" && (len(idempotencyKey) < 8 || len(idempotencyKey) > 128) {
		writeError(w, http.StatusBadRequest, "Idempotency-Key must contain 8 to 128 characters")
		return
	}
	if in.CardID < 1 || in.Amount <= 0 || in.Description == "" || len(in.Description) > 200 {
		writeError(w, http.StatusBadRequest, "card_id, positive amount and description are required")
		return
	}

	// Lock the owned card before checking its spend. Concurrent transaction
	// requests for the same card serialize here, preventing limit overspend.
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not start transaction"); return }
	defer tx.Rollback()

	if idempotencyKey != "" {
		var transactionID, approvalID sql.NullInt64
		err := tx.QueryRowContext(r.Context(), "SELECT transaction_id,approval_id FROM transaction_idempotency WHERE user_id=? AND idempotency_key=?", uid(r), idempotencyKey).Scan(&transactionID,&approvalID)
		if err == nil {
			if err := tx.Commit(); err != nil { writeError(w, 500, "could not complete idempotent request"); return }
			if transactionID.Valid {
				var existing transaction
				if err := a.db.QueryRowContext(r.Context(), "SELECT id,card_id,amount,description,created_at FROM transactions WHERE id=?", transactionID.Int64).Scan(&existing.ID,&existing.CardID,&existing.Amount,&existing.Description,&existing.CreatedAt); err != nil { writeError(w, 500, "could not load saved transaction"); return }
				writeJSON(w, http.StatusOK, existing)
				return
			}
			if approvalID.Valid {
				var status string
				if err := a.db.QueryRowContext(r.Context(), "SELECT status FROM approval_requests WHERE id=? AND user_id=?", approvalID.Int64, uid(r)).Scan(&status); err != nil { writeError(w, 500, "could not load saved approval request"); return }
				writeJSON(w, http.StatusAccepted, map[string]any{"approval_id":approvalID.Int64,"status":status,"message":"spending limit exceeded; request sent for administrator approval"})
				return
			}
		}
		if err != sql.ErrNoRows { writeError(w, 500, "could not check transaction request key"); return }
	}

	var status string
	if err := tx.QueryRowContext(r.Context(), "SELECT status FROM cards WHERE id=? AND user_id=? FOR UPDATE", in.CardID, uid(r)).Scan(&status); err != nil {
		writeError(w, http.StatusNotFound, "card not found")
		return
	}
	if status != "ACTIVE" {
		writeError(w, http.StatusConflict, "card is not active")
		return
	}

	var limitAmount int64
	var period string
	limitErr := tx.QueryRowContext(r.Context(), "SELECT limit_amount,period FROM card_limits WHERE card_id=?", in.CardID).Scan(&limitAmount, &period)
	if limitErr != nil && limitErr != sql.ErrNoRows {
		writeError(w, http.StatusInternalServerError, "could not read card spending limit")
		return
	}

	if limitErr == nil {
		now := time.Now().UTC()
		start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		if period == "MONTHLY" { start = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC) }
		var spent int64
		if err := tx.QueryRowContext(r.Context(), "SELECT COALESCE(SUM(amount),0) FROM transactions WHERE card_id=? AND created_at>=?", in.CardID, start).Scan(&spent); err != nil {
			writeError(w, http.StatusInternalServerError, "could not check card spending limit")
			return
		}
		if in.Amount > limitAmount-spent {
			res, err := tx.ExecContext(r.Context(), "INSERT INTO approval_requests(user_id,card_id,amount,description) VALUES(?,?,?,?)", uid(r), in.CardID, in.Amount, in.Description)
			if err != nil { writeError(w, http.StatusInternalServerError, "could not submit limit exception for approval"); return }
			approvalID, err := res.LastInsertId()
			if err != nil { writeError(w, http.StatusInternalServerError, "could not create approval request"); return }
			if idempotencyKey != "" {
				if _, err := tx.ExecContext(r.Context(), "INSERT INTO transaction_idempotency(user_id,idempotency_key,approval_id) VALUES(?,?,?)", uid(r), idempotencyKey, approvalID); err != nil {
					_ = tx.Rollback()
					var existingID int64
					if lookupErr := a.db.QueryRowContext(r.Context(), "SELECT approval_id FROM transaction_idempotency WHERE user_id=? AND idempotency_key=?", uid(r), idempotencyKey).Scan(&existingID); lookupErr == nil {
						var existingStatus string
						_ = a.db.QueryRowContext(r.Context(), "SELECT status FROM approval_requests WHERE id=?", existingID).Scan(&existingStatus)
						writeJSON(w, http.StatusAccepted, map[string]any{"approval_id":existingID,"status":existingStatus,"message":"spending limit exceeded; request sent for administrator approval"})
						return
					}
					writeError(w, 500, "could not save approval request key")
					return
				}
			}
			message := fmt.Sprintf("Attempted spend of %d exceeds the %s card limit", in.Amount, strings.ToLower(period))
			if _, err := tx.ExecContext(r.Context(), "INSERT INTO risk_alerts(user_id,card_id,approval_id,alert_type,severity,message) VALUES(?,?,?,'SPENDING_LIMIT_EXCEEDED','HIGH',?)", uid(r), in.CardID, approvalID, message); err != nil {
				writeError(w, http.StatusInternalServerError, "could not create spending risk alert")
				return
			}
			if err := tx.Commit(); err != nil { writeError(w, http.StatusInternalServerError, "could not save approval request"); return }
			a.audit(r, "SPENDING_LIMIT_EXCEPTION_REQUESTED", "APPROVAL", approvalID, fmt.Sprintf(`{"card_id":%d,"limit":%d,"spent":%d,"requested":%d}`, in.CardID, limitAmount, spent, in.Amount))
			writeJSON(w, http.StatusAccepted, map[string]any{"approval_id": approvalID, "status": "PENDING", "message": "spending limit exceeded; request sent for administrator approval"})
			return
		}
	}

	res, err := tx.ExecContext(r.Context(), "INSERT INTO transactions(card_id,amount,description) VALUES(?,?,?)", in.CardID, in.Amount, in.Description)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not create transaction"); return }
	id, err := res.LastInsertId()
	if err != nil { writeError(w, http.StatusInternalServerError, "could not identify transaction"); return }
	if idempotencyKey != "" {
		if _, err := tx.ExecContext(r.Context(), "INSERT INTO transaction_idempotency(user_id,idempotency_key,transaction_id) VALUES(?,?,?)", uid(r), idempotencyKey, id); err != nil {
			_ = tx.Rollback()
			var existing transaction
			lookupErr := a.db.QueryRowContext(r.Context(), "SELECT t.id,t.card_id,t.amount,t.description,t.created_at FROM transaction_idempotency i JOIN transactions t ON t.id=i.transaction_id WHERE i.user_id=? AND i.idempotency_key=?", uid(r), idempotencyKey).Scan(&existing.ID,&existing.CardID,&existing.Amount,&existing.Description,&existing.CreatedAt)
			if lookupErr == nil { writeJSON(w, http.StatusOK, existing); return }
			writeError(w, http.StatusInternalServerError, "could not save transaction request key")
			return
		}
	}
	if err := tx.Commit(); err != nil { writeError(w, http.StatusInternalServerError, "could not save transaction"); return }

	a.audit(r, "TRANSACTION_CREATED", "TRANSACTION", id, fmt.Sprintf(`{"card_id":%d,"amount":%d}`, in.CardID, in.Amount))
	if a.cache != nil { _ = a.cache.Del(r.Context(), summaryCacheKey(uid(r))).Err() }
	var created transaction
	if err := a.db.QueryRowContext(r.Context(), "SELECT id,card_id,amount,description,created_at FROM transactions WHERE id=?", id).Scan(&created.ID, &created.CardID, &created.Amount, &created.Description, &created.CreatedAt); err != nil {
		writeError(w, http.StatusInternalServerError, "could not read transaction")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}
func (a *app) listTransactions(w http.ResponseWriter,r *http.Request) {
	q:="SELECT t.id,t.card_id,t.amount,t.description,t.created_at FROM transactions t JOIN cards c ON c.id=t.card_id WHERE c.user_id=?"; args:=[]any{uid(r)}
	if keyword:=strings.TrimSpace(r.URL.Query().Get("keyword")); keyword!="" { q+=" AND t.description LIKE ?"; args=append(args,"%"+keyword+"%") }
	if from:=strings.TrimSpace(r.URL.Query().Get("from")); from!="" {
		start,err:=time.Parse("2006-01-02",from); if err!=nil { writeError(w,400,"from must use YYYY-MM-DD format"); return }
		q+=" AND t.created_at>=?"; args=append(args,start.UTC())
	}
	if to:=strings.TrimSpace(r.URL.Query().Get("to")); to!="" {
		end,err:=time.Parse("2006-01-02",to); if err!=nil { writeError(w,400,"to must use YYYY-MM-DD format"); return }
		if from:=strings.TrimSpace(r.URL.Query().Get("from")); from!="" { start,_:=time.Parse("2006-01-02",from); if start.After(end) { writeError(w,400,"from date must not be after to date"); return } }
		q+=" AND t.created_at<?"; args=append(args,end.AddDate(0,0,1).UTC())
	}
	q+=" ORDER BY t.created_at DESC LIMIT 500"
	rows,err:=a.db.QueryContext(r.Context(),q,args...); if err!=nil { writeError(w,500,"could not list transactions"); return }; defer rows.Close()
	out:=[]transaction{}; for rows.Next(){var t transaction; if err:=rows.Scan(&t.ID,&t.CardID,&t.Amount,&t.Description,&t.CreatedAt); err!=nil {writeError(w,500,"could not read transactions");return};out=append(out,t)}; if err:=rows.Err(); err!=nil { writeError(w,500,"could not finish reading transactions"); return }; writeJSON(w,200,out)
}

func (a *app) getTransaction(w http.ResponseWriter,r *http.Request) {
	id,ok:=pathID(w,r); if !ok { return }
	var result struct {
		transaction
		CardLabel string `json:"card_label"`
		CardNumber string `json:"card_no"`
	}
	err:=a.db.QueryRowContext(r.Context(),`SELECT t.id,t.card_id,t.amount,t.description,t.created_at,c.label,c.card_no
		FROM transactions t JOIN cards c ON c.id=t.card_id WHERE t.id=? AND c.user_id=?`,id,uid(r)).
		Scan(&result.ID,&result.CardID,&result.Amount,&result.Description,&result.CreatedAt,&result.CardLabel,&result.CardNumber)
	if err==sql.ErrNoRows { writeError(w,404,"transaction not found"); return }
	if err!=nil { writeError(w,500,"could not load transaction details"); return }
	writeJSON(w,200,result)
}

func (a *app) transactionTrend(w http.ResponseWriter, r *http.Request) {
	const days = 7
	start := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -(days-1))
	rows, err := a.db.QueryContext(r.Context(), `SELECT DATE_FORMAT(t.created_at,'%Y-%m-%d'), COALESCE(SUM(t.amount),0)
		FROM transactions t JOIN cards c ON c.id=t.card_id
		WHERE c.user_id=? AND t.created_at>=?
		GROUP BY DATE_FORMAT(t.created_at,'%Y-%m-%d') ORDER BY DATE_FORMAT(t.created_at,'%Y-%m-%d')`, uid(r), start)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not load spending trend"); return }
	defer rows.Close()
	totals := make(map[string]int64, days)
	for rows.Next() {
		var day string
		var amount int64
		if err := rows.Scan(&day, &amount); err != nil { writeError(w, 500, "could not read spending trend"); return }
		totals[day] = amount
	}
	if err := rows.Err(); err != nil { writeError(w, 500, "could not finish spending trend"); return }
	out := make([]map[string]any, 0, days)
	for i:=0; i<days; i++ {
		day := start.AddDate(0,0,i)
		key := day.Format("2006-01-02")
		out = append(out, map[string]any{"date":key, "label":day.Format("Mon"), "amount":totals[key]})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *app) transactionSummary(w http.ResponseWriter,r *http.Request) {
	cacheKey:=summaryCacheKey(uid(r))
	if a.cache!=nil { if data,err:=a.cache.Get(r.Context(),cacheKey).Bytes(); err==nil { var cached map[string]int64; if json.Unmarshal(data,&cached)==nil { writeJSON(w,200,cached); return } } }
	var result struct{ActiveCardCount int64 `json:"active_card_count"`; ActiveCardTotalSpending int64 `json:"active_card_total_spending"`; PassiveCardCount int64 `json:"passive_card_count"`; PassiveCardTotalSpending int64 `json:"passive_card_total_spending"`}
	err:=a.db.QueryRowContext(r.Context(),`SELECT COALESCE(SUM(c.status='ACTIVE'),0),COALESCE(SUM(IF(c.status='ACTIVE',t.total,0)),0),COALESCE(SUM(c.status='PASSIVE'),0),COALESCE(SUM(IF(c.status='PASSIVE',t.total,0)),0) FROM cards c LEFT JOIN (SELECT card_id,SUM(amount) total FROM transactions GROUP BY card_id) t ON t.card_id=c.id WHERE c.user_id=?`,uid(r)).Scan(&result.ActiveCardCount,&result.ActiveCardTotalSpending,&result.PassiveCardCount,&result.PassiveCardTotalSpending)
	if err!=nil {writeError(w,500,"could not calculate transaction summary");return}; if a.cache!=nil { if data,e:=json.Marshal(result); e==nil { _=a.cache.Set(r.Context(),cacheKey,data,summaryCacheTTL).Err() } }; writeJSON(w,200,result)
}

func decode(w http.ResponseWriter,r *http.Request,dst any) bool { r.Body=http.MaxBytesReader(w,r.Body,1<<20); dec:=json.NewDecoder(r.Body); dec.DisallowUnknownFields(); if err:=dec.Decode(dst); err!=nil {writeError(w,400,"invalid request body: "+err.Error());return false}; var extra any; if err:=dec.Decode(&extra); err!=io.EOF { writeError(w,400,"request body must contain exactly one JSON object"); return false }; return true }
func pathID(w http.ResponseWriter,r *http.Request)(int64,bool){id,err:=strconv.ParseInt(r.PathValue("id"),10,64);if err!=nil||id<1{writeError(w,400,"invalid id");return 0,false};return id,true}
func writeJSON(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json");w.WriteHeader(status);_ = json.NewEncoder(w).Encode(v)}
func writeError(w http.ResponseWriter,status int,msg string){writeJSON(w,status,map[string]string{"error":msg})}
func env(k, fallback string)string{if v:=os.Getenv(k);v!=""{return v};return fallback}
func logging(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){start:=time.Now();next.ServeHTTP(w,r);log.Printf("%s %s %s",r.Method,r.URL.Path,time.Since(start))})}

type rateBucket struct { count int; reset time.Time }
type rateLimiter struct {
	mu sync.Mutex
	buckets map[string]rateBucket
	max int
	window time.Duration
	redis *redis.Client
}
func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{buckets: make(map[string]rateBucket), max: max, window: window}
}
func (l *rateLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.RemoteAddr
		if host, _, err := net.SplitHostPort(key); err == nil { key = host }
		if l.redis != nil {
			const script = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('PEXPIRE',KEYS[1],ARGV[1]); end; return {n,redis.call('PTTL',KEYS[1])}"
			result, err := l.redis.Eval(r.Context(), script, []string{"cardspace:auth-rate:" + key}, l.window.Milliseconds()).Result()
			if err == nil {
				if values, ok := result.([]interface{}); ok && len(values) == 2 {
					count, _ := strconv.ParseInt(fmt.Sprint(values[0]), 10, 64)
					ttl, _ := strconv.ParseInt(fmt.Sprint(values[1]), 10, 64)
					if count > int64(l.max) { retry := int(ttl/1000)+1; w.Header().Set("Retry-After", strconv.Itoa(retry)); writeError(w, http.StatusTooManyRequests, "too many authentication attempts; try again later"); return }
					next.ServeHTTP(w, r); return
				}
			}
		}
		now := time.Now()
		l.mu.Lock()
		bucket := l.buckets[key]
		if now.After(bucket.reset) { bucket = rateBucket{reset: now.Add(l.window)} }
		if bucket.count >= l.max {
			retry := int(time.Until(bucket.reset).Seconds()) + 1
			l.buckets[key] = bucket
			l.mu.Unlock()
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeError(w, http.StatusTooManyRequests, "too many authentication attempts; try again later")
			return
		}
		bucket.count++
		l.buckets[key] = bucket
		if len(l.buckets) > 10000 {
			for ip, item := range l.buckets { if now.After(item.reset) { delete(l.buckets, ip) } }
		}
		l.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func cors(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("Access-Control-Allow-Origin",env("CORS_ORIGIN","*"));w.Header().Set("Access-Control-Allow-Headers","Authorization, Content-Type, Idempotency-Key");w.Header().Set("Access-Control-Allow-Methods","GET, POST, PUT, DELETE, OPTIONS");if r.Method==http.MethodOptions{w.WriteHeader(http.StatusNoContent);return};next.ServeHTTP(w,r)})}
