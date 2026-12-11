package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type payflowProxyRequest struct {
	Subject string          `json:"subject"`
	Email   string          `json:"email"`
	Method  string          `json:"method"`
	Path    string          `json:"path"`
	Body    json.RawMessage `json:"body"`
	IdempotencyKey string `json:"idempotency_key"`
}

var payflowSubjectPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var payflowCardIDPath = regexp.MustCompile(`^/api/v1/cards/[0-9]+(?:/(?:activate|deactivate|limit))?$`)
var payflowWalletIDPath = regexp.MustCompile(`^/api/v1/wallet/transfers/[0-9]+/receipt$`)
var payflowNotificationIDPath = regexp.MustCompile(`^/api/v1/notifications/[0-9]+/read$`)
var payflowTransactionIDPath = regexp.MustCompile(`^/api/v1/transactions/[0-9]+$`)
var payflowSessionIDPath = regexp.MustCompile(`^/api/v1/wallet/sessions/[A-Za-z0-9_-]+$`)

func allowedPayflowCustomerRoute(method, path string) bool {
	if strings.Contains(path, "..") || strings.Contains(path, "//") || strings.ContainsAny(path, "\\\x00") {
		return false
	}
	exact := map[string]map[string]bool{
		"/api/v1/wallet": {"GET": true},
		"/api/v1/wallet/limits": {"GET": true},
		"/api/v1/wallet/sessions": {"GET": true},
		"/api/v1/wallet/disputes": {"GET": true, "POST": true},
		"/api/v1/wallet/transfers": {"GET": true, "POST": true},
		"/api/v1/wallet/merchant/me": {"GET": true},
		"/api/v1/wallet/merchant/register": {"POST": true},
		"/api/v1/wallet/merchant/resolve": {"POST": true},
		"/api/v1/wallet/merchant/pay": {"POST": true},
		"/api/v1/wallet/statements": {"GET": true},
		"/api/v1/wallet/profile": {"GET": true, "PUT": true},
		"/api/v1/wallet/recipients/resolve": {"POST": true},
		"/api/v1/wallet/pin": {"GET": true, "PUT": true},
		"/api/v1/notifications": {"GET": true},
		"/api/v1/notifications/read-all": {"POST": true},
		"/api/v1/cards": {"GET": true, "POST": true},
		"/api/v1/transactions": {"GET": true, "POST": true},
		"/api/v1/transactions/summary": {"GET": true},
		"/api/v1/transactions/trend": {"GET": true},
		"/api/v1/transactions/report": {"GET": true},
		"/api/v1/approvals": {"GET": true, "POST": true},
	}
	if methods, ok := exact[path]; ok && methods[method] { return true }
	if method == "POST" && (strings.HasSuffix(path, "/activate") || strings.HasSuffix(path, "/deactivate")) && payflowCardIDPath.MatchString(path) { return true }
	if method == "GET" && (payflowCardIDPath.MatchString(path) || payflowWalletIDPath.MatchString(path) || payflowNotificationIDPath.MatchString(path) || payflowTransactionIDPath.MatchString(path) || payflowSessionIDPath.MatchString(path)) { return true }
	if method == "PUT" && payflowCardIDPath.MatchString(path) { return true }
	if method == "DELETE" && payflowCardIDPath.MatchString(path) { return true }
	if method == "DELETE" && payflowSessionIDPath.MatchString(path) { return true }
	return false
}

func (a *app) payflowProxy(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(a.payflowSecret)
	provided := strings.TrimSpace(r.Header.Get("X-PayFlow-Service-Secret"))
	if len(secret) < 32 || len(provided) != len(secret) || subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid service credentials")
		return
	}
	var in payflowProxyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid proxy request")
		return
	}
	in.Subject = strings.TrimSpace(in.Subject)
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
	if !payflowSubjectPattern.MatchString(in.Subject) || len(in.Email) > 190 {
		writeError(w, http.StatusBadRequest, "verified PayFlow identity is required")
		return
	}
	parsed, err := mail.ParseAddress(in.Email)
	if err != nil || parsed.Address != in.Email {
		writeError(w, http.StatusBadRequest, "valid email is required")
		return
	}
	path := in.Path
	if strings.Contains(path, "?") {
		parts := strings.SplitN(path, "?", 2)
		path = parts[0]
	}
	if !strings.HasPrefix(path, "/api/v1/") || !allowedPayflowCustomerRoute(in.Method, path) {
		writeError(w, http.StatusForbidden, "Cardspace operation is not available through PayFlow")
		return
	}
	var userID, version int64
	var linkedEmail string
	if err := a.db.QueryRowContext(r.Context(), `SELECT u.id,u.token_version,u.email FROM external_identities x JOIN users u ON u.id=x.user_id WHERE x.provider='payflow' AND x.external_subject=?`, in.Subject).Scan(&userID, &version, &linkedEmail); err != nil || !strings.EqualFold(linkedEmail, in.Email) {
		writeError(w, http.StatusForbidden, "PayFlow identity is not linked to this Cardspace account")
		return
	}
	if a.customerHandler == nil {
		writeError(w, http.StatusServiceUnavailable, "Cardspace customer operations are unavailable")
		return
	}
	expires := time.Now().UTC().Add(60 * time.Second)
	claims := claims{UserID: userID, TokenVersion: version, RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(expires), IssuedAt: jwt.NewNumericDate(time.Now()), Issuer: "payflow-internal-proxy"}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.jwtKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not authorize Cardspace operation")
		return
	}
	var body io.Reader
	if len(in.Body) > 0 && string(in.Body) != "null" { body = bytes.NewReader(in.Body) }
	target := in.Path
	if !strings.HasPrefix(target, "/") { writeError(w, http.StatusBadRequest, "invalid Cardspace path"); return }
	proxied, err := http.NewRequestWithContext(r.Context(), in.Method, target, body)
	if err != nil { writeError(w, http.StatusBadRequest, "invalid Cardspace operation"); return }
	proxied.Header.Set("Authorization", "Bearer "+token)
	proxied.Header.Set("Content-Type", "application/json")
	if in.IdempotencyKey != "" { proxied.Header.Set("Idempotency-Key", in.IdempotencyKey) }
	a.customerHandler.ServeHTTP(w, proxied)
}
