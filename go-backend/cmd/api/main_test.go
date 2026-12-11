package main

import (
    "context"
    "database/sql"
    "encoding/json"
    "fmt"
    "os"
    "strconv"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
    "time"
    "github.com/golang-jwt/jwt/v5"
)

func TestWalletPhoneNormalization(t *testing.T) {
	cases := map[string]string{
		"0712345678": "254712345678",
		"+254712345678": "254712345678",
		"254712345678": "254712345678",
		"0799 123 456": "254799123456",
	}
	for input, want := range cases {
		if got := normalizeKenyaPhone(input); got != want { t.Errorf("normalizeKenyaPhone(%q)=%q, want %q", input, got, want) }
	}
	if !kenyaPhonePattern.MatchString(normalizeKenyaPhone("0712345678")) { t.Fatal("valid Kenyan phone should match") }
	if kenyaPhonePattern.MatchString(normalizeKenyaPhone("0612345678")) { t.Fatal("unsupported phone prefix should not match") }
}

func TestWalletUsernameValidation(t *testing.T) {
	for _, value := range []string{"dennis", "dennis_01", "user123"} {
		if !usernamePattern.MatchString(value) { t.Errorf("expected %q to be valid", value) }
	}
	for _, value := range []string{"ab", "bad-name", "has space", "this_username_is_way_too_long"} {
		if usernamePattern.MatchString(value) { t.Errorf("expected %q to be invalid", value) }
	}
}

func TestValidTransactionPIN(t *testing.T) {
	for _, pin := range []string{"000000", "123456", "999999"} {
		if !validTransactionPIN(pin) { t.Errorf("expected %q to be valid", pin) }
	}
	for _, pin := range []string{"", "12345", "1234567", "12a456", " 12345"} {
		if validTransactionPIN(pin) { t.Errorf("expected %q to be invalid", pin) }
	}
}

func TestValidWalletLimits(t *testing.T) {
	valid := [][3]int64{{70000,150000,500000},{1,1,1},{5000,10000,20000}}
	for _, limits := range valid {
		if !validWalletLimits(limits[0],limits[1],limits[2]) { t.Errorf("expected limits %v to be valid",limits) }
	}
	invalid := [][3]int64{{0,100,200},{70001,100000,200000},{5000,4000,10000},{5000,10000,9999},{1,1,50000001}}
	for _, limits := range invalid {
		if validWalletLimits(limits[0],limits[1],limits[2]) { t.Errorf("expected limits %v to be invalid",limits) }
	}
}

func TestWalletRiskSignal(t *testing.T) {
	if kind,severity:=walletRiskSignal(50000,1); kind!="HIGH_VALUE_TRANSFER" || severity!="MEDIUM" { t.Fatalf("unexpected high-value signal: %s %s",kind,severity) }
	if kind,severity:=walletRiskSignal(100,5); kind!="TRANSFER_VELOCITY" || severity!="HIGH" { t.Fatalf("unexpected velocity signal: %s %s",kind,severity) }
	if kind,severity:=walletRiskSignal(100,2); kind!="" || severity!="" { t.Fatalf("unexpected signal for ordinary transfer: %s %s",kind,severity) }
}

func TestSummaryCacheKeyIsUserScoped(t *testing.T) {
    if got, want := summaryCacheKey(42), "summary:42"; got != want { t.Fatalf("got %q, want %q", got, want) }
    if summaryCacheKey(42) == summaryCacheKey(43) { t.Fatal("different users must not share summary cache entries") }
}

func TestTokenRoundTrip(t *testing.T) {
    a := &app{jwtKey: []byte(strings.Repeat("s", 32))}
    token, err := a.token(17, httptest.NewRequest(http.MethodPost, "/", nil)); if err != nil { t.Fatal(err) }
    parsed, err := jwt.ParseWithClaims(token, &claims{}, func(t *jwt.Token) (any, error) { return a.jwtKey, nil })
    if err != nil { t.Fatal(err) }
    got, ok := parsed.Claims.(*claims)
    if !ok || !parsed.Valid || got.UserID != 17 { t.Fatalf("unexpected claims: %#v", parsed.Claims) }
    if got.ExpiresAt == nil || got.ExpiresAt.Time.Before(time.Now()) { t.Fatal("token should have a future expiry") }
}


func TestTOTPCodeVerification(t *testing.T) {
	secret, err := newTOTPSecret()
	if err != nil { t.Fatal(err) }
	at := time.Date(2026, 12, 11, 8, 30, 0, 0, time.UTC)
	code, err := totpCode(secret, at)
	if err != nil { t.Fatal(err) }
	if !verifyTOTP(secret, code, at) { t.Fatal("generated TOTP code should verify") }
	if verifyTOTP(secret, "12x456", at) { t.Fatal("non-numeric TOTP code must not verify") }
	if verifyTOTP(secret, "12345", at) { t.Fatal("short TOTP code must not verify") }
}

func TestAuthMiddleware(t *testing.T) {
    a := &app{jwtKey: []byte(strings.Repeat("k", 32))}
    called := false
    handler := a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; if uid(r) != 9 { t.Errorf("uid = %d, want 9", uid(r)) }; w.WriteHeader(http.StatusNoContent) }))
    missing := httptest.NewRecorder(); handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/", nil))
    if missing.Code != http.StatusUnauthorized || called { t.Fatal("missing token must be rejected") }
    token, err := a.token(9, httptest.NewRequest(http.MethodPost, "/", nil)); if err != nil { t.Fatal(err) }
    req := httptest.NewRequest(http.MethodGet, "/", nil); req.Header.Set("Authorization", "Bearer "+token)
    rec := httptest.NewRecorder(); handler.ServeHTTP(rec, req)
    if rec.Code != http.StatusNoContent || !called { t.Fatalf("valid token response=%d called=%v", rec.Code, called) }
}

func TestDecodeRejectsUnknownAndTrailingJSON(t *testing.T) {
    bodies := []string{`{"email":"a@example.com","unexpected":true}`, `{"email":"a@example.com"} {"email":"b@example.com"}`}
    for _, body := range bodies {
        req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)); rec := httptest.NewRecorder()
        var dst struct { Email string `json:"email"` }
        if decode(rec, req, &dst) || rec.Code != http.StatusBadRequest { t.Fatalf("decode should reject %s; status=%d", body, rec.Code) }
    }
}

func TestPathIDValidation(t *testing.T) {
    req := httptest.NewRequest(http.MethodGet, "/cards/12", nil); req.SetPathValue("id", "12")
    rec := httptest.NewRecorder(); id, ok := pathID(rec, req)
    if !ok || id != 12 { t.Fatalf("pathID=(%d,%v), want (12,true)", id, ok) }
    req.SetPathValue("id", "0"); rec = httptest.NewRecorder()
    if _, ok := pathID(rec, req); ok || rec.Code != http.StatusBadRequest { t.Fatal("pathID must reject zero") }
}

func TestMySQLAPILifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN is not configured")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil { t.Fatal(err) }
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil { t.Fatalf("connect test database: %v", err) }
	if err := migrate(ctx, db); err != nil { t.Fatalf("migrate test database: %v", err) }
	if err := migrateControls(ctx, db); err != nil { t.Fatalf("migrate controls database: %v", err) }
	if err := migrateMFA(ctx, db); err != nil { t.Fatalf("migrate MFA database: %v", err) }
	if err := migrateWallet(ctx, db); err != nil { t.Fatalf("migrate wallet: %v", err) }
	if err := migratePaymentIdentity(ctx, db); err != nil { t.Fatalf("migrate payment identity: %v", err) }
	if err := migrateHardening(ctx, db); err != nil { t.Fatalf("migrate hardening: %v", err) }

	a := &app{db: db, jwtKey: []byte(strings.Repeat("integration-secret-", 2))}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/register", a.register)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.Handle("POST /api/v1/auth/mfa/setup", a.auth(http.HandlerFunc(a.setupMFA)))
	mux.Handle("POST /api/v1/auth/mfa/enable", a.auth(http.HandlerFunc(a.enableMFA)))
	mux.Handle("POST /api/v1/auth/mfa/disable", a.auth(http.HandlerFunc(a.disableMFA)))
	mux.Handle("GET /api/v1/users/me", a.auth(http.HandlerFunc(a.me)))
	mux.Handle("GET /api/v1/wallet", a.auth(http.HandlerFunc(a.walletBalance)))
	mux.Handle("GET /api/v1/wallet/limits", a.auth(http.HandlerFunc(a.walletLimits)))
	mux.Handle("GET /api/v1/wallet/sessions", a.auth(http.HandlerFunc(a.listWalletSessions)))
	mux.Handle("DELETE /api/v1/wallet/sessions/{id}", a.auth(http.HandlerFunc(a.revokeWalletSession)))
	mux.Handle("GET /api/v1/wallet/transfers/{id}/receipt", a.auth(http.HandlerFunc(a.walletReceipt)))
	mux.Handle("POST /api/v1/wallet/disputes", a.auth(http.HandlerFunc(a.createWalletDispute)))
	mux.Handle("GET /api/v1/wallet/disputes", a.auth(http.HandlerFunc(a.listWalletDisputes)))
	mux.Handle("PUT /api/v1/admin/wallets/{id}/limits", a.adminOnly(http.HandlerFunc(a.setWalletLimits)))
	mux.Handle("PUT /api/v1/admin/wallets/{id}/freeze", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.setWalletFrozen(w,r,true) })))
	mux.Handle("PUT /api/v1/admin/wallets/{id}/unfreeze", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.setWalletFrozen(w,r,false) })))
	mux.Handle("GET /api/v1/admin/wallet/disputes", a.adminOnly(http.HandlerFunc(a.adminWalletDisputes)))
	mux.Handle("PUT /api/v1/admin/wallet/disputes/{id}", a.adminOnly(http.HandlerFunc(a.reviewWalletDispute)))
	mux.Handle("GET /api/v1/admin/wallet/risk-events", a.adminOnly(http.HandlerFunc(a.adminWalletRiskEvents)))
	mux.Handle("GET /api/v1/admin/wallet/reconciliation", a.adminOnly(http.HandlerFunc(a.walletReconciliation)))
	mux.Handle("POST /api/v1/admin/wallet/transfers/{id}/reverse", a.adminOnly(http.HandlerFunc(a.reverseWalletTransfer)))
	mux.Handle("GET /api/v1/wallet/transfers", a.auth(http.HandlerFunc(a.walletHistory)))
	mux.Handle("POST /api/v1/wallet/transfers", a.auth(http.HandlerFunc(a.sendWalletTransfer)))
	mux.Handle("GET /api/v1/wallet/pin", a.auth(http.HandlerFunc(a.walletPIN)))
	mux.Handle("PUT /api/v1/wallet/pin", a.auth(http.HandlerFunc(a.walletPIN)))
	mux.Handle("GET /api/v1/notifications", a.auth(http.HandlerFunc(a.listNotifications)))
	mux.Handle("POST /api/v1/notifications/read-all", a.auth(http.HandlerFunc(a.markAllNotificationsRead)))
	mux.Handle("POST /api/v1/notifications/{id}/read", a.auth(http.HandlerFunc(a.markNotificationRead)))
	mux.Handle("GET /api/v1/cards", a.auth(http.HandlerFunc(a.listCards)))
	mux.Handle("POST /api/v1/cards", a.auth(http.HandlerFunc(a.createCard)))
	mux.Handle("GET /api/v1/cards/{id}", a.auth(http.HandlerFunc(a.getCard)))
	mux.Handle("DELETE /api/v1/cards/{id}", a.auth(http.HandlerFunc(a.deleteCard)))
	mux.Handle("POST /api/v1/cards/{id}/activate", a.auth(http.HandlerFunc(a.activateCard)))
	mux.Handle("POST /api/v1/transactions", a.auth(http.HandlerFunc(a.createTransaction)))
	mux.Handle("GET /api/v1/transactions", a.auth(http.HandlerFunc(a.listTransactions)))
	mux.Handle("GET /api/v1/transactions/{id}", a.auth(http.HandlerFunc(a.getTransaction)))
	mux.Handle("GET /api/v1/transactions/summary", a.auth(http.HandlerFunc(a.transactionSummary)))
	mux.Handle("GET /api/v1/transactions/report", a.auth(http.HandlerFunc(a.spendingReport)))
	mux.Handle("POST /api/v1/approvals", a.auth(http.HandlerFunc(a.requestApproval)))
	mux.Handle("GET /api/v1/approvals", a.auth(http.HandlerFunc(a.listMyApprovals)))
	mux.Handle("PUT /api/v1/admin/cards/{id}/limit", a.adminOnly(http.HandlerFunc(a.setCardLimit)))
	mux.Handle("GET /api/v1/admin/approvals", a.adminOnly(http.HandlerFunc(a.listApprovals)))
	mux.Handle("POST /api/v1/admin/approvals/{id}/approve", a.adminOnly(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ a.reviewApproval(w,r,"APPROVED") })))

	call := func(method, path, body, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" { req.Header.Set("Authorization", "Bearer "+token) }
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	callWithKey := func(method, path, body, token, key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Idempotency-Key", key)
		if token != "" { req.Header.Set("Authorization", "Bearer "+token) }
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	decodeJSON := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var data map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil { t.Fatalf("decode response %q: %v", rec.Body.String(), err) }
		return data
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	email := "integration-" + suffix + "@example.test"
	register := call(http.MethodPost, "/api/v1/auth/register", fmt.Sprintf(`{"email":%q,"password":"integration-password"}`, email), "")
	if register.Code != http.StatusCreated { t.Fatalf("register status=%d body=%s", register.Code, register.Body.String()) }
	regData := decodeJSON(register)
	token, ok := regData["access_token"].(string)
	if !ok || token == "" { t.Fatal("registration did not return an access token") }
	login := call(http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"integration-password"}`, email), "")
	if login.Code != http.StatusOK { t.Fatalf("login status=%d body=%s", login.Code, login.Body.String()) }
	token = decodeJSON(login)["access_token"].(string)
	setupMFA := call(http.MethodPost, "/api/v1/auth/mfa/setup", `{}`, token)
	if setupMFA.Code != http.StatusOK { t.Fatalf("MFA setup status=%d body=%s", setupMFA.Code, setupMFA.Body.String()) }
	secret := decodeJSON(setupMFA)["secret"].(string)
	code, err := totpCode(secret, time.Now().UTC())
	if err != nil { t.Fatal(err) }
	enableMFA := call(http.MethodPost, "/api/v1/auth/mfa/enable", fmt.Sprintf(`{"code":%q}`, code), token)
	if enableMFA.Code != http.StatusOK { t.Fatalf("MFA enable status=%d body=%s", enableMFA.Code, enableMFA.Body.String()) }
	challenge := call(http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"integration-password"}`, email), "")
	if challenge.Code != http.StatusOK || !strings.Contains(challenge.Body.String(), `"mfa_required":true`) { t.Fatalf("MFA login challenge status=%d body=%s", challenge.Code, challenge.Body.String()) }
	mfaLogin := call(http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"integration-password","mfa_code":%q}`, email, code), "")
	if mfaLogin.Code != http.StatusOK { t.Fatalf("MFA login status=%d body=%s", mfaLogin.Code, mfaLogin.Body.String()) }
	token = decodeJSON(mfaLogin)["access_token"].(string)
	secondMFAAttempt := call(http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"integration-password","mfa_code":%q}`, email, code), "")
	if secondMFAAttempt.Code != http.StatusUnauthorized {
		t.Fatalf("second use of the same authenticator code status=%d, want 401", secondMFAAttempt.Code)
	}
	userData, _ := regData["user"].(map[string]any)
	userID := int64(userData["id"].(float64))
	defer db.ExecContext(context.Background(), "DELETE FROM users WHERE id=?", userID)

	me := call(http.MethodGet, "/api/v1/users/me", "", token)
	if me.Code != http.StatusOK { t.Fatalf("me status=%d body=%s", me.Code, me.Body.String()) }
	cards := call(http.MethodGet, "/api/v1/cards", "", token)
	if cards.Code != http.StatusOK || !strings.Contains(cards.Body.String(), "SYSTEM CARD") { t.Fatalf("default card missing: %d %s", cards.Code, cards.Body.String()) }
	var listedCards []map[string]any
	if err := json.Unmarshal(cards.Body.Bytes(), &listedCards); err != nil { t.Fatal(err) }
	var systemCardID int64
	for _, item := range listedCards {
		if item["label"] == "SYSTEM CARD" {
			systemCardID = int64(item["id"].(float64))
			if item["status"] != "ACTIVE" { t.Fatalf("login should activate SYSTEM CARD, got %v", item["status"]) }
		}
	}
	if systemCardID == 0 { t.Fatal("SYSTEM CARD id not found") }

	created := call(http.MethodPost, "/api/v1/cards", `{"label":"Travel","card_no":"TRAVEL-001"}`, token)
	if created.Code != http.StatusCreated { t.Fatalf("create card status=%d body=%s", created.Code, created.Body.String()) }
	cardData := decodeJSON(created)
	cardID := int64(cardData["id"].(float64))

	inactiveTxn := call(http.MethodPost, "/api/v1/transactions", fmt.Sprintf(`{"card_id":%d,"amount":1200,"description":"coffee"}`, cardID), token)
	if inactiveTxn.Code != http.StatusConflict { t.Fatalf("inactive card transaction status=%d, want 409", inactiveTxn.Code) }
	activated := call(http.MethodPost, fmt.Sprintf("/api/v1/cards/%d/activate", cardID), "", token)
	if activated.Code != http.StatusOK { t.Fatalf("activate status=%d body=%s", activated.Code, activated.Body.String()) }
	createdTxn := call(http.MethodPost, "/api/v1/transactions", fmt.Sprintf(`{"card_id":%d,"amount":1200,"description":"coffee"}`, cardID), token)
	if createdTxn.Code != http.StatusCreated { t.Fatalf("create transaction status=%d body=%s", createdTxn.Code, createdTxn.Body.String()) }
	search := call(http.MethodGet, "/api/v1/transactions?keyword=coffee", "", token)
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), "coffee") { t.Fatalf("transaction search failed: %d %s", search.Code, search.Body.String()) }
	dateSearch := call(http.MethodGet, "/api/v1/transactions?from="+time.Now().UTC().Format("2006-01-02")+"&to="+time.Now().UTC().Format("2006-01-02"), "", token)
	if dateSearch.Code != http.StatusOK || !strings.Contains(dateSearch.Body.String(), "coffee") { t.Fatalf("transaction date filter failed: %d %s", dateSearch.Code, dateSearch.Body.String()) }
	details := call(http.MethodGet, fmt.Sprintf("/api/v1/transactions/%d", int64(decodeJSON(createdTxn)["id"].(float64))), "", token)
	if details.Code != http.StatusOK || !strings.Contains(details.Body.String(), "TRAVEL-001") { t.Fatalf("transaction details failed: %d %s", details.Code, details.Body.String()) }
	missingDetails := call(http.MethodGet, "/api/v1/transactions/999999999", "", token)
	if missingDetails.Code != http.StatusNotFound { t.Fatalf("missing transaction details status=%d, want 404", missingDetails.Code) }
	invalidDate := call(http.MethodGet, "/api/v1/transactions?from=not-a-date", "", token)
	if invalidDate.Code != http.StatusBadRequest { t.Fatalf("invalid date filter status=%d, want 400", invalidDate.Code) }
	summary := call(http.MethodGet, "/api/v1/transactions/summary", "", token)
	if summary.Code != http.StatusOK || !strings.Contains(summary.Body.String(), `"active_card_total_spending":1200`) { t.Fatalf("summary failed: %d %s", summary.Code, summary.Body.String()) }

	report := call(http.MethodGet, "/api/v1/transactions/report?from="+time.Now().UTC().Format("2006-01-02")+"&to="+time.Now().UTC().Format("2006-01-02"), "", token)
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), `"total_amount":1200`) || !strings.Contains(report.Body.String(), `"card_label":"Travel"`) {
		t.Fatalf("spending report failed: %d %s", report.Code, report.Body.String())
	}
	invalidReport := call(http.MethodGet, "/api/v1/transactions/report?from=bad", "", token)
	if invalidReport.Code != http.StatusBadRequest { t.Fatalf("invalid report date status=%d, want 400", invalidReport.Code) }
	oversizedReport := call(http.MethodGet, "/api/v1/transactions/report?from=2020-01-01&to=2022-01-01", "", token)
	if oversizedReport.Code != http.StatusBadRequest { t.Fatalf("oversized report range status=%d, want 400", oversizedReport.Code) }

	// Admin-configured spending limits turn over-limit transactions into approval requests.
	if _, err := db.ExecContext(context.Background(), "UPDATE users SET role='ADMIN' WHERE id=?", userID); err != nil { t.Fatal(err) }
	limit := call(http.MethodPut, fmt.Sprintf("/api/v1/admin/cards/%d/limit", cardID), `{"limit_amount":1500,"period":"DAILY"}`, token)
	if limit.Code != http.StatusOK { t.Fatalf("set card limit status=%d body=%s", limit.Code, limit.Body.String()) }
	overLimit := call(http.MethodPost, "/api/v1/transactions", fmt.Sprintf(`{"card_id":%d,"amount":400,"description":"limit test"}`, cardID), token)
	if overLimit.Code != http.StatusAccepted { t.Fatalf("over-limit transaction status=%d body=%s", overLimit.Code, overLimit.Body.String()) }
	approvalData := decodeJSON(overLimit)
	approvalID := int64(approvalData["approval_id"].(float64))
	approvals := call(http.MethodGet, "/api/v1/admin/approvals", "", token)
	if approvals.Code != http.StatusOK || !strings.Contains(approvals.Body.String(), `"PENDING"`) { t.Fatalf("admin approvals status=%d body=%s", approvals.Code, approvals.Body.String()) }
	approved := call(http.MethodPost, fmt.Sprintf("/api/v1/admin/approvals/%d/approve", approvalID), `{"note":"approved in integration test"}`, token)
	if approved.Code != http.StatusOK || !strings.Contains(approved.Body.String(), `"APPROVED"`) { t.Fatalf("approval decision status=%d body=%s", approved.Code, approved.Body.String()) }

	otherEmail := "other-" + suffix + "@example.test"
	other := call(http.MethodPost, "/api/v1/auth/register", fmt.Sprintf(`{"email":%q,"password":"integration-password"}`, otherEmail), "")
	if other.Code != http.StatusCreated { t.Fatalf("second register status=%d body=%s", other.Code, other.Body.String()) }
	otherData := decodeJSON(other)
	otherToken := otherData["access_token"].(string)
	otherUser := otherData["user"].(map[string]any)
	defer db.ExecContext(context.Background(), "DELETE FROM users WHERE id=?", int64(otherUser["id"].(float64)))
	defer func() {
		_, _ = db.ExecContext(context.Background(), "DELETE FROM wallet_disputes WHERE user_id IN (?,?)", userID, int64(otherUser["id"].(float64)))
		_, _ = db.ExecContext(context.Background(), `DELETE FROM wallet_entries WHERE transfer_id IN (
			SELECT id FROM wallet_transfers WHERE sender_account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?))
			OR recipient_account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?))
		) OR account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?))`,
			userID, int64(otherUser["id"].(float64)), userID, int64(otherUser["id"].(float64)), userID, int64(otherUser["id"].(float64)))
		_, _ = db.ExecContext(context.Background(), `DELETE FROM wallet_transfers WHERE reversal_of IN (SELECT original_id FROM (SELECT id AS original_id FROM wallet_transfers WHERE sender_account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?)) OR recipient_account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?))) AS originals)`, userID, int64(otherUser["id"].(float64)), userID, int64(otherUser["id"].(float64)))
		_, _ = db.ExecContext(context.Background(), `DELETE FROM wallet_transfers WHERE sender_account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?))
			OR recipient_account_id IN (SELECT id FROM wallet_accounts WHERE user_id IN (?,?))`,
			userID, int64(otherUser["id"].(float64)), userID, int64(otherUser["id"].(float64)))
		_, _ = db.ExecContext(context.Background(), "DELETE FROM wallet_accounts WHERE user_id IN (?,?)", userID, int64(otherUser["id"].(float64)))
	}()
	wallet := call(http.MethodGet, "/api/v1/wallet", "", token)
	if wallet.Code != http.StatusOK || !strings.Contains(wallet.Body.String(), `"currency":"KES"`) { t.Fatalf("wallet creation failed: %d %s", wallet.Code, wallet.Body.String()) }
	otherWallet := call(http.MethodGet, "/api/v1/wallet", "", otherToken)
	if otherWallet.Code != http.StatusOK { t.Fatalf("recipient wallet creation failed: %d %s", otherWallet.Code, otherWallet.Body.String()) }
	limits := call(http.MethodGet,"/api/v1/wallet/limits","",token)
	if limits.Code != http.StatusOK || !strings.Contains(limits.Body.String(),`"daily_limit":150000`) { t.Fatalf("default wallet limits failed: %d %s",limits.Code,limits.Body.String()) }
	sessions := call(http.MethodGet,"/api/v1/wallet/sessions","",token)
	if sessions.Code != http.StatusOK || !strings.Contains(sessions.Body.String(),`"current":true`) { t.Fatalf("device sessions failed: %d %s",sessions.Code,sessions.Body.String()) }
	var senderAccountID,recipientAccountID int64
	if err:=db.QueryRowContext(context.Background(),"SELECT id FROM wallet_accounts WHERE user_id=?",int64(otherUser["id"].(float64))).Scan(&senderAccountID); err!=nil { t.Fatal(err) }
	if err:=db.QueryRowContext(context.Background(),"SELECT id FROM wallet_accounts WHERE user_id=?",userID).Scan(&recipientAccountID); err!=nil { t.Fatal(err) }
	seedReference:="SEED-"+suffix
	seedResult,err:=db.ExecContext(context.Background(),`INSERT INTO wallet_transfers(reference,sender_account_id,recipient_account_id,amount,currency,memo,status,idempotency_key,request_hash) VALUES(?,?,?,100,'KES','reversal test','POSTED',?,?)`,seedReference,senderAccountID,recipientAccountID,"seed-"+suffix,strings.Repeat("a",64))
	if err!=nil { t.Fatalf("seed transfer: %v",err) }
	seedID,_:=seedResult.LastInsertId()
	if _,err:=db.ExecContext(context.Background(),"INSERT INTO wallet_entries(transfer_id,account_id,amount_signed) VALUES(?,?,?),(?,?,?)",seedID,senderAccountID,-100,seedID,recipientAccountID,100); err!=nil { t.Fatalf("seed ledger: %v",err) }
	receipt:=call(http.MethodGet,fmt.Sprintf("/api/v1/wallet/transfers/%d/receipt",seedID),"",token)
	if receipt.Code!=http.StatusOK || !strings.Contains(receipt.Body.String(),seedReference) { t.Fatalf("wallet receipt failed: %d %s",receipt.Code,receipt.Body.String()) }
	dispute:=call(http.MethodPost,"/api/v1/wallet/disputes",fmt.Sprintf(`{"transfer_id":%d,"reason":"OTHER","details":"integration dispute"}`,seedID),token)
	if dispute.Code!=http.StatusCreated { t.Fatalf("wallet dispute creation failed: %d %s",dispute.Code,dispute.Body.String()) }
	disputeID:=int64(decodeJSON(dispute)["id"].(float64))
	adminDisputes:=call(http.MethodGet,"/api/v1/admin/wallet/disputes","",token)
	if adminDisputes.Code!=http.StatusOK || !strings.Contains(adminDisputes.Body.String(),seedReference) { t.Fatalf("admin disputes failed: %d %s",adminDisputes.Code,adminDisputes.Body.String()) }
	reviewedDispute:=call(http.MethodPut,fmt.Sprintf("/api/v1/admin/wallet/disputes/%d",disputeID),`{"status":"REVIEWING","note":"reviewing test"}`,token)
	if reviewedDispute.Code!=http.StatusOK { t.Fatalf("review dispute failed: %d %s",reviewedDispute.Code,reviewedDispute.Body.String()) }
	reversal:=call(http.MethodPost,fmt.Sprintf("/api/v1/admin/wallet/transfers/%d/reverse",seedID),"",token)
	if reversal.Code!=http.StatusCreated || !strings.Contains(reversal.Body.String(),`"status":"REVERSED"`) { t.Fatalf("wallet reversal failed: %d %s",reversal.Code,reversal.Body.String()) }
	secondReversal:=call(http.MethodPost,fmt.Sprintf("/api/v1/admin/wallet/transfers/%d/reverse",seedID),"",token)
	if secondReversal.Code!=http.StatusConflict { t.Fatalf("second reversal status=%d, want 409",secondReversal.Code) }
	var reversalID,reversalEntries int64
	if err:=db.QueryRowContext(context.Background(),"SELECT id FROM wallet_transfers WHERE reversal_of=?",seedID).Scan(&reversalID); err!=nil { t.Fatalf("find reversal transfer: %v",err) }
	if err:=db.QueryRowContext(context.Background(),"SELECT COUNT(*) FROM wallet_entries WHERE transfer_id=?",reversalID).Scan(&reversalEntries); err!=nil || reversalEntries!=2 { t.Fatalf("reversal ledger postings=%d err=%v reversal_id=%d",reversalEntries,err,reversalID) }
	var originalStatus string
	if err:=db.QueryRowContext(context.Background(),"SELECT status FROM wallet_transfers WHERE id=?",seedID).Scan(&originalStatus); err!=nil || originalStatus!="REVERSED" { t.Fatalf("original transfer status=%q err=%v",originalStatus,err) }
	reconciliation:=call(http.MethodGet,"/api/v1/admin/wallet/reconciliation","",token)
	if reconciliation.Code!=http.StatusOK || !strings.Contains(reconciliation.Body.String(),`"status":"BALANCED"`) { t.Fatalf("wallet reconciliation failed: %d %s",reconciliation.Code,reconciliation.Body.String()) }
	setLimits:=call(http.MethodPut,fmt.Sprintf("/api/v1/admin/wallets/%d/limits",userID),`{"per_transfer_limit":5000,"daily_limit":10000,"weekly_limit":20000}`,token)
	if setLimits.Code!=http.StatusOK { t.Fatalf("wallet limits update failed: %d %s",setLimits.Code,setLimits.Body.String()) }
	freeze:=call(http.MethodPut,fmt.Sprintf("/api/v1/admin/wallets/%d/freeze",userID),"",token)
	if freeze.Code!=http.StatusOK { t.Fatalf("wallet freeze failed: %d %s",freeze.Code,freeze.Body.String()) }
	frozenWallet:=call(http.MethodGet,"/api/v1/wallet","",token)
	if frozenWallet.Code!=http.StatusOK || !strings.Contains(frozenWallet.Body.String(),`"frozen":true`) { t.Fatalf("frozen wallet status missing: %d %s",frozenWallet.Code,frozenWallet.Body.String()) }
	unfreeze:=call(http.MethodPut,fmt.Sprintf("/api/v1/admin/wallets/%d/unfreeze",userID),"",token)
	if unfreeze.Code!=http.StatusOK { t.Fatalf("wallet unfreeze failed: %d %s",unfreeze.Code,unfreeze.Body.String()) }
	pinSetup := call(http.MethodPut, "/api/v1/wallet/pin", `{"pin":"123456"}`, token)
	if pinSetup.Code != http.StatusOK { t.Fatalf("transaction PIN setup failed: %d %s", pinSetup.Code, pinSetup.Body.String()) }
	insufficient := callWithKey(http.MethodPost, "/api/v1/wallet/transfers", fmt.Sprintf(`{"recipient_email":%q,"amount":100,"memo":"test","pin":"123456"}`, otherEmail), token, "wallet-test-"+suffix)
	if insufficient.Code != http.StatusConflict || !strings.Contains(insufficient.Body.String(), "insufficient wallet balance") { t.Fatalf("wallet must reject unfunded transfer: %d %s", insufficient.Code, insufficient.Body.String()) }
	crossUser := call(http.MethodGet, fmt.Sprintf("/api/v1/cards/%d", cardID), "", otherToken)
	if crossUser.Code != http.StatusNotFound { t.Fatalf("cross-user card access status=%d, want 404", crossUser.Code) }
	crossUserReport := call(http.MethodGet, "/api/v1/transactions/report?from="+time.Now().UTC().Format("2006-01-02")+"&to="+time.Now().UTC().Format("2006-01-02"), "", otherToken)
	if crossUserReport.Code != http.StatusOK || !strings.Contains(crossUserReport.Body.String(), `"total_amount":0`) || strings.Contains(crossUserReport.Body.String(), `"card_label":"Travel"`) {
		t.Fatalf("cross-user report leaked data: %d %s", crossUserReport.Code, crossUserReport.Body.String())
	}

	deleted := call(http.MethodDelete, fmt.Sprintf("/api/v1/cards/%d", cardID), "", token)
	if deleted.Code != http.StatusOK { t.Fatalf("delete card status=%d body=%s", deleted.Code, deleted.Body.String()) }
	protected := call(http.MethodDelete, fmt.Sprintf("/api/v1/cards/%d", systemCardID), "", token)
	if protected.Code != http.StatusNotFound { t.Fatalf("system card deletion status=%d, want 404", protected.Code) }
}
