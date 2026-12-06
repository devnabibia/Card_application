package main

import (
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
    "time"
    "github.com/golang-jwt/jwt/v5"
)

func TestSummaryCacheKeyIsUserScoped(t *testing.T) {
    if got, want := summaryCacheKey(42), "summary:42"; got != want { t.Fatalf("got %q, want %q", got, want) }
    if summaryCacheKey(42) == summaryCacheKey(43) { t.Fatal("different users must not share summary cache entries") }
}

func TestTokenRoundTrip(t *testing.T) {
    a := &app{jwtKey: []byte(strings.Repeat("s", 32))}
    token, err := a.token(17); if err != nil { t.Fatal(err) }
    parsed, err := jwt.ParseWithClaims(token, &claims{}, func(t *jwt.Token) (any, error) { return a.jwtKey, nil })
    if err != nil { t.Fatal(err) }
    got, ok := parsed.Claims.(*claims)
    if !ok || !parsed.Valid || got.UserID != 17 { t.Fatalf("unexpected claims: %#v", parsed.Claims) }
    if got.ExpiresAt == nil || got.ExpiresAt.Time.Before(time.Now()) { t.Fatal("token should have a future expiry") }
}

func TestAuthMiddleware(t *testing.T) {
    a := &app{jwtKey: []byte(strings.Repeat("k", 32))}
    called := false
    handler := a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; if uid(r) != 9 { t.Errorf("uid = %d, want 9", uid(r)) }; w.WriteHeader(http.StatusNoContent) }))
    missing := httptest.NewRecorder(); handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/", nil))
    if missing.Code != http.StatusUnauthorized || called { t.Fatal("missing token must be rejected") }
    token, err := a.token(9); if err != nil { t.Fatal(err) }
    req := httptest.NewRequest(http.MethodGet, "/", nil); req.Header.Set("Authorization", "Bearer "+token)
    rec := httptest.NewRecorder(); handler.ServeHTTP(rec, req)
    if rec.Code != http.StatusNoContent || !called { t.Fatalf("valid token response=%d called=%v", rec.Code, called) }
}

func TestDecodeRejectsUnknownAndTrailingJSON(t *testing.T) {
    bodies := []string{`{"email":"a@example.com","unexpected":true}`, `{"email":"a@example.com"} {"email":"b@example.com"}`}
    for _, body := range bodies {
        req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)); rec := httptest.NewRecorder()
        var dst struct { Email string ` + "`json:"email"`" + ` }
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