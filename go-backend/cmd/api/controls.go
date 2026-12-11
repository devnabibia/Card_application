package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func migrateControls(ctx context.Context, db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS card_limits (
			card_id BIGINT PRIMARY KEY,
			limit_amount BIGINT NOT NULL,
			period ENUM('DAILY','MONTHLY') NOT NULL DEFAULT 'DAILY',
			created_by BIGINT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			CONSTRAINT fk_card_limits_card FOREIGN KEY(card_id) REFERENCES cards(id) ON DELETE CASCADE,
			CONSTRAINT fk_card_limits_user FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
		)`,
		`CREATE TABLE IF NOT EXISTS approval_requests (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			user_id BIGINT NOT NULL,
			card_id BIGINT NOT NULL,
			amount BIGINT NOT NULL,
			description VARCHAR(200) NOT NULL,
			status ENUM('PENDING','APPROVED','REJECTED') NOT NULL DEFAULT 'PENDING',
			reviewed_by BIGINT NULL,
			review_note VARCHAR(500) NOT NULL DEFAULT '',
			requested_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			reviewed_at TIMESTAMP NULL,
			CONSTRAINT fk_approval_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_approval_card FOREIGN KEY(card_id) REFERENCES cards(id) ON DELETE CASCADE,
			CONSTRAINT fk_approval_reviewer FOREIGN KEY(reviewed_by) REFERENCES users(id) ON DELETE SET NULL,
			INDEX idx_approval_status(status, requested_at)
		)`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			actor_user_id BIGINT NULL,
			action VARCHAR(80) NOT NULL,
			entity_type VARCHAR(40) NOT NULL,
			entity_id BIGINT NOT NULL DEFAULT 0,
			details JSON NULL,
			ip_address VARCHAR(64) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			INDEX idx_audit_created(created_at),
			INDEX idx_audit_actor(actor_user_id),
			CONSTRAINT fk_audit_actor FOREIGN KEY(actor_user_id) REFERENCES users(id) ON DELETE SET NULL
		)`,
		`CREATE TABLE IF NOT EXISTS risk_alerts (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			user_id BIGINT NOT NULL,
			card_id BIGINT NOT NULL,
			approval_id BIGINT NULL,
			alert_type VARCHAR(60) NOT NULL,
			severity ENUM('LOW','MEDIUM','HIGH') NOT NULL DEFAULT 'MEDIUM',
			message VARCHAR(500) NOT NULL,
			status ENUM('OPEN','REVIEWED','DISMISSED') NOT NULL DEFAULT 'OPEN',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT fk_risk_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_risk_card FOREIGN KEY(card_id) REFERENCES cards(id) ON DELETE CASCADE,
			CONSTRAINT fk_risk_approval FOREIGN KEY(approval_id) REFERENCES approval_requests(id) ON DELETE SET NULL,
			INDEX idx_risk_status(status, created_at)
		)`,
		`CREATE TABLE IF NOT EXISTS security_events (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			email VARCHAR(190) NOT NULL DEFAULT '',
			ip_address VARCHAR(64) NOT NULL DEFAULT '',
			event_type VARCHAR(40) NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			INDEX idx_security_event_type(event_type,created_at)
		)`,
		`CREATE TABLE IF NOT EXISTS transaction_idempotency (
			user_id BIGINT NOT NULL,
			idempotency_key VARCHAR(128) NOT NULL,
			transaction_id BIGINT NULL,
			approval_id BIGINT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY(user_id,idempotency_key),
			CONSTRAINT fk_idempotency_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_idempotency_transaction FOREIGN KEY(transaction_id) REFERENCES transactions(id) ON DELETE CASCADE,
			CONSTRAINT fk_idempotency_approval FOREIGN KEY(approval_id) REFERENCES approval_requests(id) ON DELETE CASCADE
		)`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil { return fmt.Errorf("controls migration: %w", err) }
	}
	var roleColumnCount int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='role'").Scan(&roleColumnCount); err != nil { return fmt.Errorf("check user role column: %w", err) }
	if roleColumnCount == 0 { if _, err := db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'USER'"); err != nil { return fmt.Errorf("add user role column: %w", err) } }
	var tokenVersionColumnCount int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='token_version'").Scan(&tokenVersionColumnCount); err != nil { return fmt.Errorf("check token version column: %w", err) }
	if tokenVersionColumnCount == 0 { if _, err := db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN token_version BIGINT NOT NULL DEFAULT 0"); err != nil { return fmt.Errorf("add token version column: %w", err) } }
	if adminEmail := strings.ToLower(strings.TrimSpace(env("ADMIN_EMAIL", ""))); adminEmail != "" {
		if _, err := db.ExecContext(ctx, "UPDATE users SET role='ADMIN' WHERE email=?", adminEmail); err != nil { return fmt.Errorf("bootstrap admin: %w", err) }
	}
	return nil
}

func (a *app) adminOnly(next http.Handler) http.Handler {
	return a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var role string
		if err := a.db.QueryRowContext(r.Context(), "SELECT role FROM users WHERE id=?", uid(r)).Scan(&role); err != nil || role != "ADMIN" {
			writeError(w, http.StatusForbidden, "administrator role required")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (a *app) audit(r *http.Request, action, entity string, entityID int64, details string) {
	if _, err := a.db.ExecContext(r.Context(),
		"INSERT INTO audit_logs(actor_user_id,action,entity_type,entity_id,details,ip_address) VALUES(?,?,?,?,?,?)",
		uid(r), action, entity, entityID, details, r.RemoteAddr); err != nil {
		log.Printf("audit log write failed action=%s entity=%s id=%d: %v", action, entity, entityID, err)
	}
}

func (a *app) listUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), "SELECT id,email,role,created_at,updated_at FROM users ORDER BY id DESC LIMIT 500")
	if err != nil { writeError(w,500,"could not list users"); return }; defer rows.Close()
	type item struct { ID int64 `json:"id"`; Email string `json:"email"`; Role string `json:"role"`; CreatedAt time.Time `json:"date_created"`; UpdatedAt time.Time `json:"date_modified"` }
	out := []item{}
	for rows.Next() { var v item; if err := rows.Scan(&v.ID,&v.Email,&v.Role,&v.CreatedAt,&v.UpdatedAt); err != nil { writeError(w,500,"could not read users"); return }; out=append(out,v) }
	if err := rows.Err(); err != nil { writeError(w,500,"could not finish reading users"); return }
	writeJSON(w,200,out)
}

func (a *app) setUserRole(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r); if !ok { return }
	var in struct { Role string `json:"role"` }
	if !decode(w, r, &in) { return }
	in.Role = strings.ToUpper(strings.TrimSpace(in.Role))
	if in.Role != "ADMIN" && in.Role != "USER" { writeError(w, 400, "role must be ADMIN or USER"); return }
	if id == uid(r) && in.Role != "ADMIN" {
		writeError(w, http.StatusConflict, "you cannot remove your own administrator access")
		return
	}
	res, err := a.db.ExecContext(r.Context(), "UPDATE users SET role=? WHERE id=?", in.Role, id)
	if err != nil { writeError(w, 500, "could not update role"); return }
	n, rowsErr := res.RowsAffected()
	if rowsErr != nil { writeError(w, 500, "could not verify role update"); return }
	if n == 0 {
		var exists int
		if err := a.db.QueryRowContext(r.Context(), "SELECT 1 FROM users WHERE id=?", id).Scan(&exists); err == sql.ErrNoRows {
			writeError(w, 404, "user not found")
			return
		} else if err != nil {
			writeError(w, 500, "could not verify user")
			return
		}
	}
	a.audit(r, "USER_ROLE_UPDATED", "USER", id, `{"role":"`+in.Role+`"}`)
	writeJSON(w, 200, map[string]any{"user_id": id, "role": in.Role})
}

func (a *app) setCardLimit(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r); if !ok { return }
	var in struct { Amount int64 `json:"limit_amount"`; Period string `json:"period"` }
	if !decode(w, r, &in) { return }
	in.Period = strings.ToUpper(strings.TrimSpace(in.Period))
	if in.Amount <= 0 || (in.Period != "DAILY" && in.Period != "MONTHLY") { writeError(w, 400, "positive limit_amount and DAILY or MONTHLY period are required"); return }
	var owner int64
	if err := a.db.QueryRowContext(r.Context(), "SELECT user_id FROM cards WHERE id=?", id).Scan(&owner); err != nil { writeError(w, 404, "card not found"); return }
	_, err := a.db.ExecContext(r.Context(), `INSERT INTO card_limits(card_id,limit_amount,period,created_by) VALUES(?,?,?,?)
		ON DUPLICATE KEY UPDATE limit_amount=VALUES(limit_amount),period=VALUES(period),created_by=VALUES(created_by)`, id, in.Amount, in.Period, uid(r))
	if err != nil { writeError(w, 500, "could not save card limit"); return }
	a.audit(r, "CARD_LIMIT_SET", "CARD", id, fmt.Sprintf(`{"limit_amount":%d,"period":"%s"}`, in.Amount, in.Period))
	writeJSON(w, 200, map[string]any{"card_id": id, "limit_amount": in.Amount, "period": in.Period})
}

func (a *app) getCardLimit(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w,r); if !ok { return }
	var owner int64
	if err := a.db.QueryRowContext(r.Context(),"SELECT user_id FROM cards WHERE id=?",id).Scan(&owner); err != nil || owner != uid(r) { writeError(w,404,"card not found"); return }
	var amount int64; var period string
	if err := a.db.QueryRowContext(r.Context(),"SELECT limit_amount,period FROM card_limits WHERE card_id=?",id).Scan(&amount,&period); err == sql.ErrNoRows { writeJSON(w,200,map[string]any{"card_id":id,"limit_amount":nil,"period":nil}); return } else if err != nil { writeError(w,500,"could not read card limit"); return }
	writeJSON(w,200,map[string]any{"card_id":id,"limit_amount":amount,"period":period})
}

func (a *app) updateRiskAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w,r); if !ok { return }
	var in struct { Status string `json:"status"` }
	if !decode(w,r,&in) { return }
	in.Status = strings.ToUpper(strings.TrimSpace(in.Status))
	if in.Status != "REVIEWED" && in.Status != "DISMISSED" { writeError(w,400,"status must be REVIEWED or DISMISSED"); return }
	res,err:=a.db.ExecContext(r.Context(),"UPDATE risk_alerts SET status=? WHERE id=?",in.Status,id)
	if err!=nil { writeError(w,500,"could not update risk alert"); return }
	n, rowsErr := res.RowsAffected()
	if rowsErr != nil { writeError(w,500,"could not verify risk alert update"); return }
	if n == 0 {
		var exists int
		if err := a.db.QueryRowContext(r.Context(), "SELECT 1 FROM risk_alerts WHERE id=?", id).Scan(&exists); err == sql.ErrNoRows {
			writeError(w,404,"risk alert not found")
			return
		} else if err != nil {
			writeError(w,500,"could not verify risk alert")
			return
		}
	}
	a.audit(r,"RISK_ALERT_"+in.Status,"RISK_ALERT",id,`{"status":"`+in.Status+`"}`)
	writeJSON(w,200,map[string]any{"alert_id":id,"status":in.Status})
}

func (a *app) requestApproval(w http.ResponseWriter, r *http.Request) {
	var in struct { CardID int64 `json:"card_id"`; Amount int64 `json:"amount"`; Description string `json:"description"` }
	if !decode(w, r, &in) { return }
	in.Description = strings.TrimSpace(in.Description)
	if in.CardID < 1 || in.Amount <= 0 || in.Description == "" || len(in.Description) > 200 { writeError(w, 400, "card_id, positive amount and description are required"); return }
	var status string
	if err := a.db.QueryRowContext(r.Context(), "SELECT status FROM cards WHERE id=? AND user_id=?", in.CardID, uid(r)).Scan(&status); err != nil { writeError(w, 404, "card not found"); return }
	if status != "ACTIVE" { writeError(w, 409, "card must be active to request approval"); return }
	res, err := a.db.ExecContext(r.Context(), "INSERT INTO approval_requests(user_id,card_id,amount,description) VALUES(?,?,?,?)", uid(r), in.CardID, in.Amount, in.Description)
	if err != nil { writeError(w, 500, "could not submit approval request"); return }
	id, _ := res.LastInsertId()
	a.audit(r, "APPROVAL_REQUESTED", "APPROVAL", id, fmt.Sprintf(`{"card_id":%d,"amount":%d}`, in.CardID, in.Amount))
	threshold, _ := strconv.ParseInt(env("RISK_ALERT_THRESHOLD", "100000"), 10, 64)
	if threshold > 0 && in.Amount >= threshold {
		_, _ = a.db.ExecContext(r.Context(), "INSERT INTO risk_alerts(user_id,card_id,approval_id,alert_type,severity,message) VALUES(?,?,?,'HIGH_VALUE_REQUEST','HIGH',?)", uid(r), in.CardID, id, fmt.Sprintf("High-value request of %d requires review", in.Amount))
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"approval_id": id, "status": "PENDING", "message": "request submitted for administrator review"})
}

func (a *app) listMyApprovals(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), "SELECT id,card_id,amount,description,status,requested_at,review_note FROM approval_requests WHERE user_id=? ORDER BY requested_at DESC LIMIT 200", uid(r))
	if err != nil { writeError(w, 500, "could not list approval requests"); return }; defer rows.Close()
	type item struct { ID int64 `json:"id"`; CardID int64 `json:"card_id"`; Amount int64 `json:"amount"`; Description string `json:"description"`; Status string `json:"status"`; RequestedAt time.Time `json:"requested_at"`; ReviewNote string `json:"review_note"` }
	out := []item{}
	for rows.Next() { var v item; if err := rows.Scan(&v.ID,&v.CardID,&v.Amount,&v.Description,&v.Status,&v.RequestedAt,&v.ReviewNote); err != nil { writeError(w,500,"could not read approval requests"); return }; out=append(out,v) }
	if err := rows.Err(); err != nil { writeError(w,500,"could not finish reading approvals"); return }
	writeJSON(w,200,out)
}

func (a *app) listApprovals(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), "SELECT id,user_id,card_id,amount,description,status,requested_at FROM approval_requests ORDER BY (status='PENDING') DESC, requested_at DESC LIMIT 500")
	if err != nil { writeError(w,500,"could not list approvals"); return }; defer rows.Close()
	type item struct { ID int64 `json:"id"`; UserID int64 `json:"user_id"`; CardID int64 `json:"card_id"`; Amount int64 `json:"amount"`; Description string `json:"description"`; Status string `json:"status"`; RequestedAt time.Time `json:"requested_at"` }
	out:=[]item{}
	for rows.Next(){var v item;if err:=rows.Scan(&v.ID,&v.UserID,&v.CardID,&v.Amount,&v.Description,&v.Status,&v.RequestedAt);err!=nil{writeError(w,500,"could not read approvals");return};out=append(out,v)}
	if err:=rows.Err();err!=nil{writeError(w,500,"could not finish approvals");return}
	writeJSON(w,200,out)
}

func (a *app) reviewApproval(w http.ResponseWriter, r *http.Request, decision string) {
	id, ok := pathID(w,r); if !ok { return }
	var in struct { Note string `json:"note"` }
	if r.Body != nil && r.ContentLength != 0 { if !decode(w,r,&in) { return } }
	in.Note = strings.TrimSpace(in.Note); if len(in.Note)>500 { writeError(w,400,"note must be at most 500 characters");return }
	tx,err:=a.db.BeginTx(r.Context(),nil);if err!=nil{writeError(w,500,"could not review request");return};defer tx.Rollback()
	var userID,cardID,amount int64;var description,status string
	err=tx.QueryRowContext(r.Context(),"SELECT user_id,card_id,amount,description,status FROM approval_requests WHERE id=? FOR UPDATE",id).Scan(&userID,&cardID,&amount,&description,&status)
	if err!=nil{writeError(w,404,"approval request not found");return};if status!="PENDING"{writeError(w,409,"approval request has already been reviewed");return}
	if decision=="APPROVED" {
		var cardStatus string
		if err=tx.QueryRowContext(r.Context(),"SELECT status FROM cards WHERE id=? AND user_id=?",cardID,userID).Scan(&cardStatus);err!=nil||cardStatus!="ACTIVE"{writeError(w,409,"card is no longer active");return}
		if _,err=tx.ExecContext(r.Context(),"INSERT INTO transactions(card_id,amount,description) VALUES(?,?,?)",cardID,amount,description);err!=nil{writeError(w,500,"could not record approved transaction");return}
	}
	_,err=tx.ExecContext(r.Context(),"UPDATE approval_requests SET status=?,reviewed_by=?,review_note=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?",decision,uid(r),in.Note,id)
	if err!=nil{writeError(w,500,"could not save approval decision");return}
	if err=tx.Commit();err!=nil{writeError(w,500,"could not complete approval decision");return}
	details, _ := json.Marshal(map[string]string{"note": in.Note})
	a.audit(r,"APPROVAL_"+decision,"APPROVAL",id,string(details))
	if a.cache!=nil{_ = a.cache.Del(r.Context(),summaryCacheKey(userID)).Err()}
	writeJSON(w,200,map[string]any{"approval_id":id,"status":decision})
}

func (a *app) listAuditLogs(w http.ResponseWriter, r *http.Request) {
	rows,err:=a.db.QueryContext(r.Context(),"SELECT id,actor_user_id,action,entity_type,entity_id,COALESCE(details,JSON_OBJECT()),ip_address,created_at FROM audit_logs ORDER BY created_at DESC LIMIT 500")
	if err!=nil{writeError(w,500,"could not list audit logs");return};defer rows.Close()
	type item struct{ID int64 `json:"id"`;ActorUserID *int64 `json:"actor_user_id"`;Action string `json:"action"`;EntityType string `json:"entity_type"`;EntityID int64 `json:"entity_id"`;Details string `json:"details"`;IPAddress string `json:"ip_address"`;CreatedAt time.Time `json:"created_at"`}
	out:=[]item{}
	for rows.Next(){var v item;if err:=rows.Scan(&v.ID,&v.ActorUserID,&v.Action,&v.EntityType,&v.EntityID,&v.Details,&v.IPAddress,&v.CreatedAt);err!=nil{writeError(w,500,"could not read audit logs");return};out=append(out,v)}
	if err:=rows.Err();err!=nil{writeError(w,500,"could not finish audit logs");return};writeJSON(w,200,out)
}

func (a *app) listRiskAlerts(w http.ResponseWriter, r *http.Request) {
	rows,err:=a.db.QueryContext(r.Context(),"SELECT id,user_id,card_id,approval_id,alert_type,severity,message,status,created_at FROM risk_alerts ORDER BY (status='OPEN') DESC,created_at DESC LIMIT 500")
	if err!=nil{writeError(w,500,"could not list risk alerts");return};defer rows.Close()
	type item struct{ID int64 `json:"id"`;UserID int64 `json:"user_id"`;CardID int64 `json:"card_id"`;ApprovalID *int64 `json:"approval_id"`;AlertType string `json:"alert_type"`;Severity string `json:"severity"`;Message string `json:"message"`;Status string `json:"status"`;CreatedAt time.Time `json:"created_at"`}
	out:=[]item{}
	for rows.Next(){var v item;if err:=rows.Scan(&v.ID,&v.UserID,&v.CardID,&v.ApprovalID,&v.AlertType,&v.Severity,&v.Message,&v.Status,&v.CreatedAt);err!=nil{writeError(w,500,"could not read risk alerts");return};out=append(out,v)}
	if err:=rows.Err();err!=nil{writeError(w,500,"could not finish risk alerts");return};writeJSON(w,200,out)
}

func (a *app) listSecurityEvents(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), "SELECT id,email,ip_address,event_type,created_at FROM security_events ORDER BY id DESC LIMIT 100")
	if err != nil { writeError(w, 500, "could not load security events"); return }
	defer rows.Close()
	type event struct { ID int64 `json:"id"`; Email string `json:"email"`; IPAddress string `json:"ip_address"`; EventType string `json:"event_type"`; CreatedAt time.Time `json:"created_at"` }
	out := []event{}
	for rows.Next() { var item event; if err := rows.Scan(&item.ID,&item.Email,&item.IPAddress,&item.EventType,&item.CreatedAt); err != nil { writeError(w,500,"could not read security events"); return }; out=append(out,item) }
	if err := rows.Err(); err != nil { writeError(w,500,"could not finish reading security events"); return }
	writeJSON(w,200,out)
}

func (a *app) adminMetrics(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	metrics := map[string]any{"status":"healthy"}
	queries := []struct { key, query string }{
		{"registered_users","SELECT COUNT(*) FROM users"},
		{"cards","SELECT COUNT(*) FROM cards"},
		{"transactions","SELECT COUNT(*) FROM transactions"},
		{"pending_approvals","SELECT COUNT(*) FROM approval_requests WHERE status='PENDING'"},
		{"open_risk_alerts","SELECT COUNT(*) FROM risk_alerts WHERE status='OPEN'"},
	}
	for _, item := range queries { var count int64; if err := a.db.QueryRowContext(ctx,item.query).Scan(&count); err != nil { writeError(w,503,"could not collect platform metrics"); return }; metrics[item.key]=count }
	if err := a.db.PingContext(ctx); err != nil { metrics["status"]="degraded"; writeError(w,503,"database health check failed"); return }
	metrics["database"]="connected"
	metrics["database_check_ms"]=time.Since(started).Milliseconds()
	metrics["observed_at"]=time.Now().UTC()
	writeJSON(w,200,metrics)
}
