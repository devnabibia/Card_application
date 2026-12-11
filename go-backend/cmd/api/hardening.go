package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func migrateHardening(ctx context.Context, db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS login_sessions (
			session_id CHAR(64) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			user_agent VARCHAR(255) NOT NULL DEFAULT '',
			ip_address VARCHAR(64) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			last_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			revoked_at TIMESTAMP NULL,
			INDEX idx_login_sessions_user(user_id, revoked_at, last_seen_at),
			CONSTRAINT fk_login_session_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS wallet_limits (
			user_id BIGINT PRIMARY KEY,
			per_transfer_limit BIGINT NOT NULL DEFAULT 70000,
			daily_limit BIGINT NOT NULL DEFAULT 150000,
			weekly_limit BIGINT NOT NULL DEFAULT 500000,
			updated_by BIGINT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			CONSTRAINT fk_wallet_limits_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_wallet_limits_admin FOREIGN KEY(updated_by) REFERENCES users(id) ON DELETE SET NULL,
			CONSTRAINT chk_wallet_limit_transfer CHECK(per_transfer_limit > 0),
			CONSTRAINT chk_wallet_limit_daily CHECK(daily_limit > 0),
			CONSTRAINT chk_wallet_limit_weekly CHECK(weekly_limit > 0)
		)`,
		`CREATE TABLE IF NOT EXISTS wallet_disputes (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			transfer_id BIGINT NOT NULL,
			user_id BIGINT NOT NULL,
			reason VARCHAR(40) NOT NULL,
			details VARCHAR(1000) NOT NULL DEFAULT '',
			status ENUM('OPEN','REVIEWING','RESOLVED','REJECTED') NOT NULL DEFAULT 'OPEN',
			admin_note VARCHAR(1000) NOT NULL DEFAULT '',
			reviewed_by BIGINT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			INDEX idx_wallet_disputes_status(status, created_at),
			INDEX idx_wallet_disputes_user(user_id, created_at),
			CONSTRAINT fk_wallet_dispute_transfer FOREIGN KEY(transfer_id) REFERENCES wallet_transfers(id) ON DELETE RESTRICT,
			CONSTRAINT fk_wallet_dispute_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT,
			CONSTRAINT fk_wallet_dispute_reviewer FOREIGN KEY(reviewed_by) REFERENCES users(id) ON DELETE SET NULL
		)`,
		`CREATE TABLE IF NOT EXISTS wallet_risk_events (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			user_id BIGINT NOT NULL,
			transfer_id BIGINT NULL,
			event_type VARCHAR(60) NOT NULL,
			severity ENUM('LOW','MEDIUM','HIGH') NOT NULL DEFAULT 'MEDIUM',
			details VARCHAR(500) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			INDEX idx_wallet_risk_created(created_at),
			INDEX idx_wallet_risk_user(user_id, created_at),
			CONSTRAINT fk_wallet_risk_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_wallet_risk_transfer FOREIGN KEY(transfer_id) REFERENCES wallet_transfers(id) ON DELETE SET NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("hardening migration: %w", err)
		}
	}
	var frozenColumn int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='wallet_accounts' AND COLUMN_NAME='is_frozen'").Scan(&frozenColumn); err != nil {
		return fmt.Errorf("check wallet freeze column: %w", err)
	}
	if frozenColumn == 0 {
		if _, err := db.ExecContext(ctx, "ALTER TABLE wallet_accounts ADD COLUMN is_frozen BOOLEAN NOT NULL DEFAULT FALSE"); err != nil {
			return fmt.Errorf("add wallet freeze column: %w", err)
		}
	}
	return nil
}

func (a *app) walletLimits(w http.ResponseWriter, r *http.Request) {
	type limits struct {
		PerTransfer int64 `json:"per_transfer_limit"`
		Daily       int64 `json:"daily_limit"`
		Weekly      int64 `json:"weekly_limit"`
	}
	out := limits{PerTransfer: 70000, Daily: 150000, Weekly: 500000}
	err := a.db.QueryRowContext(r.Context(), "SELECT per_transfer_limit,daily_limit,weekly_limit FROM wallet_limits WHERE user_id=?", uid(r)).Scan(&out.PerTransfer, &out.Daily, &out.Weekly)
	if err != nil && err != sql.ErrNoRows {
		writeError(w, http.StatusInternalServerError, "could not load wallet limits")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *app) setWalletLimits(w http.ResponseWriter, r *http.Request) {
	userID, ok := pathID(w, r)
	if !ok { return }
	var in struct {
		PerTransfer int64 `json:"per_transfer_limit"`
		Daily int64 `json:"daily_limit"`
		Weekly int64 `json:"weekly_limit"`
	}
	if !decode(w, r, &in) { return }
	if !validWalletLimits(in.PerTransfer,in.Daily,in.Weekly) {
		writeError(w, http.StatusBadRequest, "limits must satisfy 1 <= per-transfer <= daily <= weekly <= 50,000,000 KES")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `INSERT INTO wallet_limits(user_id,per_transfer_limit,daily_limit,weekly_limit,updated_by)
		VALUES(?,?,?,?,?) ON DUPLICATE KEY UPDATE per_transfer_limit=VALUES(per_transfer_limit),daily_limit=VALUES(daily_limit),weekly_limit=VALUES(weekly_limit),updated_by=VALUES(updated_by)`,
		userID, in.PerTransfer, in.Daily, in.Weekly, uid(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update wallet limits")
		return
	}
	a.audit(r, "WALLET_LIMITS_UPDATED", "USER", userID, fmt.Sprintf(`{"per_transfer":%d,"daily":%d,"weekly":%d}`, in.PerTransfer, in.Daily, in.Weekly))
	writeJSON(w, http.StatusOK, map[string]any{"user_id": userID, "per_transfer_limit": in.PerTransfer, "daily_limit": in.Daily, "weekly_limit": in.Weekly})
}

func validWalletLimits(perTransfer,daily,weekly int64) bool {
	return perTransfer >= 1 && perTransfer <= 70000 && daily >= perTransfer && weekly >= daily && weekly <= 50000000
}

func walletRiskSignal(amount,recent int64) (string,string) {
	if amount >= 50000 { return "HIGH_VALUE_TRANSFER","MEDIUM" }
	if recent >= 5 { return "TRANSFER_VELOCITY","HIGH" }
	return "",""
}

func checkWalletTransferLimits(ctx context.Context, tx *sql.Tx, userID, accountID, amount int64) error {
	perTransfer, daily, weekly := int64(70000), int64(150000), int64(500000)
	err := tx.QueryRowContext(ctx, "SELECT per_transfer_limit,daily_limit,weekly_limit FROM wallet_limits WHERE user_id=?", userID).Scan(&perTransfer, &daily, &weekly)
	if err != nil && err != sql.ErrNoRows { return fmt.Errorf("could not read wallet limits") }
	if amount > perTransfer { return fmt.Errorf("transfer exceeds your per-transfer limit of KES %d", perTransfer) }
	var sentToday, sentWeek int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(amount),0) FROM wallet_transfers WHERE sender_account_id=? AND status='POSTED' AND created_at >= UTC_DATE()", accountID).Scan(&sentToday); err != nil {
		return fmt.Errorf("could not check daily transfer limit")
	}
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(amount),0) FROM wallet_transfers WHERE sender_account_id=? AND status='POSTED' AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL WEEKDAY(UTC_DATE()) DAY)", accountID).Scan(&sentWeek); err != nil {
		return fmt.Errorf("could not check weekly transfer limit")
	}
	if sentToday+amount > daily { return fmt.Errorf("transfer would exceed your daily wallet limit of KES %d", daily) }
	if sentWeek+amount > weekly { return fmt.Errorf("transfer would exceed your weekly wallet limit of KES %d", weekly) }
	return nil
}

func (a *app) listWalletSessions(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT session_id,user_agent,ip_address,created_at,last_seen_at,expires_at,
		CASE WHEN revoked_at IS NULL THEN FALSE ELSE TRUE END
		FROM login_sessions WHERE user_id=? ORDER BY last_seen_at DESC LIMIT 50`, uid(r))
	if err != nil { writeError(w, 500, "could not list signed-in devices"); return }
	defer rows.Close()
	type item struct {
		ID string `json:"id"`
		UserAgent string `json:"user_agent"`
		IPAddress string `json:"ip_address"`
		CreatedAt time.Time `json:"created_at"`
		LastSeenAt time.Time `json:"last_seen_at"`
		ExpiresAt time.Time `json:"expires_at"`
		Revoked bool `json:"revoked"`
		Current bool `json:"current"`
	}
	out := []item{}
	for rows.Next() {
		var v item
		if err := rows.Scan(&v.ID,&v.UserAgent,&v.IPAddress,&v.CreatedAt,&v.LastSeenAt,&v.ExpiresAt,&v.Revoked); err != nil { writeError(w,500,"could not read signed-in devices"); return }
		v.Current = v.ID == currentSessionID(r)
		out = append(out,v)
	}
	if err := rows.Err(); err != nil { writeError(w,500,"could not finish reading signed-in devices"); return }
	writeJSON(w,200,out)
}

func (a *app) revokeWalletSession(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if len(id) != 64 { writeError(w,400,"invalid session identifier"); return }
	res,err := a.db.ExecContext(r.Context(),"UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE session_id=? AND user_id=? AND revoked_at IS NULL",id,uid(r))
	if err != nil { writeError(w,500,"could not revoke device session"); return }
	n,_ := res.RowsAffected()
	if n == 0 { writeError(w,404,"active device session not found"); return }
	writeJSON(w,200,map[string]string{"status":"revoked"})
}

func (a *app) walletReceipt(w http.ResponseWriter, r *http.Request) {
	id,ok := pathID(w,r)
	if !ok { return }
	var item struct {
		Reference string `json:"reference"`
		Direction string `json:"direction"`
		Amount int64 `json:"amount"`
		Currency string `json:"currency"`
		Counterparty string `json:"counterparty"`
		Memo string `json:"memo"`
		Status string `json:"status"`
		CreatedAt time.Time `json:"created_at"`
	}
	err := a.db.QueryRowContext(r.Context(), `SELECT t.reference,
		CASE WHEN viewer.id=t.sender_account_id THEN 'SENT' ELSE 'RECEIVED' END,
		t.amount,t.currency,
		CASE WHEN viewer.id=t.sender_account_id THEN COALESCE(NULLIF(rp.username,''),rp.phone_number,ru.email) ELSE COALESCE(NULLIF(sp.username,''),sp.phone_number,su.email) END,
		t.memo,t.status,t.created_at
		FROM wallet_transfers t
		JOIN wallet_accounts viewer ON viewer.user_id=? AND (viewer.id=t.sender_account_id OR viewer.id=t.recipient_account_id)
		JOIN wallet_accounts sa ON sa.id=t.sender_account_id JOIN users su ON su.id=sa.user_id
		JOIN wallet_accounts ra ON ra.id=t.recipient_account_id JOIN users ru ON ru.id=ra.user_id
		LEFT JOIN wallet_profiles sp ON sp.user_id=su.id LEFT JOIN wallet_profiles rp ON rp.user_id=ru.id
		WHERE t.id=? LIMIT 1`,uid(r),id).Scan(&item.Reference,&item.Direction,&item.Amount,&item.Currency,&item.Counterparty,&item.Memo,&item.Status,&item.CreatedAt)
	if err == sql.ErrNoRows { writeError(w,404,"wallet transfer not found"); return }
	if err != nil { writeError(w,500,"could not load transfer receipt"); return }
	writeJSON(w,200,item)
}

func (a *app) createWalletDispute(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TransferID int64 `json:"transfer_id"`
		Reason string `json:"reason"`
		Details string `json:"details"`
	}
	if !decode(w,r,&in) { return }
	in.Reason = strings.ToUpper(strings.TrimSpace(in.Reason))
	in.Details = strings.TrimSpace(in.Details)
	if in.TransferID < 1 || (in.Reason!="INCORRECT_RECIPIENT" && in.Reason!="UNAUTHORIZED" && in.Reason!="DUPLICATE" && in.Reason!="OTHER") || len(in.Details)>1000 {
		writeError(w,400,"provide a valid transfer, dispute reason and details of at most 1,000 characters")
		return
	}
	var transferID int64
	err := a.db.QueryRowContext(r.Context(), `SELECT t.id FROM wallet_transfers t
		JOIN wallet_accounts wa ON (wa.id=t.sender_account_id OR wa.id=t.recipient_account_id)
		WHERE t.id=? AND wa.user_id=?`,in.TransferID,uid(r)).Scan(&transferID)
	if err == sql.ErrNoRows { writeError(w,404,"transfer not found in your wallet"); return }
	if err != nil { writeError(w,500,"could not verify transfer"); return }
	res,err := a.db.ExecContext(r.Context(),"INSERT INTO wallet_disputes(transfer_id,user_id,reason,details) VALUES(?,?,?,?)",transferID,uid(r),in.Reason,in.Details)
	if err != nil { writeError(w,500,"could not submit dispute"); return }
	disputeID,_ := res.LastInsertId()
	a.audit(r,"WALLET_DISPUTE_OPENED","WALLET_DISPUTE",disputeID,fmt.Sprintf(`{"transfer_id":%d,"reason":%q}`,transferID,in.Reason))
	writeJSON(w,201,map[string]any{"id":disputeID,"status":"OPEN","message":"Your dispute has been submitted for review"})
}

func (a *app) listWalletDisputes(w http.ResponseWriter, r *http.Request) {
	rows,err := a.db.QueryContext(r.Context(),`SELECT d.id,d.transfer_id,t.reference,d.reason,d.details,d.status,d.admin_note,d.created_at,d.updated_at
		FROM wallet_disputes d JOIN wallet_transfers t ON t.id=d.transfer_id
		WHERE d.user_id=? ORDER BY d.created_at DESC LIMIT 100`,uid(r))
	if err != nil { writeError(w,500,"could not load wallet disputes"); return }
	defer rows.Close()
	type item struct { ID int64 `json:"id"`; TransferID int64 `json:"transfer_id"`; Reference string `json:"reference"`; Reason string `json:"reason"`; Details string `json:"details"`; Status string `json:"status"`; AdminNote string `json:"admin_note"`; CreatedAt time.Time `json:"created_at"`; UpdatedAt time.Time `json:"updated_at"` }
	out:=[]item{}
	for rows.Next(){ var v item; if err:=rows.Scan(&v.ID,&v.TransferID,&v.Reference,&v.Reason,&v.Details,&v.Status,&v.AdminNote,&v.CreatedAt,&v.UpdatedAt); err!=nil { writeError(w,500,"could not read wallet disputes"); return }; out=append(out,v) }
	if err:=rows.Err(); err!=nil { writeError(w,500,"could not finish wallet disputes"); return }
	writeJSON(w,200,out)
}

func (a *app) adminWalletDisputes(w http.ResponseWriter, r *http.Request) {
	rows,err:=a.db.QueryContext(r.Context(),`SELECT d.id,d.transfer_id,t.reference,u.email,d.reason,d.details,d.status,d.admin_note,d.created_at
		FROM wallet_disputes d JOIN wallet_transfers t ON t.id=d.transfer_id JOIN users u ON u.id=d.user_id
		ORDER BY CASE WHEN d.status='OPEN' THEN 0 ELSE 1 END,d.created_at DESC LIMIT 500`)
	if err!=nil { writeError(w,500,"could not load disputes"); return }; defer rows.Close()
	type item struct { ID int64 `json:"id"`; TransferID int64 `json:"transfer_id"`; Reference string `json:"reference"`; Email string `json:"email"`; Reason string `json:"reason"`; Details string `json:"details"`; Status string `json:"status"`; AdminNote string `json:"admin_note"`; CreatedAt time.Time `json:"created_at"` }
	out:=[]item{}
	for rows.Next(){ var v item; if err:=rows.Scan(&v.ID,&v.TransferID,&v.Reference,&v.Email,&v.Reason,&v.Details,&v.Status,&v.AdminNote,&v.CreatedAt); err!=nil { writeError(w,500,"could not read disputes"); return }; out=append(out,v) }
	if err:=rows.Err(); err!=nil { writeError(w,500,"could not finish disputes"); return }; writeJSON(w,200,out)
}

func (a *app) reviewWalletDispute(w http.ResponseWriter, r *http.Request) {
	id,ok:=pathID(w,r); if !ok { return }
	var in struct { Status string `json:"status"`; Note string `json:"note"` }
	if !decode(w,r,&in) { return }
	in.Status=strings.ToUpper(strings.TrimSpace(in.Status)); in.Note=strings.TrimSpace(in.Note)
	if (in.Status!="REVIEWING" && in.Status!="RESOLVED" && in.Status!="REJECTED") || len(in.Note)>1000 { writeError(w,400,"status must be REVIEWING, RESOLVED or REJECTED and note must be at most 1,000 characters"); return }
	res,err:=a.db.ExecContext(r.Context(),"UPDATE wallet_disputes SET status=?,admin_note=?,reviewed_by=? WHERE id=?",in.Status,in.Note,uid(r),id)
	if err!=nil { writeError(w,500,"could not update dispute"); return }; n,_:=res.RowsAffected(); if n==0 { writeError(w,404,"dispute not found"); return }
	a.audit(r,"WALLET_DISPUTE_REVIEWED","WALLET_DISPUTE",id,fmt.Sprintf(`{"status":%q}`,in.Status))
	writeJSON(w,200,map[string]string{"status":in.Status})
}

func (a *app) setWalletFrozen(w http.ResponseWriter, r *http.Request, frozen bool) {
	userID,ok:=pathID(w,r); if !ok { return }
	if _,err:=a.db.ExecContext(r.Context(),"INSERT IGNORE INTO wallet_accounts(user_id,currency) VALUES(?,'KES')",userID); err!=nil { writeError(w,500,"could not prepare wallet"); return }
	res,err:=a.db.ExecContext(r.Context(),"UPDATE wallet_accounts SET is_frozen=? WHERE user_id=?",frozen,userID)
	if err!=nil { writeError(w,500,"could not update wallet status"); return }; n,_:=res.RowsAffected(); if n==0 { writeError(w,404,"wallet not found"); return }
	action:="WALLET_UNFROZEN"; status:="ACTIVE"; if frozen { action="WALLET_FROZEN"; status="FROZEN" }
	a.audit(r,action,"USER",userID,"{}")
	writeJSON(w,200,map[string]string{"status":status})
}

func (a *app) adminWalletRiskEvents(w http.ResponseWriter, r *http.Request) {
	rows,err:=a.db.QueryContext(r.Context(),`SELECT e.id,e.user_id,u.email,e.transfer_id,e.event_type,e.severity,e.details,e.created_at
		FROM wallet_risk_events e JOIN users u ON u.id=e.user_id ORDER BY e.created_at DESC LIMIT 200`)
	if err!=nil { writeError(w,500,"could not load wallet risk events"); return }; defer rows.Close()
	type item struct { ID int64 `json:"id"`; UserID int64 `json:"user_id"`; Email string `json:"email"`; TransferID sql.NullInt64 `json:"transfer_id"`; EventType string `json:"event_type"`; Severity string `json:"severity"`; Details string `json:"details"`; CreatedAt time.Time `json:"created_at"` }
	out:=[]item{}
	for rows.Next(){ var v item; if err:=rows.Scan(&v.ID,&v.UserID,&v.Email,&v.TransferID,&v.EventType,&v.Severity,&v.Details,&v.CreatedAt); err!=nil { writeError(w,500,"could not read wallet risk events"); return }; out=append(out,v) }
	if err:=rows.Err(); err!=nil { writeError(w,500,"could not finish wallet risk events"); return }; writeJSON(w,200,out)
}

func (a *app) walletReconciliation(w http.ResponseWriter, r *http.Request) {
	rows,err:=a.db.QueryContext(r.Context(),`SELECT t.id,t.reference,t.amount,COUNT(e.id),COALESCE(SUM(e.amount_signed),0)
		FROM wallet_transfers t LEFT JOIN wallet_entries e ON e.transfer_id=t.id
		WHERE t.status='POSTED' GROUP BY t.id,t.reference,t.amount
		HAVING COUNT(e.id)<>2 OR COALESCE(SUM(e.amount_signed),0)<>0
		ORDER BY MAX(t.created_at) DESC LIMIT 500`)
	if err!=nil { writeError(w,500,"could not reconcile wallet ledger"); return }; defer rows.Close()
	type issue struct { TransferID int64 `json:"transfer_id"`; Reference string `json:"reference"`; Amount int64 `json:"amount"`; EntryCount int64 `json:"entry_count"`; Difference int64 `json:"difference"` }
	issues:=[]issue{}
	for rows.Next(){ var v issue; if err:=rows.Scan(&v.TransferID,&v.Reference,&v.Amount,&v.EntryCount,&v.Difference); err!=nil { writeError(w,500,"could not read reconciliation results"); return }; issues=append(issues,v) }
	if err:=rows.Err(); err!=nil { writeError(w,500,"could not finish reconciliation"); return }
	var transfers,entries int64
	if err:=a.db.QueryRowContext(r.Context(),"SELECT COUNT(*) FROM wallet_transfers WHERE status='POSTED'").Scan(&transfers); err!=nil { writeError(w,500,"could not count wallet transfers"); return }
	if err:=a.db.QueryRowContext(r.Context(),"SELECT COUNT(*) FROM wallet_entries").Scan(&entries); err!=nil { writeError(w,500,"could not count wallet entries"); return }
	writeJSON(w,200,map[string]any{"status":map[bool]string{true:"ISSUES_FOUND",false:"BALANCED"}[len(issues)>0],"posted_transfers":transfers,"ledger_entries":entries,"issue_count":len(issues),"issues":issues,"checked_at":time.Now().UTC()})
}

func (a *app) walletRiskCheck(ctx context.Context, tx *sql.Tx, userID, transferID, senderAccountID, amount int64) error {
	var recent int64
	if err:=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM wallet_transfers WHERE sender_account_id=? AND status='POSTED' AND created_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 10 MINUTE)",senderAccountID).Scan(&recent); err!=nil { return err }
	eventType,severity:=walletRiskSignal(amount,recent)
	if eventType=="" { return nil }
	details:=fmt.Sprintf("Internal transfer of KES %d",amount)
	if eventType=="TRANSFER_VELOCITY" { details=fmt.Sprintf("%d transfers in a rolling 10-minute window",recent) }
	_,err:=tx.ExecContext(ctx,"INSERT INTO wallet_risk_events(user_id,transfer_id,event_type,severity,details) VALUES(?,?,?,?,?)",userID,transferID,eventType,severity,details)
	return err
}

func parsePositiveID(value string) (int64,error) { return strconv.ParseInt(value,10,64) }
