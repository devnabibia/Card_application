package main

import (
	"net/http"
	"time"
)

type reportCardTotal struct {
	CardID int64 `json:"card_id"`
	CardLabel string `json:"card_label"`
	CardNumber string `json:"card_no"`
	TransactionCount int64 `json:"transaction_count"`
	TotalAmount int64 `json:"total_amount"`
}

type reportDayTotal struct {
	Date string `json:"date"`
	TransactionCount int64 `json:"transaction_count"`
	TotalAmount int64 `json:"total_amount"`
}

type spendingReport struct {
	From string `json:"from"`
	To string `json:"to"`
	TransactionCount int64 `json:"transaction_count"`
	TotalAmount int64 `json:"total_amount"`
	ByCard []reportCardTotal `json:"by_card"`
	ByDay []reportDayTotal `json:"by_day"`
}

// spendingReport returns an inclusive date-range report, scoped to the signed-in
// user's cards. The maximum range is one year to keep report queries bounded.
func (a *app) spendingReport(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	from := now.AddDate(0, 0, -29).Format("2006-01-02")
	to := now.Format("2006-01-02")
	if value := r.URL.Query().Get("from"); value != "" {
		from = value
	}
	if value := r.URL.Query().Get("to"); value != "" {
		to = value
	}
	start, err := time.Parse("2006-01-02", from)
	if err != nil {
		writeError(w, http.StatusBadRequest, "from must use YYYY-MM-DD format")
		return
	}
	end, err := time.Parse("2006-01-02", to)
	if err != nil {
		writeError(w, http.StatusBadRequest, "to must use YYYY-MM-DD format")
		return
	}
	if start.After(end) {
		writeError(w, http.StatusBadRequest, "from date must not be after to date")
		return
	}
	if end.Sub(start) > 366*24*time.Hour {
		writeError(w, http.StatusBadRequest, "report range cannot exceed 367 calendar days")
		return
	}
	endExclusive := end.AddDate(0, 0, 1)
	result := spendingReport{
		From: from, To: to,
		ByCard: []reportCardTotal{},
		ByDay: []reportDayTotal{},
	}
	if err := a.db.QueryRowContext(r.Context(), `
		SELECT COUNT(*), COALESCE(SUM(t.amount), 0)
		FROM transactions t
		JOIN cards c ON c.id = t.card_id
		WHERE c.user_id = ? AND t.created_at >= ? AND t.created_at < ?`,
		uid(r), start, endExclusive,
	).Scan(&result.TransactionCount, &result.TotalAmount); err != nil {
		writeError(w, http.StatusInternalServerError, "could not calculate spending report")
		return
	}

	cardRows, err := a.db.QueryContext(r.Context(), `
		SELECT c.id, c.label, c.card_no, COUNT(t.id), COALESCE(SUM(t.amount), 0)
		FROM cards c
		LEFT JOIN transactions t ON t.card_id = c.id AND t.created_at >= ? AND t.created_at < ?
		WHERE c.user_id = ?
		GROUP BY c.id, c.label, c.card_no
		ORDER BY COALESCE(SUM(t.amount), 0) DESC, c.id ASC`,
		start, endExclusive, uid(r),
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not group report by card")
		return
	}
	for cardRows.Next() {
		var item reportCardTotal
		if err := cardRows.Scan(&item.CardID, &item.CardLabel, &item.CardNumber, &item.TransactionCount, &item.TotalAmount); err != nil {
			cardRows.Close()
			writeError(w, http.StatusInternalServerError, "could not read card report")
			return
		}
		result.ByCard = append(result.ByCard, item)
	}
	if err := cardRows.Err(); err != nil {
		cardRows.Close()
		writeError(w, http.StatusInternalServerError, "could not finish card report")
		return
	}
	cardRows.Close()

	dayRows, err := a.db.QueryContext(r.Context(), `
		SELECT DATE(t.created_at), COUNT(*), COALESCE(SUM(t.amount), 0)
		FROM transactions t
		JOIN cards c ON c.id = t.card_id
		WHERE c.user_id = ? AND t.created_at >= ? AND t.created_at < ?
		GROUP BY DATE(t.created_at)
		ORDER BY DATE(t.created_at)`,
		uid(r), start, endExclusive,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not group report by day")
		return
	}
	days := make(map[string]reportDayTotal)
	for dayRows.Next() {
		var item reportDayTotal
		var day time.Time
		if err := dayRows.Scan(&day, &item.TransactionCount, &item.TotalAmount); err != nil {
			dayRows.Close()
			writeError(w, http.StatusInternalServerError, "could not read daily report")
			return
		}
		item.Date = day.Format("2006-01-02")
		days[item.Date] = item
	}
	if err := dayRows.Err(); err != nil {
		dayRows.Close()
		writeError(w, http.StatusInternalServerError, "could not finish daily report")
		return
	}
	dayRows.Close()

	for day := start; !day.After(end); day = day.AddDate(0, 0, 1) {
		key := day.Format("2006-01-02")
		item, ok := days[key]
		if !ok {
			item = reportDayTotal{Date: key}
		}
		result.ByDay = append(result.ByDay, item)
	}
	writeJSON(w, http.StatusOK, result)
}
