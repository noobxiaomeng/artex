package server

import (
	"net/http"
	"strconv"
)

// findingMetrics serves the metrics foundation's aggregated view (GET
// /api/metrics/findings?days=N). Read-only; the underlying ledgers are
// append-only and written by the finding setters and the report gate.
func (s *Server) findingMetrics(w http.ResponseWriter, r *http.Request) {
	days := 0
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			days = n
		} else {
			writeErr(w, 400, "days must be a positive integer")
			return
		}
	}
	m, err := s.m.pg.FindingMetricsSnapshot(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, m)
}
