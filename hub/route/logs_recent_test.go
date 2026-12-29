package route

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetRecentLogsPlainAndJSON(t *testing.T) {
	recentLogsMu.Lock()
	recentLogsBuf = nil
	recentLogsMu.Unlock()

	appendRecentLog("info", "clash", "[TCP] 127.0.0.1:1234 --> example.com using Proxy")
	RecordServiceLog("warning", "service reload requested")

	// Plain text response
	req := httptest.NewRequest(http.MethodGet, "/logs/recent?tail=10", nil)
	rec := httptest.NewRecorder()
	getRecentLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "[clash] [TCP] 127.0.0.1:1234 --> example.com using Proxy") {
		t.Fatalf("plain body missing clash log: %s", body)
	}
	if !strings.Contains(body, "[service] service reload requested") {
		t.Fatalf("plain body missing service log: %s", body)
	}

	// JSON response with level filter
	reqJSON := httptest.NewRequest(http.MethodGet, "/logs/recent?format=json&level=warning", nil)
	recJSON := httptest.NewRecorder()
	getRecentLogs(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("json status = %d, want 200", recJSON.Code)
	}
	var entries []RecentLogEntry
	if err := json.Unmarshal(recJSON.Body.Bytes(), &entries); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if len(entries) != 1 || entries[0].Source != "service" || entries[0].Level != "warning" {
		t.Fatalf("unexpected filtered entries: %+v", entries)
	}
}
