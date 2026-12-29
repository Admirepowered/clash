package route

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

func TestStartStopRestart(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	waitReachable := func(secret string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/version", nil)
			req.Header.Set("Authorization", "Bearer "+secret)
			resp, err := (&http.Client{Timeout: 300 * time.Millisecond}).Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("controller %s did not become reachable", addr)
	}

	go Start(addr, "s1")
	waitReachable("s1")

	if err := Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	// Start again on the same port with a new secret
	go Start(addr, "s2")
	waitReachable("s2")
	_ = Stop()
}
