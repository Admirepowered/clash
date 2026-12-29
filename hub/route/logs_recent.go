package route

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Dreamacro/clash/log"
)

const maxRecentLogEntries = 2000

// RecentLogEntry represents a buffered core or host-service log line served via /logs/recent.
type RecentLogEntry struct {
	Time    int64  `json:"time"`
	Level   string `json:"level"`
	Source  string `json:"source"`
	Message string `json:"message"`
}

var (
	recentLogsMu    sync.RWMutex
	recentLogsBuf   = make([]RecentLogEntry, 0, 256)
	recentLogsOnce  sync.Once
)

func startRecentLogCollector() {
	recentLogsOnce.Do(func() {
		sub := log.Subscribe()
		go func() {
			for elm := range sub {
				event, ok := elm.(log.Event)
				if !ok {
					continue
				}
				appendRecentLog(event.Type(), "clash", event.Payload)
			}
		}()
	})
}

// RecordServiceLog appends a host/service log entry into the shared controller log buffer.
func RecordServiceLog(level, message string) {
	appendRecentLog(level, "service", message)
}

func appendRecentLog(level, source, message string) {
	message = strings.TrimSpace(message)
	if message == "" {
		return
	}
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		level = "info"
	}
	if level == "warn" {
		level = "warning"
	}
	if source == "" {
		source = "clash"
	}
	entry := RecentLogEntry{
		Time:    time.Now().Unix(),
		Level:   level,
		Source:  source,
		Message: message,
	}
	recentLogsMu.Lock()
	recentLogsBuf = append(recentLogsBuf, entry)
	if len(recentLogsBuf) > maxRecentLogEntries {
		recentLogsBuf = append([]RecentLogEntry(nil), recentLogsBuf[len(recentLogsBuf)-maxRecentLogEntries:]...)
	}
	recentLogsMu.Unlock()
}

func snapshotRecentLogs(tail int, levelFilter, sourceFilter string) []RecentLogEntry {
	recentLogsMu.RLock()
	defer recentLogsMu.RUnlock()
	out := make([]RecentLogEntry, 0, len(recentLogsBuf))
	for _, entry := range recentLogsBuf {
		if levelFilter != "" && levelFilter != "all" {
			lf := levelFilter
			if lf == "warn" {
				lf = "warning"
			}
			if !strings.EqualFold(entry.Level, lf) {
				continue
			}
		}
		if sourceFilter != "" && sourceFilter != "all" {
			if !strings.EqualFold(entry.Source, sourceFilter) {
				continue
			}
		}
		out = append(out, entry)
	}
	if tail > 0 && len(out) > tail {
		out = out[len(out)-tail:]
	}
	return out
}

func getRecentLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tail := 500
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		if parsed, err := strconv.Atoi(rawTail); err == nil && parsed > 0 {
			if parsed > maxRecentLogEntries {
				parsed = maxRecentLogEntries
			}
			tail = parsed
		}
	}
	levelFilter := strings.ToLower(strings.TrimSpace(q.Get("level")))
	sourceFilter := strings.ToLower(strings.TrimSpace(q.Get("source")))
	wantJSON := strings.EqualFold(q.Get("format"), "json") ||
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")

	items := snapshotRecentLogs(tail, levelFilter, sourceFilter)
	w.Header().Set("Cache-Control", "no-store")
	if wantJSON {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(items)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, entry := range items {
		ts := time.Unix(entry.Time, 0).Format("2006-01-02 15:04:05")
		_, _ = fmt.Fprintf(w, "%s [%s] [%s] %s\n", ts, entry.Level, entry.Source, entry.Message)
	}
}
