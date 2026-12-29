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
	recentLogsMu   sync.RWMutex
	recentLogsBuf  = make([]RecentLogEntry, 0, 256)
	recentLogSubs  = make(map[chan RecentLogEntry]struct{})
	recentLogsOnce sync.Once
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
	for ch := range recentLogSubs {
		select {
		case ch <- entry:
		default:
		}
	}
	recentLogsMu.Unlock()
}

func matchesRecentLogFilter(entry RecentLogEntry, levelFilter, sourceFilter string) bool {
	if levelFilter != "" && levelFilter != "all" {
		lf := levelFilter
		if lf == "warn" {
			lf = "warning"
		}
		if !strings.EqualFold(entry.Level, lf) {
			return false
		}
	}
	if sourceFilter != "" && sourceFilter != "all" {
		if !strings.EqualFold(entry.Source, sourceFilter) {
			return false
		}
	}
	return true
}

func filterRecentLogsLocked(tail int, levelFilter, sourceFilter string) []RecentLogEntry {
	out := make([]RecentLogEntry, 0, len(recentLogsBuf))
	for _, entry := range recentLogsBuf {
		if matchesRecentLogFilter(entry, levelFilter, sourceFilter) {
			out = append(out, entry)
		}
	}
	if tail > 0 && len(out) > tail {
		out = out[len(out)-tail:]
	}
	return out
}

func snapshotRecentLogs(tail int, levelFilter, sourceFilter string) []RecentLogEntry {
	recentLogsMu.RLock()
	defer recentLogsMu.RUnlock()
	return filterRecentLogsLocked(tail, levelFilter, sourceFilter)
}

func subscribeRecentLogs(tail int, levelFilter, sourceFilter string) ([]RecentLogEntry, chan RecentLogEntry, func()) {
	ch := make(chan RecentLogEntry, 256)
	recentLogsMu.Lock()
	items := filterRecentLogsLocked(tail, levelFilter, sourceFilter)
	recentLogSubs[ch] = struct{}{}
	recentLogsMu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			recentLogsMu.Lock()
			delete(recentLogSubs, ch)
			recentLogsMu.Unlock()
		})
	}
	return items, ch, unsubscribe
}

func formatRecentLogLine(entry RecentLogEntry) string {
	ts := time.Unix(entry.Time, 0).Format("2006-01-02 15:04:05")
	return fmt.Sprintf("%s [%s] [%s] %s\n", ts, entry.Level, entry.Source, entry.Message)
}

func parseBoolQuery(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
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
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	accept := strings.ToLower(r.Header.Get("Accept"))

	wantSSE := format == "sse" || strings.Contains(accept, "text/event-stream")
	wantNDJSON := format == "ndjson"
	wantStream := wantSSE || wantNDJSON || parseBoolQuery(q.Get("stream")) || parseBoolQuery(q.Get("follow"))

	if wantStream {
		streamRecentLogs(w, r, tail, levelFilter, sourceFilter, wantSSE, wantNDJSON)
		return
	}

	wantJSON := format == "json" || strings.Contains(accept, "application/json")
	items := snapshotRecentLogs(tail, levelFilter, sourceFilter)
	w.Header().Set("Cache-Control", "no-store")
	if wantJSON {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(items)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	for _, entry := range items {
		_, _ = fmt.Fprint(w, formatRecentLogLine(entry))
	}
}

func streamRecentLogs(w http.ResponseWriter, r *http.Request, tail int, levelFilter, sourceFilter string, wantSSE, wantNDJSON bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	items, ch, unsubscribe := subscribeRecentLogs(tail, levelFilter, sourceFilter)
	defer unsubscribe()

	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Accel-Buffering", "no")
	switch {
	case wantSSE:
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Connection", "keep-alive")
	case wantNDJSON:
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}

	writeEntry := func(entry RecentLogEntry) error {
		switch {
		case wantSSE:
			payload, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(w, "data: %s\n\n", payload)
			return err
		case wantNDJSON:
			payload, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(w, "%s\n", payload)
			return err
		default:
			_, err := fmt.Fprint(w, formatRecentLogLine(entry))
			return err
		}
	}

	for _, entry := range items {
		if err := writeEntry(entry); err != nil {
			return
		}
	}
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case entry := <-ch:
			if !matchesRecentLogFilter(entry, levelFilter, sourceFilter) {
				continue
			}
			if err := writeEntry(entry); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			if wantSSE {
				if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}
}
