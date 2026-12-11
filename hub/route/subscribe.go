package route

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/hub/executor"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

const (
	defaultSubscribeUA      = "clash-verge"
	defaultSubscribeTimeout = 30 * time.Second
	maxSubscribeBodyBytes   = 16 * 1024 * 1024 // 16 MiB
)

var profileStoreMu sync.Mutex

type subscribeRequest struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	URL      string `json:"url"`
	UA       string `json:"ua"`
	Insecure bool   `json:"insecure"`
	Save     *bool  `json:"save"`
	Force    *bool  `json:"force"`
}

type subscribeUserInfo struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"`
}

type profileEntry struct {
	ID        string             `json:"id"`
	Name      string             `json:"name"`
	URL       string             `json:"url"`
	UA        string             `json:"ua"`
	Insecure  bool               `json:"insecure,omitempty"`
	Proxies   int                `json:"proxies"`
	Rules     int                `json:"rules"`
	UserInfo  *subscribeUserInfo `json:"userinfo,omitempty"`
	UpdatedAt int64              `json:"updatedAt"`
}

type profileIndex struct {
	Active   string         `json:"active"`
	Profiles []profileEntry `json:"profiles"`
}

type subscribeResponse struct {
	ID        string             `json:"id,omitempty"`
	Proxies   int                `json:"proxies"`
	Rules     int                `json:"rules"`
	Filename  string             `json:"filename,omitempty"`
	UserInfo  *subscribeUserInfo `json:"userinfo,omitempty"`
	SavedPath string             `json:"savedPath,omitempty"`
	Active    bool               `json:"active"`
}

func profileRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", listProfiles)
	r.Route("/{id}", func(r chi.Router) {
		r.Put("/activate", activateProfile)
		r.Post("/update", updateProfile)
		r.Delete("/", deleteProfile)
	})
	return r
}

func profilesDir() string {
	if C.Path != nil && C.Path.Config() != "" {
		return filepath.Join(filepath.Dir(C.Path.Config()), "profiles")
	}
	if C.Path != nil && C.Path.HomeDir() != "" {
		return filepath.Join(C.Path.HomeDir(), "profiles")
	}
	return "profiles"
}

func profileIDForURL(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:8])
}

func loadProfileIndexLocked() (*profileIndex, error) {
	idxPath := filepath.Join(profilesDir(), "profiles.json")
	data, err := os.ReadFile(idxPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &profileIndex{Profiles: []profileEntry{}}, nil
		}
		return nil, err
	}
	var idx profileIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return &profileIndex{Profiles: []profileEntry{}}, nil
	}
	if idx.Profiles == nil {
		idx.Profiles = []profileEntry{}
	}
	return &idx, nil
}

func saveProfileIndexLocked(idx *profileIndex) error {
	dir := profilesDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "profiles.json"), data, 0o600)
}

func profileFilePath(id string) string {
	return filepath.Join(profilesDir(), id+".yaml")
}

func isSafeProfileID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func listProfiles(w http.ResponseWriter, r *http.Request) {
	profileStoreMu.Lock()
	idx, err := loadProfileIndexLocked()
	profileStoreMu.Unlock()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	render.JSON(w, r, idx)
}

func importSubscribe(w http.ResponseWriter, r *http.Request) {
	var req subscribeRequest
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	rawURL := strings.TrimSpace(req.URL)
	parsedURL, err := url.Parse(rawURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("invalid subscribe url"))
		return
	}

	ua := strings.TrimSpace(req.UA)
	if ua == "" {
		ua = defaultSubscribeUA
	}

	body, hdr, err := fetchSubscribe(r.Context(), rawURL, ua, req.Insecure)
	if err != nil {
		render.Status(r, http.StatusBadGateway)
		render.JSON(w, r, newError(fmt.Sprintf("fetch subscribe error: %s", err.Error())))
		return
	}

	cfg, err := executor.ParseWithBytes(body)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf("parse subscribe config error: %s", err.Error())))
		return
	}

	save := true
	if req.Save != nil {
		save = *req.Save
	}
	force := true
	if req.Force != nil {
		force = *req.Force
	}

	filename := parseContentDispositionFilename(hdr.Get("Content-Disposition"))
	userInfo := parseSubscriptionUserInfo(hdr.Get("Subscription-Userinfo"))

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = filename
	}
	if name == "" {
		name = parsedURL.Host
	}

	id := strings.TrimSpace(req.ID)
	if !isSafeProfileID(id) {
		id = profileIDForURL(rawURL)
	}

	savedPath := ""
	profileStoreMu.Lock()
	idx, loadErr := loadProfileIndexLocked()
	if loadErr == nil {
		if err := os.MkdirAll(profilesDir(), 0o755); err == nil {
			_ = os.WriteFile(profileFilePath(id), body, 0o600)
			entry := profileEntry{
				ID:        id,
				Name:      name,
				URL:       rawURL,
				UA:        ua,
				Insecure:  req.Insecure,
				Proxies:   len(cfg.Proxies),
				Rules:     len(cfg.Rules),
				UserInfo:  userInfo,
				UpdatedAt: time.Now().UnixMilli(),
			}
			replaced := false
			for i := range idx.Profiles {
				if idx.Profiles[i].ID == id {
					if strings.TrimSpace(req.Name) == "" && idx.Profiles[i].Name != "" && filename == "" {
						entry.Name = idx.Profiles[i].Name
					}
					idx.Profiles[i] = entry
					replaced = true
					break
				}
			}
			if !replaced {
				idx.Profiles = append([]profileEntry{entry}, idx.Profiles...)
			}
			idx.Active = id
			_ = saveProfileIndexLocked(idx)
		}
	}
	profileStoreMu.Unlock()

	if save && C.Path != nil && C.Path.Config() != "" {
		cfgPath := C.Path.Config()
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError(fmt.Sprintf("create config dir error: %s", err.Error())))
			return
		}
		if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError(fmt.Sprintf("save config error: %s", err.Error())))
			return
		}
		savedPath = cfgPath
	}

	executor.ApplyConfig(cfg, force)

	render.JSON(w, r, subscribeResponse{
		ID:        id,
		Proxies:   len(cfg.Proxies),
		Rules:     len(cfg.Rules),
		Filename:  name,
		UserInfo:  userInfo,
		SavedPath: savedPath,
		Active:    true,
	})
}

func activateProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !isSafeProfileID(id) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("invalid profile id"))
		return
	}

	profileStoreMu.Lock()
	idx, err := loadProfileIndexLocked()
	if err != nil {
		profileStoreMu.Unlock()
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}

	var target *profileEntry
	for i := range idx.Profiles {
		if idx.Profiles[i].ID == id {
			target = &idx.Profiles[i]
			break
		}
	}
	if target == nil {
		profileStoreMu.Unlock()
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, ErrNotFound)
		return
	}

	body, err := os.ReadFile(profileFilePath(id))
	profileStoreMu.Unlock()
	if err != nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, newError(fmt.Sprintf("read profile file error: %s", err.Error())))
		return
	}

	cfg, err := executor.ParseWithBytes(body)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf("parse profile config error: %s", err.Error())))
		return
	}

	savedPath := ""
	if C.Path != nil && C.Path.Config() != "" {
		cfgPath := C.Path.Config()
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err == nil {
			if err := os.WriteFile(cfgPath, body, 0o600); err == nil {
				savedPath = cfgPath
			}
		}
	}

	profileStoreMu.Lock()
	if freshIdx, err := loadProfileIndexLocked(); err == nil {
		freshIdx.Active = id
		for i := range freshIdx.Profiles {
			if freshIdx.Profiles[i].ID == id {
				freshIdx.Profiles[i].Proxies = len(cfg.Proxies)
				freshIdx.Profiles[i].Rules = len(cfg.Rules)
				break
			}
		}
		_ = saveProfileIndexLocked(freshIdx)
	}
	profileStoreMu.Unlock()

	force := r.URL.Query().Get("force") != "false"
	executor.ApplyConfig(cfg, force)

	render.JSON(w, r, subscribeResponse{
		ID:        id,
		Proxies:   len(cfg.Proxies),
		Rules:     len(cfg.Rules),
		Filename:  target.Name,
		UserInfo:  target.UserInfo,
		SavedPath: savedPath,
		Active:    true,
	})
}

func updateProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !isSafeProfileID(id) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("invalid profile id"))
		return
	}

	profileStoreMu.Lock()
	idx, err := loadProfileIndexLocked()
	if err != nil {
		profileStoreMu.Unlock()
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	var existing *profileEntry
	isActive := idx.Active == id
	for i := range idx.Profiles {
		if idx.Profiles[i].ID == id {
			cp := idx.Profiles[i]
			existing = &cp
			break
		}
	}
	profileStoreMu.Unlock()

	if existing == nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, ErrNotFound)
		return
	}

	ua := existing.UA
	if ua == "" {
		ua = defaultSubscribeUA
	}
	body, hdr, err := fetchSubscribe(r.Context(), existing.URL, ua, existing.Insecure)
	if err != nil {
		render.Status(r, http.StatusBadGateway)
		render.JSON(w, r, newError(fmt.Sprintf("fetch subscribe error: %s", err.Error())))
		return
	}

	cfg, err := executor.ParseWithBytes(body)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf("parse subscribe config error: %s", err.Error())))
		return
	}

	filename := parseContentDispositionFilename(hdr.Get("Content-Disposition"))
	userInfo := parseSubscriptionUserInfo(hdr.Get("Subscription-Userinfo"))

	profileStoreMu.Lock()
	if err := os.MkdirAll(profilesDir(), 0o755); err == nil {
		_ = os.WriteFile(profileFilePath(id), body, 0o600)
	}
	if freshIdx, err := loadProfileIndexLocked(); err == nil {
		isActive = freshIdx.Active == id
		for i := range freshIdx.Profiles {
			if freshIdx.Profiles[i].ID == id {
				if filename != "" && freshIdx.Profiles[i].Name == "" {
					freshIdx.Profiles[i].Name = filename
				}
				freshIdx.Profiles[i].Proxies = len(cfg.Proxies)
				freshIdx.Profiles[i].Rules = len(cfg.Rules)
				if userInfo != nil {
					freshIdx.Profiles[i].UserInfo = userInfo
				}
				freshIdx.Profiles[i].UpdatedAt = time.Now().UnixMilli()
				existing = &freshIdx.Profiles[i]
				break
			}
		}
		_ = saveProfileIndexLocked(freshIdx)
	}
	profileStoreMu.Unlock()

	savedPath := ""
	if isActive {
		if C.Path != nil && C.Path.Config() != "" {
			cfgPath := C.Path.Config()
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err == nil {
				if err := os.WriteFile(cfgPath, body, 0o600); err == nil {
					savedPath = cfgPath
				}
			}
		}
		force := r.URL.Query().Get("force") != "false"
		executor.ApplyConfig(cfg, force)
	}

	render.JSON(w, r, subscribeResponse{
		ID:        id,
		Proxies:   len(cfg.Proxies),
		Rules:     len(cfg.Rules),
		Filename:  existing.Name,
		UserInfo:  existing.UserInfo,
		SavedPath: savedPath,
		Active:    isActive,
	})
}

func deleteProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !isSafeProfileID(id) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("invalid profile id"))
		return
	}

	profileStoreMu.Lock()
	defer profileStoreMu.Unlock()

	idx, err := loadProfileIndexLocked()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}

	filtered := make([]profileEntry, 0, len(idx.Profiles))
	found := false
	for _, p := range idx.Profiles {
		if p.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !found {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, ErrNotFound)
		return
	}
	idx.Profiles = filtered
	if idx.Active == id {
		idx.Active = ""
	}
	_ = os.Remove(profileFilePath(id))
	if err := saveProfileIndexLocked(idx); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

func fetchSubscribe(ctx context.Context, targetURL, ua string, insecure bool) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultSubscribeTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, err
	}
	httpReq.Header.Set("User-Agent", ua)

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecure,
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   defaultSubscribeTimeout,
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.Header, fmt.Errorf("unexpected http status: %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscribeBodyBytes+1))
	if err != nil {
		return nil, resp.Header, err
	}
	if len(body) > maxSubscribeBodyBytes {
		return nil, resp.Header, fmt.Errorf("subscribe payload exceeds %d bytes", maxSubscribeBodyBytes)
	}
	if len(body) == 0 {
		return nil, resp.Header, fmt.Errorf("empty subscribe payload")
	}
	return body, resp.Header, nil
}

func parseSubscriptionUserInfo(raw string) *subscribeUserInfo {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	info := &subscribeUserInfo{}
	found := false
	for _, part := range strings.Split(raw, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			info.Upload = n
			found = true
		case "download":
			info.Download = n
			found = true
		case "total":
			info.Total = n
			found = true
		case "expire":
			info.Expire = n
			found = true
		}
	}
	if !found {
		return nil
	}
	return info
}

func parseContentDispositionFilename(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(raw)
	if err != nil {
		return ""
	}
	return params["filename"]
}
