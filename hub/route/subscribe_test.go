package route

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	C "github.com/Dreamacro/clash/constant"

	"github.com/stretchr/testify/require"
)

func TestImportSubscribeMockServer(t *testing.T) {
	var gotUA string
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Subscription-Userinfo", "upload=1024; download=2048; total=1048576; expire=1893456000")
		w.Header().Set("Content-Disposition", `attachment; filename="demo.yaml"`)
		_, _ = w.Write([]byte(`
mixed-port: 7890
mode: rule
proxies:
  - name: demo-ss
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - demo-ss
      - DIRECT
rules:
  - MATCH,PROXY
`))
	}))
	defer subSrv.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	C.SetConfig(cfgPath)

	save := true
	force := false
	payload, err := json.Marshal(subscribeRequest{
		URL:   subSrv.URL,
		Save:  &save,
		Force: &force,
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/subscribe", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	configRouter().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "clash-verge", gotUA)

	var resp subscribeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.GreaterOrEqual(t, resp.Proxies, 2)
	require.Equal(t, 1, resp.Rules)
	require.Equal(t, "demo.yaml", resp.Filename)
	require.NotNil(t, resp.UserInfo)
	require.Equal(t, int64(1024), resp.UserInfo.Upload)
	require.Equal(t, int64(2048), resp.UserInfo.Download)
	require.Equal(t, int64(1048576), resp.UserInfo.Total)
	require.Equal(t, cfgPath, resp.SavedPath)

	saved, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.Contains(t, string(saved), "demo-ss")
}

func TestProfileListSwitchUpdateDelete(t *testing.T) {
	makeSubServer := func(proxyName string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Disposition", `attachment; filename="`+proxyName+`.yaml"`)
			_, _ = w.Write([]byte(`
mixed-port: 7890
mode: rule
proxies:
  - name: ` + proxyName + `
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - ` + proxyName + `
rules:
  - MATCH,PROXY
`))
		}))
	}

	srvA := makeSubServer("sub-alpha")
	defer srvA.Close()
	srvB := makeSubServer("sub-beta")
	defer srvB.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	C.SetConfig(cfgPath)

	router := configRouter()
	importOne := func(rawURL, customName string) subscribeResponse {
		save := true
		force := false
		body, _ := json.Marshal(subscribeRequest{URL: rawURL, Name: customName, Save: &save, Force: &force})
		req := httptest.NewRequest(http.MethodPost, "/subscribe", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var res subscribeResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
		return res
	}

	resA := importOne(srvA.URL, "机场A")
	resB := importOne(srvB.URL, "机场B")
	require.NotEqual(t, resA.ID, resB.ID)

	// List profiles: B is active
	recList := httptest.NewRecorder()
	router.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/profiles/", nil))
	require.Equal(t, http.StatusOK, recList.Code)
	var idx profileIndex
	require.NoError(t, json.Unmarshal(recList.Body.Bytes(), &idx))
	require.Equal(t, resB.ID, idx.Active)
	require.Len(t, idx.Profiles, 2)

	// Switch back to A from local cached YAML (no network needed)
	srvA.Close()
	recSwitch := httptest.NewRecorder()
	router.ServeHTTP(recSwitch, httptest.NewRequest(http.MethodPut, "/profiles/"+resA.ID+"/activate?force=false", nil))
	require.Equal(t, http.StatusOK, recSwitch.Code, recSwitch.Body.String())

	saved, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.Contains(t, string(saved), "sub-alpha")

	// Update B while A is active (updates B's cache without overriding active A)
	recUpdate := httptest.NewRecorder()
	router.ServeHTTP(recUpdate, httptest.NewRequest(http.MethodPost, "/profiles/"+resB.ID+"/update?force=false", nil))
	require.Equal(t, http.StatusOK, recUpdate.Code, recUpdate.Body.String())
	var updRes subscribeResponse
	require.NoError(t, json.Unmarshal(recUpdate.Body.Bytes(), &updRes))
	require.False(t, updRes.Active)

	// Delete B
	recDel := httptest.NewRecorder()
	router.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/profiles/"+resB.ID, nil))
	require.Equal(t, http.StatusNoContent, recDel.Code)

	recList2 := httptest.NewRecorder()
	router.ServeHTTP(recList2, httptest.NewRequest(http.MethodGet, "/profiles/", nil))
	var idx2 profileIndex
	require.NoError(t, json.Unmarshal(recList2.Body.Bytes(), &idx2))
	require.Equal(t, resA.ID, idx2.Active)
	require.Len(t, idx2.Profiles, 1)
}

func TestImportSubscribeLiveEnv(t *testing.T) {
	subURL := os.Getenv("SUBSCRIBE_TEST_URL")
	if subURL == "" {
		t.Skip("SUBSCRIBE_TEST_URL not set")
	}

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	C.SetConfig(cfgPath)

	save := true
	force := false
	payload, err := json.Marshal(subscribeRequest{
		URL:   subURL,
		UA:    "clash-verge",
		Save:  &save,
		Force: &force,
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/subscribe", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	configRouter().ServeHTTP(rec, req)

	t.Logf("status=%d body=%s", rec.Code, rec.Body.String())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
