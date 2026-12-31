package xhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigNormalizeAndPadding(t *testing.T) {
	cfg := &Config{
		Host:   "www.bing.com",
		Path:   "hk-river",
		Mode:   "stream-one",
		UseTLS: true,
	}
	require.Equal(t, "/hk-river/", cfg.NormalizedPath())
	require.Equal(t, "stream-one", cfg.EffectiveMode(false))

	autoCfg := &Config{Mode: "auto"}
	require.Equal(t, "packet-up", autoCfg.EffectiveMode(false))
	require.Equal(t, "stream-one", autoCfg.EffectiveMode(true))
	autoCfg.DownloadConfig = &Config{}
	require.Equal(t, "stream-up", autoCfg.EffectiveMode(true))

	req, err := http.NewRequest(http.MethodPost, "https://www.bing.com/hk-river/", strings.NewReader("hi"))
	require.NoError(t, err)
	require.NoError(t, cfg.FillStreamRequest(req, ""))
	require.Equal(t, "application/grpc", req.Header.Get("Content-Type"))
	ref := req.Header.Get("Referer")
	require.True(t, strings.HasPrefix(ref, "https://www.bing.com/hk-river/?x_padding="))
	padVal := strings.TrimPrefix(ref, "https://www.bing.com/hk-river/?x_padding=")
	require.GreaterOrEqual(t, len(padVal), 100)
	require.LessOrEqual(t, len(padVal), 1000)

	// NoGRPCHeader + tokenish obfuscation
	obfsCfg := &Config{
		Host:              "example.com",
		Path:              "/api",
		NoGRPCHeader:      true,
		XPaddingBytes:     "32-64",
		XPaddingObfsMode:  true,
		XPaddingPlacement: PlacementHeader,
		XPaddingHeader:    "X-Pad",
		XPaddingMethod:    string(PaddingMethodTokenish),
	}
	req2, err := http.NewRequest(http.MethodPost, "https://example.com/api/", strings.NewReader("hi"))
	require.NoError(t, err)
	require.NoError(t, obfsCfg.FillStreamRequest(req2, "sess123"))
	require.Empty(t, req2.Header.Get("Content-Type"))
	require.NotEmpty(t, req2.Header.Get("X-Pad"))
	require.Equal(t, "/api/sess123", req2.URL.Path)
}

func TestStreamOneEchoLoopback(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/hk-river/", r.URL.Path)
		require.Equal(t, "application/grpc", r.Header.Get("Content-Type"))
		require.Contains(t, r.Header.Get("Referer"), "x_padding=")

		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		buf := make([]byte, 1024)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
			}
			if err != nil {
				return
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	addr := srv.Listener.Addr().String()
	cfg := &Config{
		Host:   "example.com",
		Path:   "hk-river",
		Mode:   "stream-one",
		UseTLS: true,
	}

	makeTransport := func() http.RoundTripper {
		return NewTransport(
			func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			},
			func(ctx context.Context, raw net.Conn, isH2 bool) (net.Conn, error) {
				tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				tlsCfg.InsecureSkipVerify = true
				tlsCfg.NextProtos = []string{"h2"}
				// Wrap with standard crypto/tls via srv's TLS config
				return rawTLSHandshake(ctx, raw, tlsCfg)
			},
			true,
			nil,
			0,
		)
	}

	client, err := NewClient(cfg, makeTransport, nil, false)
	require.NoError(t, err)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()

	payload := []byte("hello xhttp stream-one")
	n, err := conn.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)

	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestPacketUpEchoLoopback(t *testing.T) {
	var mu sync.Mutex
	sessions := map[string]chan []byte{}
	getCh := func(id string) chan []byte {
		mu.Lock()
		defer mu.Unlock()
		ch, ok := sessions[id]
		if !ok {
			ch = make(chan []byte, 16)
			sessions[id] = ch
		}
		return ch
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/xp/")
		parts := strings.Split(rest, "/")
		sessionID := parts[0]
		ch := getCh(sessionID)

		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			for {
				select {
				case data := <-ch:
					_, _ = w.Write(data)
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
				case <-r.Context().Done():
					return
				}
			}
		}

		data, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		ch <- data
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	addr := srv.Listener.Addr().String()
	cfg := &Config{
		Host:                 addr,
		Path:                 "xp",
		Mode:                 "packet-up",
		ScMinPostsIntervalMs: "5",
		UseTLS:               false,
	}

	makeTransport := func() http.RoundTripper {
		return NewTransport(
			func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			},
			nil,
			false,
			nil,
			0,
		)
	}

	client, err := NewClient(cfg, makeTransport, nil, false)
	require.NoError(t, err)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()

	payload := []byte("hello xhttp packet-up")
	n, err := conn.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)

	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}
