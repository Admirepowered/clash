package xhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	ConnIdleTimeout       = 300 * time.Second
	ChromeH2KeepAlive     = 45 * time.Second
	DefaultH2PingTimeout  = 15 * time.Second
)

type DialRawFunc func(ctx context.Context) (net.Conn, error)
type WrapTLSFunc func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error)
type TransportMaker func() http.RoundTripper

// closeTransport closes idle connections on a RoundTripper when it is owned exclusively.
func closeTransport(rt http.RoundTripper) {
	if rt == nil {
		return
	}
	if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// NewTransport creates an HTTP/2 or HTTP/1.1 RoundTripper backed by dialRaw + wrapTLS.
func NewTransport(dialRaw DialRawFunc, wrapTLS WrapTLSFunc, useTLS bool, alpn []string, keepAlivePeriod time.Duration) http.RoundTripper {
	if !useTLS {
		return &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialRaw(ctx)
			},
			IdleConnTimeout:    ConnIdleTimeout,
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
		}
	}

	if len(alpn) == 1 && strings.EqualFold(alpn[0], "http/1.1") {
		dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialRaw(ctx)
			if err != nil {
				return nil, err
			}
			wrapped, err := wrapTLS(ctx, raw, false)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return wrapped, nil
		}
		return &http.Transport{
			DialContext:        dialTLS,
			DialTLSContext:     dialTLS,
			IdleConnTimeout:    ConnIdleTimeout,
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
		}
	}

	if keepAlivePeriod == 0 {
		keepAlivePeriod = ChromeH2KeepAlive
	}
	if keepAlivePeriod < 0 {
		keepAlivePeriod = 0
	}

	return &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			raw, err := dialRaw(ctx)
			if err != nil {
				return nil, err
			}
			wrapped, err := wrapTLS(ctx, raw, true)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return wrapped, nil
		},
		AllowHTTP:          false,
		DisableCompression: true,
		ReadIdleTimeout:    keepAlivePeriod,
		PingTimeout:        DefaultH2PingTimeout,
	}
}

// WaitReadCloser blocks on Read until the underlying HTTP response body is delivered
// via Set or an error is recorded via CloseWithError.
type WaitReadCloser struct {
	wait chan struct{}
	once sync.Once
	rc   io.ReadCloser
	err  error
}

func NewWaitReadCloser() *WaitReadCloser {
	return &WaitReadCloser{wait: make(chan struct{})}
}

func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.setup(rc, nil)
}

func (w *WaitReadCloser) CloseWithError(err error) {
	w.setup(nil, err)
}

func (w *WaitReadCloser) setup(rc io.ReadCloser, err error) {
	w.once.Do(func() {
		w.rc = rc
		w.err = err
		close(w.wait)
	})
	if w.err != nil && rc != nil {
		_ = rc.Close()
	}
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	<-w.wait
	if w.rc == nil {
		return 0, w.err
	}
	return w.rc.Read(b)
}

func (w *WaitReadCloser) Close() error {
	w.setup(nil, net.ErrClosed)
	<-w.wait
	if w.rc != nil {
		return w.rc.Close()
	}
	return nil
}

// Conn adapts an XHTTP duplex HTTP session to net.Conn.
type Conn struct {
	reader     io.ReadCloser
	writer     io.WriteCloser
	onClose    func()
	closeOnce  sync.Once
	localAddr  net.Addr
	remoteAddr net.Addr

	deadlineMu sync.Mutex
	deadline   *time.Timer
}

func (c *Conn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *Conn) Write(b []byte) (int, error) {
	return c.writer.Write(b)
}

func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.deadlineMu.Lock()
		if c.deadline != nil {
			c.deadline.Stop()
			c.deadline = nil
		}
		c.deadlineMu.Unlock()

		var errs []error
		if c.writer != nil {
			if e := c.writer.Close(); e != nil {
				errs = append(errs, e)
			}
		}
		if c.reader != nil {
			if e := c.reader.Close(); e != nil {
				errs = append(errs, e)
			}
		}
		if c.onClose != nil {
			c.onClose()
		}
		err = errors.Join(errs...)
	})
	return err
}

func (c *Conn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *Conn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *Conn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

func (c *Conn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.deadline != nil {
		c.deadline.Stop()
		c.deadline = nil
	}
	if t.IsZero() {
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		go c.Close()
		return nil
	}
	c.deadline = time.AfterFunc(d, func() {
		_ = c.Close()
	})
	return nil
}

// PacketUpWriter batches application writes into sequential HTTP requests.
type PacketUpWriter struct {
	ctx                  context.Context
	cancel               context.CancelFunc
	cfg                  *Config
	scMaxEachPostBytes   int
	scMinPostsIntervalMs Range
	sessionID            string
	transport            http.RoundTripper
	writeMu              sync.Mutex
	writeCond            sync.Cond
	seq                  uint64
	buf                  []byte
	timer                *time.Timer
	flushErr             error
	closed               bool
}

func (c *PacketUpWriter) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed {
		return 0, net.ErrClosed
	}
	if err := c.flushErr; err != nil {
		return 0, err
	}

	data := bytes.NewBuffer(b)
	for data.Len() > 0 {
		if c.timer == nil {
			interval := time.Duration(c.scMinPostsIntervalMs.Rand()) * time.Millisecond
			c.timer = time.AfterFunc(interval, c.flush)
		}

		take := c.scMaxEachPostBytes - len(c.buf)
		if take > 0 {
			c.buf = append(c.buf, data.Next(take)...)
		}

		if len(c.buf) >= c.scMaxEachPostBytes {
			c.writeCond.Wait()
			if err := c.flushErr; err != nil {
				return 0, err
			}
			if c.closed {
				return 0, net.ErrClosed
			}
		}
	}
	return len(b), nil
}

func (c *PacketUpWriter) flush() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	defer c.writeCond.Broadcast()

	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.flushErr != nil || len(c.buf) == 0 {
		return
	}

	payload := append([]byte(nil), c.buf...)
	c.buf = c.buf[:0]

	seqStr := strconv.FormatUint(c.seq, 10)
	c.seq++

	c.writeMu.Unlock()
	err := c.sendPacket(seqStr, payload)
	c.writeMu.Lock()
	if err != nil {
		c.flushErr = err
	}
}

func (c *PacketUpWriter) sendPacket(seqStr string, b []byte) error {
	u := url.URL{
		Scheme: c.cfg.Scheme(),
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}

	req, err := http.NewRequestWithContext(c.ctx, c.cfg.GetNormalizedUplinkHTTPMethod(), u.String(), nil)
	if err != nil {
		return err
	}
	if err := c.cfg.FillPacketRequest(req, c.sessionID, seqStr, b); err != nil {
		return err
	}
	req.Host = c.cfg.Host

	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("xhttp packet-up bad status: %s", resp.Status)
	}
	return nil
}

func (c *PacketUpWriter) Close() error {
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		c.flush()
	}()
	select {
	case <-ch:
	case <-time.After(time.Second):
	}

	c.writeMu.Lock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.writeCond.Broadcast()
	c.writeMu.Unlock()

	c.cancel()
	return nil
}

// Client manages XHTTP dialing over a shared (multiplexed) upload/download HTTP transport.
type Client struct {
	ctx                  context.Context
	cancel               context.CancelFunc
	mode                 string
	cfg                  *Config
	scMaxEachPostBytes   Range
	scMinPostsIntervalMs Range
	generateSessionID    func() string
	uploadTransport      http.RoundTripper
	downloadTransport    http.RoundTripper
}

func NewClient(cfg *Config, makeTransport TransportMaker, makeDownloadTransport TransportMaker, hasReality bool) (*Client, error) {
	mode := cfg.EffectiveMode(hasReality)
	switch mode {
	case "stream-one", "stream-up", "packet-up":
	default:
		return nil, fmt.Errorf("xhttp unsupported mode: %s", mode)
	}

	scMaxEachPostBytes, err := cfg.GetNormalizedScMaxEachPostBytes()
	if err != nil {
		return nil, err
	}
	scMinPostsIntervalMs, err := cfg.GetNormalizedScMinPostsIntervalMs()
	if err != nil {
		return nil, err
	}
	generateSessionID, err := cfg.GetGenerateSessionID()
	if err != nil {
		return nil, err
	}
	if _, err := cfg.GetNormalizedXPaddingBytes(); err != nil {
		return nil, err
	}

	uploadTransport := makeTransport()
	downloadTransport := uploadTransport
	if makeDownloadTransport != nil {
		downloadTransport = makeDownloadTransport()
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		ctx:                  ctx,
		cancel:               cancel,
		mode:                 mode,
		cfg:                  cfg,
		scMaxEachPostBytes:   scMaxEachPostBytes,
		scMinPostsIntervalMs: scMinPostsIntervalMs,
		generateSessionID:    generateSessionID,
		uploadTransport:      uploadTransport,
		downloadTransport:    downloadTransport,
	}, nil
}

func (c *Client) Close() error {
	c.cancel()
	closeTransport(c.uploadTransport)
	if c.downloadTransport != nil && c.downloadTransport != c.uploadTransport {
		closeTransport(c.downloadTransport)
	}
	return nil
}

func (c *Client) Dial(ctx context.Context) (net.Conn, error) {
	return c.dialWithTransports(ctx, c.uploadTransport, c.downloadTransport, false)
}

// DialWithTransport dials an XHTTP session using a caller-provided one-shot transport
// (used when wrapping an existing net.Conn, e.g. dialer-proxy relay chains).
func (c *Client) DialWithTransport(ctx context.Context, transport http.RoundTripper) (net.Conn, error) {
	return c.dialWithTransports(ctx, transport, transport, true)
}

func (c *Client) dialWithTransports(ctx context.Context, uploadTransport, downloadTransport http.RoundTripper, ownTransport bool) (net.Conn, error) {
	switch c.mode {
	case "stream-one":
		return c.dialStreamOne(ctx, uploadTransport, ownTransport)
	case "stream-up":
		return c.dialStreamUp(ctx, uploadTransport, downloadTransport, ownTransport)
	case "packet-up":
		return c.dialPacketUp(ctx, uploadTransport, downloadTransport, ownTransport)
	default:
		return nil, fmt.Errorf("xhttp unsupported mode: %s", c.mode)
	}
}

func (c *Client) dialStreamOne(ctx context.Context, transport http.RoundTripper, ownTransport bool) (net.Conn, error) {
	requestURL := url.URL{
		Scheme: c.cfg.Scheme(),
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}
	pr, pw := io.Pipe()
	conn := &Conn{writer: pw}

	gotConn := make(chan bool, 1)
	reqCtx, reqCancel := context.WithCancel(c.ctx)
	stop := context.AfterFunc(ctx, reqCancel)
	defer stop()

	streamCtx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				conn.localAddr = info.Conn.LocalAddr()
				conn.remoteAddr = info.Conn.RemoteAddr()
			}
			select {
			case gotConn <- true:
			default:
			}
		},
	})

	req, err := http.NewRequestWithContext(streamCtx, c.cfg.GetNormalizedUplinkHTTPMethod(), requestURL.String(), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		if ownTransport {
			closeTransport(transport)
		}
		return nil, err
	}
	if err := c.cfg.FillStreamRequest(req, ""); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		if ownTransport {
			closeTransport(transport)
		}
		return nil, err
	}
	req.Host = c.cfg.Host

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := transport.RoundTrip(req)
		if err != nil {
			wrc.CloseWithError(err)
			_ = pw.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			statusErr := fmt.Errorf("xhttp stream-one bad status: %s", resp.Status)
			wrc.CloseWithError(statusErr)
			_ = pw.CloseWithError(statusErr)
			return
		}
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		if ownTransport {
			closeTransport(transport)
		}
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		if err == nil {
			err = errors.New("xhttp stream-one failed before connection established")
		}
		return nil, err
	}

	conn.reader = wrc
	conn.onClose = func() {
		_ = pr.Close()
		reqCancel()
		if ownTransport {
			closeTransport(transport)
		}
	}
	return conn, nil
}

func (c *Client) dialStreamUp(ctx context.Context, uploadTransport, downloadTransport http.RoundTripper, ownTransport bool) (net.Conn, error) {
	downloadCfg := c.cfg
	if c.cfg.DownloadConfig != nil {
		downloadCfg = c.cfg.DownloadConfig
	}

	streamURL := url.URL{
		Scheme: c.cfg.Scheme(),
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}
	downloadURL := url.URL{
		Scheme: downloadCfg.Scheme(),
		Host:   downloadCfg.Host,
		Path:   downloadCfg.NormalizedPath(),
	}

	pr, pw := io.Pipe()
	conn := &Conn{writer: pw}
	sessionID := c.generateSessionID()

	gotConn := make(chan bool, 1)
	reqCtx, reqCancel := context.WithCancel(c.ctx)
	stop := context.AfterFunc(ctx, reqCancel)
	defer stop()

	downloadCtx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				conn.localAddr = info.Conn.LocalAddr()
				conn.remoteAddr = info.Conn.RemoteAddr()
			}
			select {
			case gotConn <- true:
			default:
			}
		},
	})

	downloadReq, err := http.NewRequestWithContext(downloadCtx, http.MethodGet, downloadURL.String(), nil)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		return nil, err
	}
	if err := downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		return nil, err
	}
	downloadReq.Host = downloadCfg.Host

	uploadReq, err := http.NewRequestWithContext(reqCtx, c.cfg.GetNormalizedUplinkHTTPMethod(), streamURL.String(), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		return nil, err
	}
	if err := c.cfg.FillStreamRequest(uploadReq, sessionID); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		return nil, err
	}
	uploadReq.Host = c.cfg.Host

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := downloadTransport.RoundTrip(downloadReq)
		if err != nil {
			wrc.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			wrc.CloseWithError(fmt.Errorf("xhttp stream-up download bad status: %s", resp.Status))
			return
		}
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		_ = pr.Close()
		_ = pw.Close()
		reqCancel()
		if ownTransport {
			closeTransport(uploadTransport)
			if downloadTransport != uploadTransport {
				closeTransport(downloadTransport)
			}
		}
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		if err == nil {
			err = errors.New("xhttp stream-up download failed before connection established")
		}
		return nil, err
	}

	go func() {
		resp, err := uploadTransport.RoundTrip(uploadReq)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = pw.CloseWithError(fmt.Errorf("xhttp stream-up upload bad status: %s", resp.Status))
		}
	}()

	conn.reader = wrc
	conn.onClose = func() {
		_ = pr.Close()
		reqCancel()
		if ownTransport {
			closeTransport(uploadTransport)
			if downloadTransport != uploadTransport {
				closeTransport(downloadTransport)
			}
		}
	}
	return conn, nil
}

func (c *Client) dialPacketUp(ctx context.Context, uploadTransport, downloadTransport http.RoundTripper, ownTransport bool) (net.Conn, error) {
	downloadCfg := c.cfg
	if c.cfg.DownloadConfig != nil {
		downloadCfg = c.cfg.DownloadConfig
	}

	sessionID := c.generateSessionID()
	downloadURL := url.URL{
		Scheme: downloadCfg.Scheme(),
		Host:   downloadCfg.Host,
		Path:   downloadCfg.NormalizedPath(),
	}

	writerCtx, writerCancel := context.WithCancel(c.ctx)
	writer := &PacketUpWriter{
		ctx:                  writerCtx,
		cancel:               writerCancel,
		cfg:                  c.cfg,
		scMaxEachPostBytes:   c.scMaxEachPostBytes.Rand(),
		scMinPostsIntervalMs: c.scMinPostsIntervalMs,
		sessionID:            sessionID,
		transport:            uploadTransport,
	}
	writer.writeCond = sync.Cond{L: &writer.writeMu}
	conn := &Conn{writer: writer}

	gotConn := make(chan bool, 1)
	reqCtx, reqCancel := context.WithCancel(c.ctx)
	stop := context.AfterFunc(ctx, reqCancel)
	defer stop()

	downloadCtx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				conn.localAddr = info.Conn.LocalAddr()
				conn.remoteAddr = info.Conn.RemoteAddr()
			}
			select {
			case gotConn <- true:
			default:
			}
		},
	})

	downloadReq, err := http.NewRequestWithContext(downloadCtx, http.MethodGet, downloadURL.String(), nil)
	if err != nil {
		writerCancel()
		reqCancel()
		return nil, err
	}
	if err := downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		writerCancel()
		reqCancel()
		return nil, err
	}
	downloadReq.Host = downloadCfg.Host

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := downloadTransport.RoundTrip(downloadReq)
		if err != nil {
			wrc.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			wrc.CloseWithError(fmt.Errorf("xhttp packet-up download bad status: %s", resp.Status))
			return
		}
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		writerCancel()
		reqCancel()
		if ownTransport {
			closeTransport(uploadTransport)
			if downloadTransport != uploadTransport {
				closeTransport(downloadTransport)
			}
		}
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		if err == nil {
			err = errors.New("xhttp packet-up download failed before connection established")
		}
		return nil, err
	}

	conn.reader = wrc
	conn.onClose = func() {
		reqCancel()
		if ownTransport {
			closeTransport(uploadTransport)
			if downloadTransport != uploadTransport {
				closeTransport(downloadTransport)
			}
		}
	}
	return conn, nil
}
