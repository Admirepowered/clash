package xhttp

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	randv2 "math/rand/v2"
	"net/http"
	"strconv"
	"strings"

	"github.com/gofrs/uuid/v5"
)

const (
	PlacementQueryInHeader = "queryInHeader"
	PlacementCookie        = "cookie"
	PlacementHeader        = "header"
	PlacementQuery         = "query"
	PlacementPath          = "path"
	PlacementBody          = "body"
	PlacementAuto          = "auto"
)

const defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type Config struct {
	Host                 string
	Path                 string
	Mode                 string
	Headers              map[string]string
	NoGRPCHeader         bool
	XPaddingBytes        string
	XPaddingObfsMode     bool
	XPaddingKey          string
	XPaddingHeader       string
	XPaddingPlacement    string
	XPaddingMethod       string
	UplinkHTTPMethod     string
	SessionPlacement     string
	SessionKey           string
	SessionTable         string
	SessionLength        string
	SeqPlacement         string
	SeqKey               string
	UplinkDataPlacement  string
	UplinkDataKey        string
	UplinkChunkSize      string
	ScMaxEachPostBytes   string
	ScMinPostsIntervalMs string
	DownloadConfig       *Config
	UseTLS               bool
}

type Range struct {
	Min int
	Max int
}

func (r Range) Rand() int {
	if r.Min >= r.Max {
		return r.Min
	}
	return r.Min + randv2.IntN(r.Max-r.Min+1)
}

func ParseRange(s string, fallback string) (Range, error) {
	if strings.TrimSpace(s) == "" {
		return parseRange(fallback)
	}
	return parseRange(s)
}

func parseRange(s string) (Range, error) {
	parts := strings.Split(strings.TrimSpace(s), "-")
	if len(parts) == 1 {
		v, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return Range{}, err
		}
		if v < 0 {
			return Range{}, fmt.Errorf("invalid range: %s", s)
		}
		return Range{Min: v, Max: v}, nil
	}
	if len(parts) != 2 {
		return Range{}, fmt.Errorf("invalid range: %s", s)
	}
	minVal, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return Range{}, err
	}
	maxVal, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return Range{}, err
	}
	if minVal < 0 || maxVal < minVal {
		return Range{}, fmt.Errorf("invalid range: %s", s)
	}
	return Range{Min: minVal, Max: maxVal}, nil
}

func (c *Config) Scheme() string {
	if c.UseTLS {
		return "https"
	}
	return "http"
}

func (c *Config) NormalizedMode() string {
	m := strings.ToLower(strings.TrimSpace(c.Mode))
	if m == "" {
		return "auto"
	}
	return m
}

func (c *Config) EffectiveMode(hasReality bool) string {
	mode := c.NormalizedMode()
	if mode != "auto" {
		return mode
	}
	if hasReality {
		if c.DownloadConfig != nil {
			return "stream-up"
		}
		return "stream-one"
	}
	return "packet-up"
}

func (c *Config) NormalizedPath() string {
	path := strings.TrimSpace(c.Path)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if c.GetNormalizedSessionPlacement() == PlacementPath ||
		c.GetNormalizedSeqPlacement() == PlacementPath {
		if path[len(path)-1] != '/' {
			path += "/"
		}
	}
	return path
}

func (c *Config) GetRequestHeader() http.Header {
	h := http.Header{}
	for k, v := range c.Headers {
		h.Set(k, v)
	}
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", defaultUserAgent)
	}
	return h
}

func (c *Config) GetNormalizedUplinkHTTPMethod() string {
	m := strings.ToUpper(strings.TrimSpace(c.UplinkHTTPMethod))
	if m == "" {
		return http.MethodPost
	}
	return m
}

func (c *Config) GetNormalizedScMaxEachPostBytes() (Range, error) {
	r, err := ParseRange(c.ScMaxEachPostBytes, "1000000")
	if err != nil {
		return Range{}, fmt.Errorf("invalid sc-max-each-post-bytes: %w", err)
	}
	if r.Max == 0 {
		return Range{}, errors.New("invalid sc-max-each-post-bytes: must be greater than zero")
	}
	return r, nil
}

func (c *Config) GetNormalizedScMinPostsIntervalMs() (Range, error) {
	r, err := ParseRange(c.ScMinPostsIntervalMs, "30")
	if err != nil {
		return Range{}, fmt.Errorf("invalid sc-min-posts-interval-ms: %w", err)
	}
	if r.Max == 0 {
		return Range{}, errors.New("invalid sc-min-posts-interval-ms: must be greater than zero")
	}
	return r, nil
}

func (c *Config) GetNormalizedUplinkChunkSize() (Range, error) {
	chunkSize, err := ParseRange(c.UplinkChunkSize, "0")
	if err != nil {
		return Range{}, fmt.Errorf("invalid uplink-chunk-size: %w", err)
	}
	if chunkSize.Max == 0 {
		switch c.GetNormalizedUplinkDataPlacement() {
		case PlacementCookie:
			return Range{Min: 2 * 1024, Max: 3 * 1024}, nil
		case PlacementHeader:
			return Range{Min: 3 * 1024, Max: 4 * 1024}, nil
		default:
			return c.GetNormalizedScMaxEachPostBytes()
		}
	}
	if chunkSize.Min < 64 {
		chunkSize.Min = 64
		if chunkSize.Max < 64 {
			chunkSize.Max = 64
		}
	}
	return chunkSize, nil
}

func (c *Config) GetNormalizedSessionPlacement() string {
	if c.SessionPlacement == "" {
		return PlacementPath
	}
	return c.SessionPlacement
}

func (c *Config) GetNormalizedSeqPlacement() string {
	if c.SeqPlacement == "" {
		return PlacementPath
	}
	return c.SeqPlacement
}

func (c *Config) GetNormalizedUplinkDataPlacement() string {
	if c.UplinkDataPlacement == "" {
		return PlacementBody
	}
	return c.UplinkDataPlacement
}

func (c *Config) GetNormalizedSessionKey() string {
	if c.SessionKey != "" {
		return c.SessionKey
	}
	switch c.GetNormalizedSessionPlacement() {
	case PlacementHeader:
		return "X-Session"
	case PlacementCookie, PlacementQuery:
		return "x_session"
	default:
		return ""
	}
}

func (c *Config) GetNormalizedSeqKey() string {
	if c.SeqKey != "" {
		return c.SeqKey
	}
	switch c.GetNormalizedSeqPlacement() {
	case PlacementHeader:
		return "X-Seq"
	case PlacementCookie, PlacementQuery:
		return "x_seq"
	default:
		return ""
	}
}

func (c *Config) GetNormalizedUplinkDataKey() string {
	if c.UplinkDataKey != "" {
		return c.UplinkDataKey
	}
	switch c.GetNormalizedUplinkDataPlacement() {
	case PlacementHeader:
		return "X-Data"
	case PlacementCookie:
		return "x_data"
	default:
		return ""
	}
}

func (c *Config) GetRequestHeaderWithPayload(payload []byte, uplinkChunkSize Range) http.Header {
	header := c.GetRequestHeader()
	key := c.GetNormalizedUplinkDataKey()
	encodedData := base64.RawURLEncoding.EncodeToString(payload)
	for i := 0; len(encodedData) > 0; i++ {
		chunkSize := uplinkChunkSize.Rand()
		if chunkSize <= 0 || len(encodedData) < chunkSize {
			chunkSize = len(encodedData)
		}
		chunk := encodedData[:chunkSize]
		encodedData = encodedData[chunkSize:]
		header.Set(fmt.Sprintf("%s-%d", key, i), chunk)
	}
	return header
}

func (c *Config) GetRequestCookiesWithPayload(payload []byte, uplinkChunkSize Range) []*http.Cookie {
	var cookies []*http.Cookie
	key := c.GetNormalizedUplinkDataKey()
	encodedData := base64.RawURLEncoding.EncodeToString(payload)
	for i := 0; len(encodedData) > 0; i++ {
		chunkSize := uplinkChunkSize.Rand()
		if chunkSize <= 0 || len(encodedData) < chunkSize {
			chunkSize = len(encodedData)
		}
		chunk := encodedData[:chunkSize]
		encodedData = encodedData[chunkSize:]
		cookies = append(cookies, &http.Cookie{
			Name:  fmt.Sprintf("%s_%d", key, i),
			Value: chunk,
		})
	}
	return cookies
}

func appendToPath(path, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}

func (c *Config) ApplyMetaToRequest(req *http.Request, sessionID string, seqStr string) {
	sessionPlacement := c.GetNormalizedSessionPlacement()
	seqPlacement := c.GetNormalizedSeqPlacement()
	sessionKey := c.GetNormalizedSessionKey()
	seqKey := c.GetNormalizedSeqKey()

	if sessionID != "" {
		switch sessionPlacement {
		case PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, sessionID)
		case PlacementQuery:
			q := req.URL.Query()
			q.Set(sessionKey, sessionID)
			req.URL.RawQuery = q.Encode()
		case PlacementHeader:
			req.Header.Set(sessionKey, sessionID)
		case PlacementCookie:
			req.AddCookie(&http.Cookie{Name: sessionKey, Value: sessionID})
		}
	}

	if seqStr != "" {
		switch seqPlacement {
		case PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, seqStr)
		case PlacementQuery:
			q := req.URL.Query()
			q.Set(seqKey, seqStr)
			req.URL.RawQuery = q.Encode()
		case PlacementHeader:
			req.Header.Set(seqKey, seqStr)
		case PlacementCookie:
			req.AddCookie(&http.Cookie{Name: seqKey, Value: seqStr})
		}
	}
}

func (c *Config) buildPaddingConfig(rawURL string) (XPaddingConfig, error) {
	xPaddingBytes, err := c.GetNormalizedXPaddingBytes()
	if err != nil {
		return XPaddingConfig{}, err
	}
	cfg := XPaddingConfig{Length: xPaddingBytes.Rand()}
	if c.XPaddingObfsMode {
		placement := c.XPaddingPlacement
		if placement == "" {
			placement = PlacementQueryInHeader
		}
		key := c.XPaddingKey
		if key == "" {
			key = "x_padding"
		}
		header := c.XPaddingHeader
		if header == "" {
			header = "Referer"
		}
		cfg.Placement = XPaddingPlacement{
			Placement: placement,
			Key:       key,
			Header:    header,
			RawURL:    rawURL,
		}
		cfg.Method = PaddingMethod(c.XPaddingMethod)
	} else {
		cfg.Placement = XPaddingPlacement{
			Placement: PlacementQueryInHeader,
			Key:       "x_padding",
			Header:    "Referer",
			RawURL:    rawURL,
		}
	}
	return cfg, nil
}

func (c *Config) FillStreamRequest(req *http.Request, sessionID string) error {
	req.Header = c.GetRequestHeader()
	padCfg, err := c.buildPaddingConfig(req.URL.String())
	if err != nil {
		return err
	}
	c.ApplyXPaddingToRequest(req, padCfg)
	c.ApplyMetaToRequest(req, sessionID, "")

	if req.Body != nil && !c.NoGRPCHeader {
		req.Header.Set("Content-Type", "application/grpc")
	}
	return nil
}

func (c *Config) FillDownloadRequest(req *http.Request, sessionID string) error {
	return c.FillStreamRequest(req, sessionID)
}

func (c *Config) FillPacketRequest(req *http.Request, sessionID string, seqStr string, data []byte) error {
	dataPlacement := c.GetNormalizedUplinkDataPlacement()
	if dataPlacement == PlacementBody || dataPlacement == PlacementAuto {
		req.Header = c.GetRequestHeader()
		req.Body = io.NopCloser(bytes.NewReader(data))
		req.ContentLength = int64(len(data))
	} else {
		req.Body = nil
		req.ContentLength = 0
		uplinkChunkSize, err := c.GetNormalizedUplinkChunkSize()
		if err != nil {
			return err
		}
		switch dataPlacement {
		case PlacementHeader:
			req.Header = c.GetRequestHeaderWithPayload(data, uplinkChunkSize)
		case PlacementCookie:
			req.Header = c.GetRequestHeader()
			for _, cookie := range c.GetRequestCookiesWithPayload(data, uplinkChunkSize) {
				req.AddCookie(cookie)
			}
		default:
			req.Header = c.GetRequestHeader()
			req.Body = io.NopCloser(bytes.NewReader(data))
			req.ContentLength = int64(len(data))
		}
	}

	padCfg, err := c.buildPaddingConfig(req.URL.String())
	if err != nil {
		return err
	}
	c.ApplyXPaddingToRequest(req, padCfg)
	c.ApplyMetaToRequest(req, sessionID, seqStr)
	return nil
}

var predefinedSessionTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

func roomSize(tableSize int, min, max int) *big.Int {
	base := big.NewInt(int64(tableSize))
	sum := new(big.Int)
	term := new(big.Int)
	for k := min; k <= max; k++ {
		term.Exp(base, big.NewInt(int64(k)), nil)
		sum.Add(sum, term)
	}
	return sum
}

func (c *Config) GetGenerateSessionID() (func() string, error) {
	sessionTable := c.SessionTable
	switch sessionTable {
	case "":
		return func() string {
			var b [16]byte
			_, _ = rand.Read(b[:])
			return hex.EncodeToString(b[:])
		}, nil
	case "uuid":
		return func() string {
			id, err := uuid.NewV4()
			if err != nil {
				var b [16]byte
				_, _ = rand.Read(b[:])
				return hex.EncodeToString(b[:])
			}
			return id.String()
		}, nil
	default:
		if predefined, ok := predefinedSessionTables[sessionTable]; ok {
			sessionTable = predefined
		}
		sessionLength, err := ParseRange(c.SessionLength, "16-32")
		if err != nil {
			return nil, fmt.Errorf("invalid session-length: %w", err)
		}
		if sessionLength.Min <= 0 {
			return nil, errors.New("session-length must be greater than 0")
		}
		for i := 0; i < len(sessionTable); i++ {
			if sessionTable[i] >= 0x80 {
				return nil, errors.New("session-table must contain only ASCII characters")
			}
		}
		room := roomSize(len(sessionTable), sessionLength.Min, sessionLength.Max)
		if room.Cmp(big.NewInt(2<<30)) < 0 {
			return nil, errors.New("session-table or session-length is too small")
		}
		return func() string {
			length := sessionLength.Rand()
			id := make([]byte, length)
			for i := range id {
				id[i] = sessionTable[randv2.IntN(len(sessionTable))]
			}
			return string(id)
		}, nil
	}
}
