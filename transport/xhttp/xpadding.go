package xhttp

import (
	"crypto/rand"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http2/hpack"
)

type PaddingMethod string

const (
	PaddingMethodRepeatX  PaddingMethod = "repeat-x"
	PaddingMethodTokenish PaddingMethod = "tokenish"
)

const (
	charsetBase62               = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	avgHuffmanBytesPerCharB62   = 0.8
	paddingValidationTolerance  = 2
)

type XPaddingPlacement struct {
	Placement string
	Key       string
	Header    string
	RawURL    string
}

type XPaddingConfig struct {
	Length    int
	Placement XPaddingPlacement
	Method    PaddingMethod
}

func randStringFromCharset(n int, charset string) (string, bool) {
	if n <= 0 || len(charset) == 0 {
		return "", false
	}
	m := len(charset)
	limit := byte(256 - (256 % m))

	result := make([]byte, n)
	i := 0
	buf := make([]byte, 256)
	for i < n {
		if _, err := rand.Read(buf); err != nil {
			return "", false
		}
		for _, rb := range buf {
			if rb >= limit {
				continue
			}
			result[i] = charset[int(rb)%m]
			i++
			if i == n {
				break
			}
		}
	}
	return string(result), true
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func GenerateTokenishPaddingBase62(targetHuffmanBytes int) string {
	n := int(math.Ceil(float64(targetHuffmanBytes) / avgHuffmanBytesPerCharB62))
	if n < 1 {
		n = 1
	}
	randStr, ok := randStringFromCharset(n, charsetBase62)
	if !ok {
		return ""
	}
	adjustChar := byte('X')
	for iter := 0; iter < 150; iter++ {
		curLen := int(hpack.HuffmanEncodeLength(randStr))
		diff := curLen - targetHuffmanBytes
		if absInt(diff) <= paddingValidationTolerance {
			return randStr
		}
		if diff < 0 {
			randStr += string(adjustChar)
			if adjustChar == 'X' {
				adjustChar = 'Z'
			} else {
				adjustChar = 'X'
			}
		} else {
			if len(randStr) <= 1 {
				return randStr
			}
			randStr = randStr[:len(randStr)-1]
		}
	}
	return randStr
}

func GeneratePadding(method PaddingMethod, length int) string {
	if length <= 0 {
		return ""
	}
	switch method {
	case PaddingMethodTokenish:
		if v := GenerateTokenishPaddingBase62(length); v != "" {
			return v
		}
		return strings.Repeat("X", length)
	default:
		return strings.Repeat("X", length)
	}
}

func (c *Config) GetNormalizedXPaddingBytes() (Range, error) {
	r, err := ParseRange(c.XPaddingBytes, "100-1000")
	if err != nil {
		return Range{}, fmt.Errorf("invalid x-padding-bytes: %w", err)
	}
	return r, nil
}

func (c *Config) ApplyXPaddingToRequest(req *http.Request, config XPaddingConfig) {
	if req == nil || config.Length <= 0 {
		return
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	paddingValue := GeneratePadding(config.Method, config.Length)
	if paddingValue == "" {
		return
	}

	switch config.Placement.Placement {
	case PlacementHeader:
		if config.Placement.Header != "" {
			req.Header.Set(config.Placement.Header, paddingValue)
		}
	case PlacementQueryInHeader:
		if config.Placement.Header != "" {
			u, err := url.Parse(config.Placement.RawURL)
			if err != nil || u == nil {
				return
			}
			key := config.Placement.Key
			if key == "" {
				key = "x_padding"
			}
			u.RawQuery = key + "=" + paddingValue
			req.Header.Set(config.Placement.Header, u.String())
		}
	case PlacementCookie:
		if config.Placement.Key != "" {
			req.AddCookie(&http.Cookie{
				Name:  config.Placement.Key,
				Value: paddingValue,
				Path:  "/",
			})
		}
	case PlacementQuery:
		if config.Placement.Key != "" && req.URL != nil {
			q := req.URL.Query()
			q.Set(config.Placement.Key, paddingValue)
			req.URL.RawQuery = q.Encode()
		}
	}
}
