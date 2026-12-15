package wire

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/url"
	"strings"
)

const mask = "[redacted]"

// Redactor recognizes the injected token and its Basic and URL encodings.
type Redactor struct {
	secrets []string
	longest int
}

func NewRedactor(token string) Redactor {
	var r Redactor
	if token == "" {
		return r
	}
	r.secrets = []string{token, url.QueryEscape(token), url.PathEscape(token),
		base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token)),
		base64.StdEncoding.EncodeToString([]byte(token))}
	for _, secret := range r.secrets {
		r.longest = max(r.longest, len(secret))
	}
	return r
}

func (r Redactor) String(value string) string {
	for _, secret := range r.secrets {
		value = strings.ReplaceAll(value, secret, mask)
	}
	return value
}

// Copy redacts even when a token straddles a network read. It keeps at most
// longest-1 bytes between reads and streams everything else.
func (r Redactor) Copy(dst io.Writer, src io.Reader) error {
	if r.longest == 0 {
		_, err := io.Copy(dst, src)
		return err
	}
	buf := make([]byte, (32<<10)+r.longest-1)
	keep := 0
	for {
		n, readErr := src.Read(buf[keep:])
		data := buf[:keep+n]
		safe := len(data)
		if readErr != io.EOF {
			safe -= r.pendingSuffix(data)
		}
		for safe > 0 {
			at, length := len(data), 0
			for _, secret := range r.secrets {
				if i := bytes.Index(data, []byte(secret)); i >= 0 && (i < at || (i == at && len(secret) > length)) {
					at, length = i, len(secret)
				}
			}
			if _, err := dst.Write(data[:min(at, safe)]); err != nil {
				return err
			}
			if at >= safe {
				data = data[safe:]
				break
			}
			if _, err := io.WriteString(dst, mask); err != nil {
				return err
			}
			data = data[at+length:]
			safe -= at + length
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
		keep = copy(buf, data)
	}
}

func (r Redactor) pendingSuffix(data []byte) int {
	longest := 0
	for _, secret := range r.secrets {
		for n := min(len(data), len(secret)-1); n > longest; n-- {
			if bytes.HasSuffix(data, []byte(secret[:n])) {
				longest = n
				break
			}
		}
	}
	return longest
}
