package fingerprint

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
)

var (
	// ErrMismatch indicates that a session was issued to a different client.
	ErrMismatch = errors.New("session client fingerprint mismatch")

	// ErrUnavailable indicates that a configured fingerprint source could not
	// be read from the request.
	ErrUnavailable = errors.New("session client fingerprint source unavailable")
)

// Bind calculates the configured client fingerprint and stores it on the
// session. It is a no-op when client fingerprinting is disabled.
func Bind(req *http.Request, session *sessions.SessionState, opts options.ClientFingerprintOptions) error {
	if !opts.Enabled {
		return nil
	}

	value, err := Compute(req, opts.Sources)
	if err != nil {
		return err
	}
	session.ClientFingerprint = value
	return nil
}

// Check compares the fingerprint stored on the session with the fingerprint of
// the current request. In warn mode mismatches are logged and accepted.
func Check(req *http.Request, session *sessions.SessionState, opts options.ClientFingerprintOptions) error {
	if !opts.Enabled {
		return nil
	}

	value, err := Compute(req, opts.Sources)
	if err != nil {
		return err
	}

	if session.ClientFingerprint != "" &&
		subtle.ConstantTimeCompare([]byte(session.ClientFingerprint), []byte(value)) == 1 {
		return nil
	}

	if !opts.Enforce() {
		logger.Printf("WARNING: session client fingerprint mismatch for user %q; allowing session because mode is %q", session.User, opts.Mode)
		return nil
	}

	return ErrMismatch
}

// Compute returns a stable SHA-256 digest of the configured request attributes.
// The digest includes source names so that changing the configured sources
// changes the resulting value.
func Compute(req *http.Request, sources []string) (string, error) {
	sources, err := normalizeSources(sources)
	if err != nil {
		return "", err
	}

	hash := sha256.New()
	for _, source := range sources {
		value, err := sourceValue(req, source)
		if err != nil {
			return "", err
		}

		hash.Write([]byte(source))
		hash.Write([]byte{0})
		hash.Write([]byte(value))
		hash.Write([]byte{0})
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

func normalizeSources(sources []string) ([]string, error) {
	if len(sources) == 0 {
		sources = []string{options.ClientFingerprintSourceUserAgent}
	}

	normalized := make([]string, 0, len(sources))
	seen := make(map[string]struct{}, len(sources))
	for _, source := range sources {
		source = strings.ToLower(strings.TrimSpace(source))
		switch source {
		case "":
			return nil, fmt.Errorf("client fingerprint source cannot be empty")
		case options.ClientFingerprintSourceUserAgent, options.ClientFingerprintSourceClientCert:
		default:
			return nil, fmt.Errorf("unknown client fingerprint source %q", source)
		}

		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		normalized = append(normalized, source)
	}
	sort.Strings(normalized)
	return normalized, nil
}

func sourceValue(req *http.Request, source string) (string, error) {
	switch source {
	case options.ClientFingerprintSourceUserAgent:
		return req.UserAgent(), nil
	case options.ClientFingerprintSourceClientCert:
		if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
			return "", fmt.Errorf("%w: client certificate is not present on the request", ErrUnavailable)
		}
		sum := sha256.Sum256(req.TLS.PeerCertificates[0].Raw)
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("unknown client fingerprint source %q", source)
	}
}
