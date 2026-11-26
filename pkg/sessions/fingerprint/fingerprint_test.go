package fingerprint

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserAgentFingerprint(t *testing.T) {
	opts := options.ClientFingerprintOptions{
		Enabled: true,
		Sources: []string{options.ClientFingerprintSourceUserAgent},
	}
	session := &sessions.SessionState{}

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "browser-a")
	require.NoError(t, Bind(req, session, opts))
	assert.NotEmpty(t, session.ClientFingerprint)
	assert.NoError(t, Check(req, session, opts))

	other := httptest.NewRequest("GET", "/", nil)
	other.Header.Set("User-Agent", "browser-b")
	assert.ErrorIs(t, Check(other, session, opts), ErrMismatch)
}

func TestFingerprintSourcesAreOrderIndependent(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "browser-a")

	first, err := Compute(req, []string{
		options.ClientFingerprintSourceUserAgent,
		options.ClientFingerprintSourceClientCert,
	})
	assert.ErrorIs(t, err, ErrUnavailable)

	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Raw: []byte("client-cert")}},
	}

	first, err = Compute(req, []string{
		options.ClientFingerprintSourceUserAgent,
		options.ClientFingerprintSourceClientCert,
	})
	require.NoError(t, err)

	second, err := Compute(req, []string{
		options.ClientFingerprintSourceClientCert,
		options.ClientFingerprintSourceUserAgent,
	})
	require.NoError(t, err)
	assert.Equal(t, first, second)
}

func TestWarnModeAllowsMismatch(t *testing.T) {
	opts := options.ClientFingerprintOptions{
		Enabled: true,
		Sources: []string{options.ClientFingerprintSourceUserAgent},
		Mode:    options.ClientFingerprintModeWarn,
	}
	session := &sessions.SessionState{ClientFingerprint: "issued-to-another-client"}

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "browser-a")
	assert.NoError(t, Check(req, session, opts))
}

func TestUnavailableClientCertificate(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	_, err := Compute(req, []string{options.ClientFingerprintSourceClientCert})
	assert.True(t, errors.Is(err, ErrUnavailable))
}
