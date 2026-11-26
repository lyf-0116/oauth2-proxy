package persistence

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/fingerprint"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/tests"
	. "github.com/onsi/ginkgo/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var _ = Describe("Persistence Manager Tests", func() {
	var ms *tests.MockStore
	BeforeEach(func() {
		ms = tests.NewMockStore()
	})
	tests.RunSessionStoreTests(
		func(_ *options.SessionOptions, cookieOpts *options.Cookie) (sessionsapi.SessionStore, error) {
			return NewManager(ms, cookieOpts), nil
		},
		func(d time.Duration) error {
			ms.FastForward(d)
			return nil
		})
})

func TestManagerClientFingerprint(t *testing.T) {
	cookieOpts := &options.Cookie{
		Name:   "_oauth2_proxy",
		Secret: "secretthirtytwobytes+abcdefghijk",
		Expire: time.Hour,
	}
	sessionOpts := &options.SessionOptions{
		ClientFingerprint: options.ClientFingerprintOptions{
			Enabled: true,
			Sources: []string{options.ClientFingerprintSourceUserAgent},
		},
	}
	manager := NewManager(tests.NewMockStore(), cookieOpts, sessionOpts)

	saveReq := httptest.NewRequest(http.MethodGet, "/", nil)
	saveReq.Header.Set("User-Agent", "browser-a")
	saveResp := httptest.NewRecorder()
	require.NoError(t, manager.Save(saveResp, saveReq, &sessionsapi.SessionState{
		Email: "user@example.com",
	}))

	loadReq := httptest.NewRequest(http.MethodGet, "/", nil)
	loadReq.Header.Set("User-Agent", "browser-b")
	for _, cookie := range saveResp.Result().Cookies() {
		loadReq.AddCookie(cookie)
	}

	session, err := manager.Load(loadReq)
	assert.ErrorIs(t, err, fingerprint.ErrMismatch)
	assert.Nil(t, session)
}
