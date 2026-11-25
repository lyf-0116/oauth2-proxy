package cookie

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/encryption"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCookieSessionStoreReadsLegacyCFBSignedSession(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	cookieOpts := &options.Cookie{
		Name:     "_oauth2_proxy_cipher_migration_test",
		Secret:   secret,
		Expire:   time.Hour,
		Path:     "/",
		HTTPOnly: true,
	}

	store, err := NewCookieSessionStore(&options.SessionOptions{}, cookieOpts)
	require.NoError(t, err)

	legacyCipher, err := encryption.NewCFBCipher(encryption.SecretBytes(secret))
	require.NoError(t, err)

	expiresOn := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	original := &sessionsapi.SessionState{
		User:      "alice",
		Email:     "alice@example.com",
		Groups:    []string{"users", "admins"},
		ExpiresOn: &expiresOn,
	}

	encoded, err := original.EncodeSessionState(legacyCipher, true)
	require.NoError(t, err)
	signed, err := encryption.SignedValue(secret, cookieOpts.Name, encoded, time.Now())
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.AddCookie(&http.Cookie{Name: cookieOpts.Name, Value: signed})

	loaded, err := store.Load(req)
	require.NoError(t, err)
	assert.Equal(t, original.User, loaded.User)
	assert.Equal(t, original.Email, loaded.Email)
	assert.Equal(t, original.Groups, loaded.Groups)
	require.NotNil(t, loaded.ExpiresOn)
	assert.True(t, original.ExpiresOn.Equal(*loaded.ExpiresOn))
}
