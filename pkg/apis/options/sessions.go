package options

import "strings"

// SessionOptions contains configuration options for the SessionStore providers.
type SessionOptions struct {
	Type              string                   `flag:"session-store-type" cfg:"session_store_type"`
	Cookie            CookieStoreOptions       `cfg:",squash"`
	Redis             RedisStoreOptions        `cfg:",squash"`
	ClientFingerprint ClientFingerprintOptions `cfg:",squash"`
}

// CookieSessionStoreType is used to indicate the CookieSessionStore should be
// used for storing sessions.
var CookieSessionStoreType = "cookie"

// RedisSessionStoreType is used to indicate the RedisSessionStore should be
// used for storing sessions.
var RedisSessionStoreType = "redis"

// CookieStoreOptions contains configuration options for the CookieSessionStore.
type CookieStoreOptions struct {
	Minimal bool `flag:"session-cookie-minimal" cfg:"session_cookie_minimal"`
}

const (
	// ClientFingerprintSourceUserAgent binds a session to a digest of the
	// request's User-Agent header.
	ClientFingerprintSourceUserAgent = "user-agent"

	// ClientFingerprintSourceClientCert binds a session to a digest of the
	// client certificate presented on the request's TLS connection.
	ClientFingerprintSourceClientCert = "client-cert"

	// ClientFingerprintModeEnforce rejects sessions whose client fingerprint
	// does not match the current request.
	ClientFingerprintModeEnforce = "enforce"

	// ClientFingerprintModeWarn logs fingerprint mismatches but allows the
	// session to be used.
	ClientFingerprintModeWarn = "warn"
)

// ClientFingerprintOptions controls binding sessions to client attributes.
type ClientFingerprintOptions struct {
	Enabled bool     `flag:"session-client-fingerprint" cfg:"session_client_fingerprint"`
	Sources []string `flag:"session-client-fingerprint-source" cfg:"session_client_fingerprint_source"`
	Mode    string   `flag:"session-client-fingerprint-mode" cfg:"session_client_fingerprint_mode"`
}

// Enforce reports whether a fingerprint mismatch must invalidate the session.
// An empty or unknown mode defaults to enforcement.
func (o ClientFingerprintOptions) Enforce() bool {
	return !strings.EqualFold(strings.TrimSpace(o.Mode), ClientFingerprintModeWarn)
}

// RedisStoreOptions contains configuration options for the RedisSessionStore.
type RedisStoreOptions struct {
	ConnectionURL          string   `flag:"redis-connection-url" cfg:"redis_connection_url"`
	Username               string   `flag:"redis-username" cfg:"redis_username"`
	Password               string   `flag:"redis-password" cfg:"redis_password"`
	UseSentinel            bool     `flag:"redis-use-sentinel" cfg:"redis_use_sentinel"`
	SentinelPassword       string   `flag:"redis-sentinel-password" cfg:"redis_sentinel_password"`
	SentinelMasterName     string   `flag:"redis-sentinel-master-name" cfg:"redis_sentinel_master_name"`
	SentinelConnectionURLs []string `flag:"redis-sentinel-connection-urls" cfg:"redis_sentinel_connection_urls"`
	UseCluster             bool     `flag:"redis-use-cluster" cfg:"redis_use_cluster"`
	ClusterConnectionURLs  []string `flag:"redis-cluster-connection-urls" cfg:"redis_cluster_connection_urls"`
	CAPath                 string   `flag:"redis-ca-path" cfg:"redis_ca_path"`
	InsecureSkipTLSVerify  bool     `flag:"redis-insecure-skip-tls-verify" cfg:"redis_insecure_skip_tls_verify"`
	IdleTimeout            int      `flag:"redis-connection-idle-timeout" cfg:"redis_connection_idle_timeout"`
}

func sessionOptionsDefaults() SessionOptions {
	return SessionOptions{
		Type: CookieSessionStoreType,
		Cookie: CookieStoreOptions{
			Minimal: false,
		},
		ClientFingerprint: ClientFingerprintOptions{
			Enabled: false,
			Sources: []string{ClientFingerprintSourceUserAgent},
			Mode:    ClientFingerprintModeEnforce,
		},
	}
}
