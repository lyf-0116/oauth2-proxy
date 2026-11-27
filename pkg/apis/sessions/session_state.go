package sessions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/encryption"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/util"
	"github.com/pierrec/lz4/v4"
	"github.com/vmihailenco/msgpack/v5"
)

// SessionState is used to store information about the currently authenticated user session
type SessionState struct {
	CreatedAt *time.Time `msgpack:"ca,omitempty"`
	ExpiresOn *time.Time `msgpack:"eo,omitempty"`

	AccessToken  string `msgpack:"at,omitempty"`
	IDToken      string `msgpack:"it,omitempty"`
	RefreshToken string `msgpack:"rt,omitempty"`

	Nonce []byte `msgpack:"n,omitempty"`

	Email             string   `msgpack:"e,omitempty"`
	User              string   `msgpack:"u,omitempty"`
	Groups            []string `msgpack:"g,omitempty"`
	PreferredUsername string   `msgpack:"pu,omitempty"`

	// Subject is the stable identifier of the authenticated principal
	// (the OIDC `sub` claim). It is captured at login and used to verify
	// that a token refresh still represents the same principal.
	// Sessions created before this field existed deserialize with an empty
	// Subject, which is treated as "unknown" rather than a mismatch.
	Subject string `msgpack:"sub,omitempty"`

	// Additional claims
	AdditionalClaims map[string]interface{} `msgpack:"ac,omitempty"`

	// Internal helpers, not serialized
	Clock     func() time.Time `msgpack:"-"` // override for time.Now, for testing
	Lock      Lock             `msgpack:"-"`
	Refreshed bool             `msgpack:"-"` // indicates whether the session was refreshed
}

func (s *SessionState) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

func (s *SessionState) ObtainLock(ctx context.Context, expiration time.Duration) error {
	if s.Lock == nil {
		s.Lock = &NoOpLock{}
	}
	return s.Lock.Obtain(ctx, expiration)
}

func (s *SessionState) RefreshLock(ctx context.Context, expiration time.Duration) error {
	if s.Lock == nil {
		s.Lock = &NoOpLock{}
	}
	return s.Lock.Refresh(ctx, expiration)
}

func (s *SessionState) ReleaseLock(ctx context.Context) error {
	if s.Lock == nil {
		s.Lock = &NoOpLock{}
	}
	return s.Lock.Release(ctx)
}

func (s *SessionState) PeekLock(ctx context.Context) (bool, error) {
	if s.Lock == nil {
		s.Lock = &NoOpLock{}
	}
	return s.Lock.Peek(ctx)
}

// CreatedAtNow sets a SessionState's CreatedAt to now
func (s *SessionState) CreatedAtNow() {
	now := s.now()
	s.CreatedAt = &now
}

// SetExpiresOn sets an expiration
func (s *SessionState) SetExpiresOn(exp time.Time) {
	s.ExpiresOn = &exp
}

// ExpiresIn sets an expiration a certain duration from CreatedAt.
// CreatedAt will be set to time.Now if it is unset.
func (s *SessionState) ExpiresIn(d time.Duration) {
	if s.CreatedAt == nil {
		s.CreatedAtNow()
	}
	exp := s.CreatedAt.Add(d)
	s.ExpiresOn = &exp
}

// IsExpired checks whether the session has expired
func (s *SessionState) IsExpired() bool {
	if s.ExpiresOn != nil && !s.ExpiresOn.IsZero() && s.ExpiresOn.Before(s.now()) {
		return true
	}
	return false
}

// Age returns the age of a session
func (s *SessionState) Age() time.Duration {
	if s.CreatedAt != nil && !s.CreatedAt.IsZero() {
		return s.now().Truncate(time.Second).Sub(*s.CreatedAt)
	}
	return 0
}

// String constructs a summary of the session state
func (s *SessionState) String() string {
	o := fmt.Sprintf("Session{email:%s user:%s PreferredUsername:%s", s.Email, s.User, s.PreferredUsername)
	if s.Subject != "" {
		o += fmt.Sprintf(" subject:%s", s.Subject)
	}
	if s.AccessToken != "" {
		o += " token:true"
	}
	if s.IDToken != "" {
		o += " id_token:true"
	}
	if s.CreatedAt != nil && !s.CreatedAt.IsZero() {
		o += fmt.Sprintf(" created:%s", s.CreatedAt)
	}
	if s.ExpiresOn != nil && !s.ExpiresOn.IsZero() {
		o += fmt.Sprintf(" expires:%s", s.ExpiresOn)
	}
	if s.RefreshToken != "" {
		o += " refresh_token:true"
	} else {
		o += " refresh_token:false"
	}
	if len(s.Groups) > 0 {
		o += fmt.Sprintf(" groups:%v", s.Groups)
	}
	return o + "}"
}

func (s *SessionState) GetClaim(claim string) []string {
	if s == nil {
		return []string{}
	}
	switch claim {
	case "access_token":
		return []string{s.AccessToken}
	case "id_token":
		return []string{s.IDToken}
	case "created_at":
		return []string{s.CreatedAt.String()}
	case "expires_on":
		return []string{s.ExpiresOn.String()}
	case "refresh_token":
		return []string{s.RefreshToken}
	case "email":
		return []string{s.Email}
	case "user":
		return []string{s.User}
	case "groups":
		groups := make([]string, len(s.Groups))
		copy(groups, s.Groups)
		return groups
	case "preferred_username":
		return []string{s.PreferredUsername}
	case "sub", "subject":
		return []string{s.Subject}
	default:
		return s.getAdditionalClaim(claim)
	}
}

func (s *SessionState) getAdditionalClaim(claim string) []string {
	if value, ok := s.AdditionalClaims[claim]; ok {
		var result []string
		if err := util.CoerceClaim(value, &result); err == nil {
			return result
		}
	}
	return []string{}
}

// ErrSessionSubjectMismatch indicates that a refreshed session belongs to a
// different principal than the one the session was originally created for.
// The session must be cleared and the user forced to re-authenticate.
var ErrSessionSubjectMismatch = errors.New("session subject changed after refresh")

// ErrSessionGroupsDowngraded indicates that a refreshed session lost one or
// more of the groups granted to the original session. Losing authorization
// must not be silently accepted, so the user must re-authenticate.
var ErrSessionGroupsDowngraded = errors.New("session lost one or more groups after refresh")

// VerifyRefreshIdentity compares the identity of the current (refreshed)
// session against the state captured before the refresh.
//
// The principal identifier (Subject) is authoritative:
//   - If either side is empty (sessions persisted before Subject was stored,
//     or a provider that does not return one), the result is "unknown" and no
//     mismatch is raised, so existing cookies keep working after an upgrade.
//   - If both are set and differ, the refresh token was redeemed for a
//     different account and ErrSessionSubjectMismatch is returned.
//
// When the principal is the same (or unknown on either side), display claims
// are allowed to change: an email or preferred username rename is accepted and
// the refreshed values are already held by s. A loss of any group previously
// held is treated as an authorization downgrade and returns
// ErrSessionGroupsDowngraded.
func (s *SessionState) VerifyRefreshIdentity(previous *SessionState) error {
	if previous == nil {
		return nil
	}

	if s.Subject != "" && previous.Subject != "" && s.Subject != previous.Subject {
		return fmt.Errorf("%w: previous subject %q, refreshed subject %q",
			ErrSessionSubjectMismatch, previous.Subject, s.Subject)
	}

	if lostGroups(previous.Groups, s.Groups) {
		return fmt.Errorf("%w: previous groups %v, refreshed groups %v",
			ErrSessionGroupsDowngraded, previous.Groups, s.Groups)
	}

	return nil
}

// lostGroups reports whether any group in previous is not present in current.
func lostGroups(previous, current []string) bool {
	if len(previous) == 0 {
		return false
	}

	currentGroups := make(map[string]struct{}, len(current))
	for _, group := range current {
		currentGroups[group] = struct{}{}
	}

	for _, group := range previous {
		if _, ok := currentGroups[group]; !ok {
			return true
		}
	}
	return false
}

// CheckNonce compares the Nonce against a potential hash of it
func (s *SessionState) CheckNonce(hashed string) bool {
	return encryption.CheckNonce(s.Nonce, hashed)
}

// EncodeSessionState returns an encrypted, lz4 compressed, MessagePack encoded session
func (s *SessionState) EncodeSessionState(c encryption.Cipher, compress bool) ([]byte, error) {
	packed, err := msgpack.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("error marshalling session state to msgpack: %w", err)
	}

	if !compress {
		return c.Encrypt(packed)
	}

	compressed, err := lz4Compress(packed)
	if err != nil {
		return nil, err
	}
	return c.Encrypt(compressed)
}

// DecodeSessionState decodes a LZ4 compressed MessagePack into a Session State
func DecodeSessionState(data []byte, c encryption.Cipher, compressed bool) (*SessionState, error) {
	decrypted, err := c.Decrypt(data)
	if err != nil {
		return nil, fmt.Errorf("error decrypting the session state: %w", err)
	}

	packed := decrypted
	if compressed {
		packed, err = lz4Decompress(decrypted)
		if err != nil {
			return nil, err
		}
	}

	var ss SessionState
	err = msgpack.Unmarshal(packed, &ss)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling data to session state: %w", err)
	}

	return &ss, nil
}

// lz4Compress compresses with LZ4
//
// The Compress:Decompress ratio is 1:Many. LZ4 gives fastest decompress speeds
// at the expense of greater compression compared to other compression
// algorithms.
func lz4Compress(payload []byte) ([]byte, error) {
	buf := new(bytes.Buffer)
	zw := lz4.NewWriter(nil)
	zw.Apply(
		lz4.BlockSizeOption(lz4.BlockSize(65536)),
		lz4.CompressionLevelOption(lz4.Fast),
	)
	zw.Reset(buf)

	reader := bytes.NewReader(payload)
	_, err := io.Copy(zw, reader)
	if err != nil {
		return nil, fmt.Errorf("error copying lz4 stream to buffer: %w", err)
	}
	err = zw.Close()
	if err != nil {
		return nil, fmt.Errorf("error closing lz4 writer: %w", err)
	}

	compressed, err := io.ReadAll(buf)
	if err != nil {
		return nil, fmt.Errorf("error reading lz4 buffer: %w", err)
	}

	return compressed, nil
}

// lz4Decompress decompresses with LZ4
func lz4Decompress(compressed []byte) ([]byte, error) {
	reader := bytes.NewReader(compressed)
	buf := new(bytes.Buffer)
	zr := lz4.NewReader(nil)
	zr.Reset(reader)
	_, err := io.Copy(buf, zr)
	if err != nil {
		return nil, fmt.Errorf("error copying lz4 stream to buffer: %w", err)
	}

	payload, err := io.ReadAll(buf)
	if err != nil {
		return nil, fmt.Errorf("error reading lz4 buffer: %w", err)
	}

	return payload, nil
}
