package encryption

import (
	"errors"
	"fmt"
)

type dualCipher struct {
	primary           Cipher
	decryptionCiphers []Cipher
}

// NewDualCipher creates a Cipher that encrypts with primary and decrypts using
// primary followed by any legacy ciphers. This supports rotating to an
// authenticated cipher without invalidating existing cookies during migration.
func NewDualCipher(primary Cipher, legacy ...Cipher) Cipher {
	ciphers := make([]Cipher, 0, len(legacy)+1)
	ciphers = append(ciphers, primary)
	ciphers = append(ciphers, legacy...)

	return &dualCipher{
		primary:           primary,
		decryptionCiphers: ciphers,
	}
}

// Encrypt writes values with the primary cipher.
func (c *dualCipher) Encrypt(value []byte) ([]byte, error) {
	return c.primary.Encrypt(value)
}

// Decrypt tries each supported cipher until one succeeds.
func (c *dualCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	errs := make([]error, 0, len(c.decryptionCiphers))
	for _, candidate := range c.decryptionCiphers {
		plaintext, err := candidate.Decrypt(ciphertext)
		if err == nil {
			return plaintext, nil
		}
		errs = append(errs, err)
	}

	return nil, fmt.Errorf("failed to decrypt value with any supported cipher: %w", errors.Join(errs...))
}

// NewGCMCFBCipher encrypts with AES-GCM and decrypts both AES-GCM and legacy
// AES-CFB values.
func NewGCMCFBCipher(secret []byte) (Cipher, error) {
	gcmCipher, err := NewGCMCipher(secret)
	if err != nil {
		return nil, err
	}

	cfbCipher, err := NewCFBCipher(secret)
	if err != nil {
		return nil, err
	}

	return NewDualCipher(gcmCipher, cfbCipher), nil
}

// NewCookieCipher returns the compatibility cipher used for cookie payloads.
// New cookies use AES-GCM; existing AES-CFB cookies remain readable.
func NewCookieCipher(secret []byte) (Cipher, error) {
	return NewGCMCFBCipher(secret)
}
