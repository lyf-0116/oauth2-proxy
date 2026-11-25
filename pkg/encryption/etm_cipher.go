package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
)

type encryptThenMACCipher struct {
	block  cipher.Block
	secret []byte
}

// NewEncryptThenMACCipher returns AES-CFB with an HMAC-SHA256 authentication
// tag appended to the IV and ciphertext. The MAC is verified before decryption.
func NewEncryptThenMACCipher(secret []byte) (Cipher, error) {
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}

	return &encryptThenMACCipher{
		block:  block,
		secret: secret,
	}, nil
}

// NewAuthenticatedCFBCipher is an alias for NewEncryptThenMACCipher.
func NewAuthenticatedCFBCipher(secret []byte) (Cipher, error) {
	return NewEncryptThenMACCipher(secret)
}

// NewHMACCFBCipher is an alias for NewEncryptThenMACCipher.
func NewHMACCFBCipher(secret []byte) (Cipher, error) {
	return NewEncryptThenMACCipher(secret)
}

// Encrypt authenticates the IV and CFB ciphertext using encrypt-then-MAC.
func (c *encryptThenMACCipher) Encrypt(value []byte) ([]byte, error) {
	payloadLength := aes.BlockSize + len(value)
	ciphertext := make([]byte, payloadLength+sha256.Size)

	iv := ciphertext[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("failed to create initialization vector: %w", err)
	}

	stream := cipher.NewCFBEncrypter(c.block, iv) //nolint:staticcheck
	stream.XORKeyStream(ciphertext[aes.BlockSize:payloadLength], value)

	mac := hmac.New(sha256.New, c.secret)
	_, _ = mac.Write(ciphertext[:payloadLength])
	copy(ciphertext[payloadLength:], mac.Sum(nil))

	return ciphertext, nil
}

// Decrypt verifies the authentication tag before decrypting the CFB payload.
func (c *encryptThenMACCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < aes.BlockSize+sha256.Size {
		return nil, fmt.Errorf(
			"encrypted value should be at least %d bytes, but is only %d bytes",
			aes.BlockSize+sha256.Size,
			len(ciphertext),
		)
	}

	payloadLength := len(ciphertext) - sha256.Size
	payload := ciphertext[:payloadLength]
	expectedMAC := ciphertext[payloadLength:]

	mac := hmac.New(sha256.New, c.secret)
	_, _ = mac.Write(payload)
	actualMAC := mac.Sum(nil)

	if !hmac.Equal(expectedMAC, actualMAC) {
		return nil, fmt.Errorf("CFB ciphertext authentication failed")
	}

	iv := payload[:aes.BlockSize]
	encrypted := payload[aes.BlockSize:]
	plaintext := make([]byte, len(encrypted))
	stream := cipher.NewCFBDecrypter(c.block, iv) //nolint:staticcheck
	stream.XORKeyStream(plaintext, encrypted)

	return plaintext, nil
}
