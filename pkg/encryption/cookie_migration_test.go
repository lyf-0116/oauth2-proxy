package encryption

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCookieMigrationCipherWritesGCMAndReadsLegacyCFB(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	migrationCipher, err := NewCookieCipher(secret)
	require.NoError(t, err)
	legacyCipher, err := NewCFBCipher(secret)
	require.NoError(t, err)
	gcmCipher, err := NewGCMCipher(secret)
	require.NoError(t, err)

	plaintext := []byte("account=alice|groups=admins|expires=1893456000")

	legacyCiphertext, err := legacyCipher.Encrypt(plaintext)
	require.NoError(t, err)
	decrypted, err := migrationCipher.Decrypt(legacyCiphertext)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)

	newCiphertext, err := migrationCipher.Encrypt(plaintext)
	require.NoError(t, err)
	decrypted, err = gcmCipher.Decrypt(newCiphertext)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestEncryptThenMACCipherRejectsEverySingleByteMutation(t *testing.T) {
	cipher, err := NewEncryptThenMACCipher([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)

	encrypted, err := cipher.Encrypt([]byte("account=alice|groups=users"))
	require.NoError(t, err)

	for offset := range encrypted {
		tampered := append([]byte(nil), encrypted...)
		tampered[offset] ^= 0x01

		_, err := cipher.Decrypt(tampered)
		assert.Errorf(t, err, "expected mutation at offset %d to be rejected", offset)
	}
}
