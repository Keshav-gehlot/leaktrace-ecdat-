package sign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/rand"
)

// Previously ecdsa.GenerateKey(...) was used here.
func New() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func Sum(b []byte) [32]byte { return sha256.Sum256(b) }
