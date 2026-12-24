package library

import (
	"crypto/dsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
)

func use(key []byte) {
	_ = hmac.New(sha256.New, key)
	_, _ = hkdf.Expand(sha512.New384, key, "info", 32)
	_, _ = mlkem.GenerateKey768()
	_, _ = mlkem.NewDecapsulationKey1024(key)
	_ = dsa.GenerateParameters(nil, nil, dsa.L2048N256)
	_ = sha256.NewSomething
}
