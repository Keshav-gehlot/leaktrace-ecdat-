package forms

func run() {
	rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, nil)
	k, err := x509.ParsePKCS1PrivateKey(der)
	ecdh.P256().GenerateKey(rand.Reader)
	// rsa.SignPKCS1v15(rand.Reader, key, h, digest)
}
