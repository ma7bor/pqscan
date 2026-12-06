package keys

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

func Keys() {
	rsa.GenerateKey(rand.Reader, 2048)
	ecdh.X25519().GenerateKey(rand.Reader)
	mlkem.GenerateKey768()
}
