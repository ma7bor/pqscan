package gateway

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

// Hybrid key agreement: X25519 today, ML-KEM-768 for the quantum future.
func NewKeys() (*ecdh.PrivateKey, *mlkem.DecapsulationKey768, error) {
	classical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pq, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return classical, pq, nil
}
