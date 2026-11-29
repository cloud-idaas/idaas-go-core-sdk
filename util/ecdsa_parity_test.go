package util

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/golang-jwt/jwt/v4"
)

func TestECDSACurveAlgorithmParity(t *testing.T) {
	for _, tt := range []struct {
		curve elliptic.Curve
		alg   string
	}{{elliptic.P256(), "ES256"}, {elliptic.P384(), "ES384"}, {elliptic.P521(), "ES512"}} {
		t.Run(tt.alg, func(t *testing.T) {
			key, e := ecdsa.GenerateKey(tt.curve, rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			raw, e := SignJwtECDSA(BuildJwtClaims("client", "client", "aud", DefaultClientAssertionTTL), key)
			if e != nil {
				t.Fatal(e)
			}
			parsed, e := jwt.Parse(raw, func(token *jwt.Token) (interface{}, error) {
				if token.Method.Alg() != tt.alg {
					t.Errorf("alg=%s", token.Method.Alg())
				}
				return &key.PublicKey, nil
			}, jwt.WithValidMethods([]string{tt.alg}))
			if e != nil || !parsed.Valid {
				t.Fatal(e)
			}
		})
	}
	key, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, e := SignJwtECDSA(jwt.MapClaims{}, key); e == nil {
		t.Fatal("P224 accepted")
	}
	if _, e := SignJwtECDSA(jwt.MapClaims{}, nil); e == nil {
		t.Fatal("nil key accepted")
	}
}
