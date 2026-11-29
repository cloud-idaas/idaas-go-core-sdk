package authentication

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/golang-jwt/jwt/v4"
)

type pcaWire struct {
	t   *testing.T
	key *ecdsa.PrivateKey
	alg string
}

func (c *pcaWire) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *pcaWire) ExecuteContext(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	f, e := url.ParseQuery(r.Body.(string))
	if e != nil {
		c.t.Fatal(e)
	}
	if f.Get("client_x509") != "leaf PEM\n" || f.Get("client_x509_chain") != "intermediate PEM\nroot PEM\n" || f.Get("application_federated_credential_name") != "federation" {
		c.t.Fatal("certificate material changed", f)
	}
	token, e := jwt.Parse(f.Get("client_assertion"), func(token *jwt.Token) (interface{}, error) {
		if token.Method.Alg() != c.alg {
			c.t.Error(token.Method.Alg())
		}
		return &c.key.PublicKey, nil
	}, jwt.WithValidMethods([]string{c.alg}))
	if e != nil || !token.Valid {
		c.t.Fatal(e)
	}
	claims := token.Claims.(jwt.MapClaims)
	if claims["iss"] != "client" || claims["sub"] != "client" || claims["aud"] != "https://token" || claims["jti"] == "" {
		c.t.Fatal(claims)
	}
	return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"token","token_type":"Bearer","expires_in":60}`)}, nil
}
func (c *pcaWire) Get(string, map[string]string) (*domain.HttpResponse, error) { panic("unexpected") }
func (c *pcaWire) Post(string, map[string]string, interface{}) (*domain.HttpResponse, error) {
	panic("unexpected")
}
func TestPCACurvesPreserveCertificates(t *testing.T) {
	for _, tt := range []struct {
		curve elliptic.Curve
		alg   string
	}{{elliptic.P256(), "ES256"}, {elliptic.P384(), "ES384"}, {elliptic.P521(), "ES512"}} {
		t.Run(tt.alg, func(t *testing.T) {
			key, _ := ecdsa.GenerateKey(tt.curve, rand.Reader)
			p := NewStaticX509AssertionProvider("client", key, "leaf PEM\n", "intermediate PEM\nroot PEM\n", "federation", "https://token", "a|read", &pcaWire{t: t, key: key, alg: tt.alg})
			if _, e := p.GetCredential(); e != nil {
				t.Fatal(e)
			}
		})
	}
}
