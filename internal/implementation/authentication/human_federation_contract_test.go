package authentication

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type deviceDeadlineTransport struct {
	mockAuthHttpClient
	send func(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error)
}

func (transport *deviceDeadlineTransport) ExecuteContext(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, error) {
	return transport.send(ctx, request)
}

func TestDeviceFlowCancelsAPollAtDeviceDeadline(t *testing.T) {
	const device = `{"device_code":"synthetic","user_code":"TEST","verification_uri":"https://login.invalid/verify","expires_in":2,"interval":1}`
	polls := 0
	transport := &deviceDeadlineTransport{send: func(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, error) {
		if request.URL == "https://device.example.com" {
			return &domain.HttpResponse{StatusCode: 200, Body: []byte(device)}, nil
		}
		polls++
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 2*time.Second {
			t.Fatal("poll did not inherit the device deadline")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	p := NewHumanFederatedOidcTokenProvider("instance", "client", "https://token.example.com",
		"https://device.example.com", enums.StaleValueBehaviorRefresh, DefaultScope, transport).
		WithUserCodeHandler(func(string, string) {})
	value, err := p.getTokenWithDeviceAuthorization(context.Background())
	if value != nil || polls != 1 || !sdkerrors.HasCode(err, constants.DeviceCodeTimeout) {
		t.Fatalf("poll did not end with device timeout: polls=%d, err=%v", polls, err)
	}
}

func TestHumanSessionOidcContextAndCloseCannotRevive(t *testing.T) {
	p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		t.Fatal("valid cache should not make an HTTP request")
		return nil, nil
	}})
	writeBoundaryCacheFile(t, p, "synthetic-human", "synthetic-refresh", 3600, time.Now())
	defer p.Close()
	value, err := p.GetOidcToken()
	if err != nil || value != "synthetic-human" {
		t.Fatalf("cached OIDC token unavailable: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := p.GetOidcTokenWithContext(ctx); value != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read returned a token: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if value, err := p.GetOidcToken(); value != "" || err == nil {
		t.Fatal("close revived a retired human session")
	}
	empty := newBoundaryHumanProvider(t, &mockAuthHttpClient{})
	if err := empty.Close(); err != nil {
		t.Fatal(err)
	}
	if value, err := empty.GetOidcToken(); value != "" || err == nil {
		t.Fatal("unused closed session started authentication")
	}
}

func TestHumanDeviceValidationRejectsUnsafePromptBeforeCallback(t *testing.T) {
	for _, change := range []map[string]interface{}{
		{"device_code": ""}, {"device_code": "bad\ncode"}, {"user_code": "bad\ncode"},
		{"verification_uri": "http://login.invalid"}, {"verification_uri": "https://user:password@login.invalid"},
		{"verification_uri": "", "user_code": ""}, {"expires_at": time.Now().Add(-time.Minute).Unix()},
	} {
		body := map[string]interface{}{"device_code": "synthetic", "user_code": "TEST", "verification_uri": "https://login.invalid/verify", "expires_in": 180, "interval": 5}
		for key, value := range change {
			body[key] = value
		}
		encoded, _ := json.Marshal(body)
		calls := 0
		p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
			calls++
			return &domain.HttpResponse{StatusCode: 200, Body: encoded}, nil
		}})
		p.WithUserCodeHandler(func(string, string) { t.Fatal("unsafe device prompt was displayed") })
		value, err := p.getTokenWithDeviceAuthorization(context.Background())
		if value != nil || err == nil || calls != 1 {
			t.Fatal("unsafe device response triggered polling")
		}
	}
}
