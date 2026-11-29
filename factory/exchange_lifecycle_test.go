package factory

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// Registration is held until every concurrent candidate owns a child context.
// This exercises the public AfterFunc context optimization where supported.
type registrationContext struct {
	context.Context
	done    chan struct{}
	gate    chan struct{}
	want    int32
	entered int32
	active  int32
}

func (p *registrationContext) Done() <-chan struct{} { return p.done }
func (p *registrationContext) AfterFunc(func()) func() bool {
	atomic.AddInt32(&p.active, 1)
	if atomic.AddInt32(&p.entered, 1) == p.want {
		close(p.gate)
	}
	<-p.gate
	var stopped int32
	return func() bool {
		if !atomic.CompareAndSwapInt32(&stopped, 0, 1) {
			return false
		}
		atomic.AddInt32(&p.active, -1)
		return true
	}
}
func newRegistrationContext(n int32) *registrationContext {
	return &registrationContext{Context: context.Background(), done: make(chan struct{}), gate: make(chan struct{}), want: n}
}
func TestConcurrentExchangeCandidatesReleaseUnusedLifecycles(t *testing.T) {
	probe := newRegistrationContext(1)
	_, cancel := context.WithCancel(probe)
	cancel()
	if atomic.LoadInt32(&probe.entered) == 0 {
		t.Skip("context implementation does not use the AfterFunc registration optimization")
	}
	parent := newRegistrationContext(16)
	f := &IDaaSCredentialProviderFactory{initialized: true, baseCtx: parent,
		config:            &config.IDaaSClientConfig{Scope: "openid", AuthnConfiguration: &config.IdentityAuthenticationConfiguration{IdentityType: enums.AuthenticationIdentityClient, AuthnMethod: enums.TokenAuthnMethodClientSecretBasic}},
		exchangeProviders: make(map[string]provider.IDaaSTokenExchangeCredentialProvider)}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.GetIDaaSTokenExchangeCredentialProviderByScope("openid"); err != nil {
				t.Error(err)
			}
		}()
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent candidate creation did not complete")
	}
	if n := atomic.LoadInt32(&parent.active); n != 1 {
		t.Errorf("active lifecycle registrations=%d, want 1", n)
	}
	if len(f.exchangeProviders) != 1 {
		t.Errorf("stored providers=%d, want 1", len(f.exchangeProviders))
	}
	for _, p := range f.exchangeProviders {
		closeProviderIfCloser(p)
	}
	if n := atomic.LoadInt32(&parent.active); n != 0 {
		t.Errorf("registrations after close=%d, want 0", n)
	}
}
