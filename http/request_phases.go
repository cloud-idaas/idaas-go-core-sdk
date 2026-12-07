package http

import (
	"context"
	"sync"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
)

// Request-local timers work for multiplexed HTTP/2 without connection deadlines.
type requestPhases struct {
	mu        sync.Mutex
	timer     *time.Timer
	cancel    context.CancelFunc
	connect   time.Duration
	phase     int
	epoch     uint64
	closed    bool
	timedOut  string
	tlsStarts int
	gotConn   bool
}

func newRequestPhases(cancel context.CancelFunc, connect, read time.Duration) *requestPhases {
	p := &requestPhases{cancel: cancel, connect: connect, phase: -1}
	p.beginConnect()
	return p
}
func (p *requestPhases) beginConnect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	// Each connection attempt gets its own budget, including a retry before
	// WroteRequest. The outer request deadline still bounds all attempts.
	p.phase = 0
	p.tlsStarts = 0
	p.gotConn = false
	p.arm(p.connect)
}
func (p *requestPhases) markTLSStart() {
	p.mu.Lock()
	p.tlsStarts++
	p.mu.Unlock()
}
func (p *requestPhases) markGotConn() {
	p.mu.Lock()
	p.gotConn = true
	p.mu.Unlock()
}
func (p *requestPhases) tlsHandshakesStarted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tlsStarts
}
func (p *requestPhases) hasGotConn() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gotConn
}
func (p *requestPhases) advance(phase int, duration time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || phase != p.phase+1 {
		return
	}
	p.phase = phase
	p.arm(duration)
}
func (p *requestPhases) arm(duration time.Duration) {
	if p.timer != nil {
		p.timer.Stop()
	}
	p.epoch++
	epoch := p.epoch
	p.timer = time.AfterFunc(duration, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.closed || p.epoch != epoch {
			return
		}
		p.closed = true
		p.timedOut = constants.ReadTimeOut
		if p.phase == 0 {
			p.timedOut = constants.ConnectTimeOut
		}
		p.cancel()
	})
}
func (p *requestPhases) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.epoch++
	if p.timer != nil {
		p.timer.Stop()
	}
}
func (p *requestPhases) timeoutCode() string { p.mu.Lock(); defer p.mu.Unlock(); return p.timedOut }
