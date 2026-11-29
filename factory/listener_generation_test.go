package factory

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

type generationListener struct {
	entered chan struct{}
	release chan struct{}
	events  chan string
	once    sync.Once
	calls   int32
}

type panicRecordingLogger struct {
	recordingLogger
	lines chan string
}

func (l *panicRecordingLogger) Warn(_ context.Context, message string, kv ...interface{}) {
	l.lines <- message + fmt.Sprint(kv...)
}

func TestListenerPanicDoesNotLogPanicPayload(t *testing.T) {
	const secret = "opaque-listener-secret"
	previous := logger.Default()
	log := &panicRecordingLogger{lines: make(chan string, 1)}
	logger.SetDefault(log)
	t.Cleanup(func() { logger.SetDefault(previous) })
	f := &IDaaSCredentialProviderFactory{}
	f.AddTokenListener(&generationListener{})
	f.forEachListener(func(TokenListener) { panic(secret) }, "test-panic")
	select {
	case line := <-log.lines:
		if strings.Contains(line, secret) {
			t.Fatal("listener panic payload leaked into automatic logs")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener panic was not recovered and reported")
	}
}

func (l *generationListener) OnTokenRefreshed(_ time.Time, scope string) {
	atomic.AddInt32(&l.calls, 1)
	if l.release != nil {
		l.once.Do(func() { close(l.entered); <-l.release })
	}
	if l.events != nil {
		l.events <- scope
	}
}
func (*generationListener) OnTokenRefreshFailed(error, bool)     {}
func (*generationListener) OnDegradationEntered(int)             {}
func (*generationListener) OnDegradationExited(enums.TokenState) {}

func TestResetDropsQueuedEventsFromPreviousLifecycle(t *testing.T) {
	f := &IDaaSCredentialProviderFactory{}
	old := &generationListener{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(old.release) }) }
	t.Cleanup(unblock)
	f.AddTokenListener(old)
	f.notifyTokenRefreshed(time.Now(), "old-running")
	select {
	case <-old.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not start")
	}
	f.notifyTokenRefreshed(time.Now(), "old-queued")
	f.Reset()
	fresh := &generationListener{events: make(chan string, 4)}
	f.AddTokenListener(fresh)
	f.notifyTokenRefreshed(time.Now(), "new")
	unblock()
	select {
	case scope := <-fresh.events:
		if scope != "new" {
			t.Fatalf("new lifecycle received %q", scope)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new lifecycle event was not delivered")
	}
	if atomic.LoadInt32(&old.calls) != 1 {
		t.Fatal("queued old-lifecycle callback was not discarded")
	}
}
