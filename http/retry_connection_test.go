package http

import (
	"bufio"
	"context"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
)

func TestRetryBeforeWriteReceivesNewConnectionBudget(t *testing.T) {
	c := NewDefaultHttpClient(500, 100)
	defer c.CloseIdleConnections()
	var firstPeer net.Conn
	var dials int32
	var mu sync.Mutex
	var events []string
	log := func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }
	tr := &stdhttp.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		n := atomic.AddInt32(&dials, 1)
		log("dial start")
		if n > 1 {
			select {
			case <-time.After(250 * time.Millisecond):
			case <-ctx.Done():
				log("retry dial canceled")
				return nil, ctx.Err()
			}
		}
		a, b := net.Pipe()
		if n == 1 {
			firstPeer = b
		}
		go func() {
			defer b.Close()
			rd := bufio.NewReader(b)
			for {
				req, e := stdhttp.ReadRequest(rd)
				if e != nil {
					return
				}
				io.Copy(io.Discard, req.Body)
				req.Body.Close()
				if _, e = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); e != nil {
					return
				}
			}
		}()
		return a, nil
	}}
	c.client.Transport = tr
	if _, e := c.Get("http://fixture", nil); e != nil {
		t.Fatal(e)
	}
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GetConn: func(string) { log("GetConn") }, GotConn: func(info httptrace.GotConnInfo) {
		log("GotConn")
		if info.Reused {
			firstPeer.Close()
			time.Sleep(20 * time.Millisecond)
		}
	}, WroteRequest: func(httptrace.WroteRequestInfo) { log("WroteRequest") }})
	_, e := c.ExecuteContext(ctx, &domain.HttpRequest{Method: "GET", URL: "http://fixture"})
	mu.Lock()
	var phases []string
	for _, event := range events {
		if event == "GetConn" || event == "GotConn" || event == "WroteRequest" {
			phases = append(phases, event)
		}
	}
	mu.Unlock()
	if e != nil {
		t.Fatal("eligible Transport reconnect prematurely failed", e)
	}
	if atomic.LoadInt32(&dials) != 2 {
		t.Fatalf("expected a reconnect, got %d dials", dials)
	}
	want := []string{"GetConn", "GotConn", "GetConn", "GotConn", "WroteRequest"}
	if len(phases) != len(want) {
		t.Fatalf("unexpected retry phases: %v", phases)
	}
	for i := range want {
		if phases[i] != want[i] {
			t.Fatalf("unexpected retry phases: %v", phases)
		}
	}
}

func TestRetryIgnoresWriteCompletionBeforeNewConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := newRequestPhases(cancel, 20*time.Millisecond, 200*time.Millisecond)
	defer p.close()
	p.advance(1, 200*time.Millisecond)
	p.beginConnect()
	p.advance(2, 200*time.Millisecond)
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("connection deadline not enforced")
	}
	if p.timeoutCode() != constants.ConnectTimeOut {
		t.Fatalf("late write callback changed connection deadline: %s", p.timeoutCode())
	}
}
