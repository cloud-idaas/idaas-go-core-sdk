package tokenrefresh

import (
	"sync"
	"sync/atomic"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
)

// Authority links providers which restored the same persisted human login.
// The registry holds only login identifiers and revocation counters, never tokens.
type Authority struct {
	key    string
	login  *login
	closed bool
}

type login struct {
	users    int
	retired  uint32
	versions sync.Map // target -> *uint64
}

type target struct {
	client, scope string
	scoped        bool
}

var sessions = struct {
	sync.Mutex
	live map[string]*login
}{live: make(map[string]*login)}

// Bind joins an existing login or starts a fresh one after device authorization.
func (a *Authority) Bind(key string) {
	sessions.Lock()
	defer sessions.Unlock()
	if a.closed || key == "" || a.key == key {
		return
	}
	a.releaseLocked()
	state := sessions.live[key]
	if state == nil {
		state = &login{}
		sessions.live[key] = state
	}
	state.users++
	a.key, a.login = key, state
}

func (a *Authority) releaseLocked() {
	if a.key != "" {
		a.login.users--
		if a.login.users == 0 {
			delete(sessions.live, a.key)
		}
		a.key = ""
	}
}

func (a *Authority) Close() {
	sessions.Lock()
	defer sessions.Unlock()
	a.closed = true
	a.releaseLocked()
}

func (a *Authority) current() *login {
	sessions.Lock()
	defer sessions.Unlock()
	if a.login == nil {
		a.login = &login{}
	}
	return a.login
}

func (a *Authority) RevokeLogin()  { atomic.StoreUint32(&a.current().retired, 1) }
func (a *Authority) Retired() bool { return atomic.LoadUint32(&a.current().retired) != 0 }

// Grant snapshots both generations before the target exchange. Revocation
// suppresses late responses as well as stale fallback in other providers.
type Grant struct {
	*credential.IDaaSTokenResponse
	login                    *login
	application, scope       *uint64
	appVersion, scopeVersion uint64
}

func (a *Authority) Begin(clientID, scope string) *Grant {
	state := a.current()
	app, _ := state.versions.LoadOrStore(target{client: clientID}, new(uint64))
	scoped, _ := state.versions.LoadOrStore(target{client: clientID, scope: scope, scoped: true}, new(uint64))
	g := &Grant{login: state, application: app.(*uint64), scope: scoped.(*uint64)}
	g.appVersion = atomic.LoadUint64(g.application)
	g.scopeVersion = atomic.LoadUint64(g.scope)
	return g
}

func (g *Grant) RevokeApplication() {
	atomic.CompareAndSwapUint64(g.application, g.appVersion, g.appVersion+1)
}
func (g *Grant) RevokeScope() { atomic.CompareAndSwapUint64(g.scope, g.scopeVersion, g.scopeVersion+1) }

// Personal binds a candidate to the exact login that issued it. Publish runs
// only when the supplier commits the candidate under its lock.
type Personal struct {
	credential.IDaaSTokenResponse
	authority *Authority
	login     *login
	Retained  bool
	Publish   func()
}

func (a *Authority) Personal(token credential.IDaaSTokenResponse, retained bool, publish func()) Personal {
	return Personal{IDaaSTokenResponse: token, authority: a, login: a.current(), Retained: retained, Publish: publish}
}

// BeginExchange binds the selected assertion and target to the same login.
// Normal token rotation leaves that identity intact. Reauthentication does not.
func (p Personal) BeginExchange(clientID, scope string) *Grant {
	g := p.authority.Begin(clientID, scope)
	if g.login != p.login || Revoked(g) {
		return nil
	}
	return g
}

func Revoked(value any) bool {
	if p, ok := value.(Personal); ok {
		return p.login == nil || atomic.LoadUint32(&p.login.retired) != 0 || p.authority.current() != p.login
	}
	g, ok := value.(*Grant)
	return ok && (atomic.LoadUint32(&g.login.retired) != 0 || atomic.LoadUint64(g.application) != g.appVersion || atomic.LoadUint64(g.scope) != g.scopeVersion)
}
