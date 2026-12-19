package authentication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/deviceprompt"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/tokenrefresh"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
	"github.com/google/uuid"
)

const (
	// MaxWaitIntervalSeconds Device Code 最大等待时间（秒）
	MaxWaitIntervalSeconds = 180
	// DefaultScope 默认 scope
	DefaultScope = "openid offline_access"
	// DefaultPollInterval 默认轮询间隔（秒）
	DefaultPollInterval = 5
	// MaxPollInterval is retained for source compatibility. Polling now respects
	// the server interval and slow_down, bounded by the total device deadline.
	MaxPollInterval = 30
)

// HumanFederatedOidcTokenProvider 人类联邦 OIDC Token 提供者 ( HUMAN)
// 支持 Device Code 流程和本地缓存复用
type HumanFederatedOidcTokenProvider struct {
	Authority                   tokenrefresh.Authority
	revoked                     bool // guarded by tokenMu, includes an in-progress reauthentication
	instanceId                  string
	clientId                    string
	scope                       string
	tokenEndpoint               string
	deviceAuthorizationEndpoint string
	localHumanCachePath         string
	legacyHumanCachePath        string
	httpClient                  http.HttpClient
	oauth2Util                  *oauth2.OAuth2TokenUtil
	// staleBehavior 控制缓存进入 stale 窗口后的行为,由 factory 从配置注入,
	// 空值时 getSupplier 回退 REFRESH,与 beta 阶段硬编码默认一致。
	staleBehavior enums.StaleValueBehavior
	failureMode   enums.FailureMode

	// supplier 负责缓存与刷新时机：token 有效期内直接返回缓存，过 PrefetchTime 异步刷新，
	// 进入 stale 后同步刷新，并发调用通过 singleflight 只触发一次 refresh。
	// 延迟创建，结构体字面量构造的 provider 也能使用。
	// 用 RWMutex 守护 supplier 字段的读写，替代原 sync.Once + bare read。
	// sync.Once.Do 的 happens-before 只对 Do 的调用方生效，Close 的 bare read
	// `if p.supplier != nil` 与 getSupplier 内的写存在 data race；RWMutex 让读路径
	// (热路径)走 RLock，写路径(初始化/Close)走 Lock，统一建立同步关系。
	supplierMu sync.RWMutex
	supplier   *cache.CachedResultSupplier[tokenrefresh.Personal]
	closed     bool
	cancel     context.CancelFunc

	// baseCtx 由 factory 注入,随 Reset 取消;在 getOrCreateSupplier
	// 构造 supplier 时经 WithBaseContext 注入,使 device flow 的后台刷新 worker
	// 能感知宿主关闭。nil(直接构造/测试)时 supplier 回退 Background 零回归。
	baseCtx context.Context

	// A nil handler selects interactive stdout when device authorization is required.
	userCodeHandler util.UserCodeHandler
	promptMu        sync.Mutex

	// lastToken 是最近一次获取到的 token，供下一次 refresh 取 refresh_token；
	// nil 表示首次启动（先尝试本地缓存，再走 device flow）。tokenMu 不跨网络调用持有。
	tokenMu   sync.Mutex
	lastToken *credential.IDaaSTokenResponse
	restored  *cache.RefreshResult[tokenrefresh.Personal] // initial disk snapshot, guarded by tokenMu
	sessionID string                                      // Private login lineage, accessed only by the serialized refresh operation.
}

// WithBaseContext 注入宿主生命周期 ctx。
// 必须在首次取凭证前(factory 构造后、GetCredential 前)调用。
//
// Experimental:beta 阶段接入;GA 前若 baseCtx 语义统一化会调整注入层。
func (p *HumanFederatedOidcTokenProvider) WithBaseContext(ctx context.Context) *HumanFederatedOidcTokenProvider {
	p.baseCtx = ctx
	return p
}

// WithFailureMode selects the validated token policy before first acquisition.
func (p *HumanFederatedOidcTokenProvider) WithFailureMode(mode enums.FailureMode) *HumanFederatedOidcTokenProvider {
	p.failureMode = mode
	return p
}

// WithUserCodeHandler sets the host UI for device authorization before first use.
func (p *HumanFederatedOidcTokenProvider) WithUserCodeHandler(h util.UserCodeHandler) *HumanFederatedOidcTokenProvider {
	if h == nil {
		return p
	}
	p.userCodeHandler = h
	return p
}

// sanitizeCacheSegment 把 instanceId/clientId 收敛为安全的缓存文件名片段。
//
// 这两个值来自配置;若含路径分隔符 "/" "\" 或为路径元分量 "." "..",直接拼进
// filepath.Join 会穿越 ~/.cloud_idaas/human-cache 目录(实测
// instanceId="../../../../tmp/pwn" 会落到 /tmp/pwn_client.json,可覆盖系统文件
// 或落到 world-writable 目录)。回退为输入的 sha256 前 16 字符(前缀 "id_"):
// 不含分隔符、不同非法输入互不覆盖、且不暴露原值。合法输入(无分隔符)原样返回,
// 兼容已落盘的缓存文件名。
//
// 构造函数另有 base-dir 包含校验作为纵深防御,即便本函数回归也不会逃出 baseDir。
func sanitizeCacheSegment(s string) string {
	if s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\") {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "id_" + hex.EncodeToString(sum[:])[:16]
}

// scopeHashSuffix 返回 scope 维度的缓存文件名后缀。
//
// DefaultScope(经 CanonicalizeScope 归一比较)返回空串,保持旧文件名向后兼容已落盘缓存;
// 其它 scope 返回 "_s" + canonical scope 的完整 sha256,使不同 scope 的磁盘令牌
// 物理隔离(不同 scope 的 token 权限/受众不同,复用会导致越权或鉴权失败)。
// 后缀只含 '_' 与十六进制字符,不含路径分隔符,无穿越风险;构造函数的 base-dir 包含
// 校验仍作为纵深防御。
func scopeHashSuffix(scope string) string {
	if util.CanonicalizeScope(scope) == util.CanonicalizeScope(DefaultScope) {
		return ""
	}
	sum := sha256.Sum256([]byte(util.CanonicalizeScope(scope)))
	return "_s" + hex.EncodeToString(sum[:])
}

// NewHumanFederatedOidcTokenProvider 创建 HumanFederatedOidcTokenProvider
//
// instanceId 用于隔离不同 IDaaS 实例的本地凭证缓存:同一 clientId 在不同实例下
// 拥有独立缓存文件,避免跨实例串用。空 instanceId 时回退到不带实例前缀的旧文件名
// (向后兼容已落盘的缓存)。
//
// scope 是 device-code 请求与磁盘缓存隔离维度。空 scope 回退 DefaultScope
// ("openid offline_access")。非默认 scope 的缓存文件名追加 scope 的完整摘要,
// 保证不同 scope 不复用同一份磁盘令牌(DefaultScope 保持旧文件名,向后兼容已落盘缓存)。
func NewHumanFederatedOidcTokenProvider(
	instanceId string,
	clientId string,
	tokenEndpoint string,
	deviceAuthorizationEndpoint string,
	staleBehavior enums.StaleValueBehavior,
	scope string,
	httpClient http.HttpClient,
) *HumanFederatedOidcTokenProvider {
	// 接受调用方传入的 scope,空值回退 DefaultScope:
	// device-code 请求与缓存 key 都按真实 scope 区分,避免 scope 与实际令牌不一致。
	effectiveScope := scope
	if effectiveScope == "" {
		effectiveScope = DefaultScope
	}

	provider := &HumanFederatedOidcTokenProvider{
		instanceId:                  instanceId,
		clientId:                    clientId,
		scope:                       effectiveScope,
		tokenEndpoint:               tokenEndpoint,
		deviceAuthorizationEndpoint: deviceAuthorizationEndpoint,
		httpClient:                  httpClient,
		oauth2Util:                  oauth2.NewOAuth2TokenUtil(httpClient),
		staleBehavior:               staleBehavior,
	}

	envPath := os.Getenv(constants.EnvHumanCredentialCachePathKey)
	if envPath != "" {
		provider.localHumanCachePath = envPath
	} else if homeDir, err := os.UserHomeDir(); err == nil && filepath.IsAbs(homeDir) {
		baseDir := filepath.Join(homeDir, ".cloud_idaas", "human-cache")
		provider.localHumanCachePath = filepath.Join(baseDir, provider.cacheFilename())
		// Previously bound sessions can be imported once when the new file is absent.
		scopeSuffix := scopeHashSuffix(effectiveScope)
		iSeg := sanitizeCacheSegment(instanceId)
		cSeg := sanitizeCacheSegment(clientId)
		fileName := cSeg + scopeSuffix + ".json"
		if instanceId != "" {
			// instanceId/clientId 经 sanitizeCacheSegment 后下划线原样保留,会出现
			// (instanceId="a_b", clientId="c") 与 (instanceId="a", clientId="b_c")
			// 生成同一文件名 a_b_c.json 的歧义,导致不同实例/client 复用对方缓存令牌(越权风险)。
			// 故任一段含下划线时改用长度前缀编码 (len_i_iSeg_len_c_cSeg) 消除歧义;
			// 无下划线时保持原格式,兼容已落盘缓存文件。
			if strings.Contains(iSeg, "_") || strings.Contains(cSeg, "_") {
				fileName = fmt.Sprintf("%d_%s_%d_%s%s.json", len(iSeg), iSeg, len(cSeg), cSeg, scopeSuffix)
			} else {
				fileName = iSeg + "_" + cSeg + scopeSuffix + ".json"
			}
		}
		provider.legacyHumanCachePath = filepath.Join(baseDir, fileName)
	}

	// 构造函数不再触发 IO/Device Code 流程。
	// 原 provider.getCredential() 会阻塞最长 180 秒等待用户扫码，导致：
	// 1) factory 单例 Init 时若网络异常或用户离开会 hang
	// 2) 返回值被丢弃，初始化失败无法察觉
	// 首次调用 GetCredential()/GetOidcToken() 时由 refresh 的首次启动分支触发。

	return provider
}

// GetOidcToken 获取 OIDC Token。内部委托给 GetCredentialWithContext,使用 context.Background()。
func (p *HumanFederatedOidcTokenProvider) GetOidcToken() (string, error) {
	return p.GetOidcTokenWithContext(context.Background())
}

// GetOidcTokenWithContext reads the shared human session while allowing this
// caller to stop waiting. The factory owns the session's lifecycle context.
func (p *HumanFederatedOidcTokenProvider) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	result, err := p.GetCredentialWithContext(ctx)
	if err != nil {
		return "", err
	}
	return result.GetAccessToken(), nil
}

// GetCredential 实现 IDaaSCredentialProvider 接口。内部委托给 GetCredentialWithContext。
func (p *HumanFederatedOidcTokenProvider) GetCredential() (credential.IDaaSCredential, error) {
	return p.GetCredentialWithContext(context.Background())
}

// GetCredentialWithContext 获取凭证；ctx 只约束本次调用的等待。
// 令牌请求和设备授权轮询使用 provider 的生命周期上下文及刷新预算；
// 单次调用取消不会中断已发起的共享刷新。
func (p *HumanFederatedOidcTokenProvider) GetCredentialWithContext(ctx context.Context) (credential.IDaaSCredential, error) {
	result, err := p.getCredential(ctx)
	if err != nil {
		return nil, err
	}
	if result.IsExpired() || tokenrefresh.Revoked(result.Value) {
		return nil, cache.ErrRefreshInvalidated
	}
	return result.Value.Clone(), nil
}

// GetAssertionForExchange captures a grant for the selected login rather than
// comparing a valid assertion with a subsequently rotated access token.
func (p *HumanFederatedOidcTokenProvider) GetAssertionForExchange(ctx context.Context, clientID, scope string) (string, *tokenrefresh.Grant, error) {
	result, err := p.getCredential(ctx)
	if err != nil {
		return "", nil, err
	}
	grant := result.Value.BeginExchange(clientID, scope)
	if grant == nil || result.IsExpired() {
		return "", nil, cache.ErrRefreshInvalidated
	}
	return result.Value.AccessToken, grant, nil
}

// getCredential 获取凭证，缓存与刷新时机交给 supplier。
func (p *HumanFederatedOidcTokenProvider) getCredential(ctx context.Context) (*cache.RefreshResult[tokenrefresh.Personal], error) {
	supplier := p.getSupplier()
	result, err := supplier.GetWithContext(ctx)
	if err != nil || !result.ShouldPrefetch() {
		return result, err
	}
	// A disk hit initially enters the supplier as a successful acquisition.
	// Evaluate that snapshot under the normal prefetch/stale policy before
	// delivering it, so the first renewal uses the same fallback and cooldown.
	p.tokenMu.Lock()
	restored := result == p.restored
	p.tokenMu.Unlock()
	if restored {
		return supplier.GetWithContext(ctx)
	}
	return result, nil
}

func (p *HumanFederatedOidcTokenProvider) getSupplier() *cache.CachedResultSupplier[tokenrefresh.Personal] {
	// double-checked locking。热路径先 RLock 快照，已初始化则直接返回，
	// 避免每次取凭证都串行化。仅首次（supplier==nil）回退到写锁内初始化。
	p.supplierMu.RLock()
	s := p.supplier
	p.supplierMu.RUnlock()
	if s != nil {
		return s
	}
	p.supplierMu.Lock()
	defer p.supplierMu.Unlock()
	if p.supplier == nil {
		behavior := p.staleBehavior
		if behavior == "" {
			behavior = enums.StaleValueBehaviorRefresh
		}
		p.supplier = cache.NewCachedResultSupplier(p.refresh, behavior)
		mode := p.failureMode
		if mode == "" {
			mode = enums.FailureModeLenient
			if behavior == enums.StaleValueBehaviorBlock {
				mode = enums.FailureModeStrict
			}
		}
		p.supplier.WithTokenPolicy(mode).WithSafeBackoffDiagnostics()
		// 设置 scope 使 RefreshEvent 能携带 scope 信息。
		p.supplier.WithScope(p.scope)
		// 注入 factory baseCtx:device flow 后台刷新 worker
		// 据此感知宿主关闭。nil(直接构造/测试)时 supplier 内部回退 Background。
		base := p.baseCtx
		if base == nil {
			base = context.Background()
		}
		ctx, cancel := context.WithCancel(base)
		p.cancel = cancel
		if p.closed {
			cancel()
		}
		p.supplier.WithBaseContext(ctx)
		// device flow 最长 180s(MaxWaitIntervalSeconds)等待用户扫码,
		// 默认 asyncRefreshTimeout=120s 会截断合法流程,设为 190s 覆盖完整等待窗口。
		p.supplier.WithAsyncRefreshTimeout(time.Duration(MaxWaitIntervalSeconds)*time.Second + 10*time.Second)
	}
	return p.supplier
}

// Close permanently retires this session without canceling its caller-owned context.
func (p *HumanFederatedOidcTokenProvider) Close() error {
	p.supplierMu.Lock()
	p.closed = true
	p.Authority.Close()
	supplier, cancel := p.supplier, p.cancel
	p.supplierMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if supplier != nil {
		return supplier.Close()
	}
	return nil
}

// refresh 是 supplier 的 refreshFunc (ctx 透传)：
// 首次启动时复用本地缓存，没有可用缓存再走 device flow；之后用上一次的 refresh_token 刷新。
func (p *HumanFederatedOidcTokenProvider) refresh(ctx context.Context) (*cache.RefreshResult[tokenrefresh.Personal], error) {
	p.tokenMu.Lock()
	last, revoked := p.lastToken, p.revoked || p.Authority.Retired()
	p.tokenMu.Unlock()

	var token *credential.IDaaSTokenResponse
	var restored, retained bool
	switch {
	case revoked:
		var err error
		token, err = p.getTokenWithDeviceAuthorization(ctx)
		if err != nil {
			return nil, tokenrefresh.Rejection{Cause: err}
		}
		p.persistNewSession(ctx, token)
	case last == nil:
		var cacheErr error
		token, cacheErr = p.tryReuseLocalCache(ctx)
		restored = token != nil
		if token == nil {
			// Invalid grants are already treated as cache misses by tryReuseLocalCache.
			// Other failures propagate without starting another interactive login.
			if cacheErr != nil {
				return nil, cacheErr
			}
			var err error
			token, err = p.getTokenWithDeviceAuthorization(ctx)
			if err != nil {
				return nil, err
			}
			logger.Default().Info(ctx, "token authn time",
				"event", "human.token_authn", "timestamp", cache.GetClock().Now().UnixMilli())
			p.persistNewSession(ctx, token)
		}
	default:
		var err error
		if last.RefreshToken != "" {
			token, retained, err = p.refreshSession(ctx, last)
			if err != nil && !isInvalidGrantError(err) {
				return nil, err
			}
		}
		if token == nil {
			if err != nil {
				p.retireLogin(ctx)
				logger.Default().Warn(ctx, "refresh token invalid, falling back to device flow",
					"event", "human.fallback_device_flow", "error_code", "invalid_grant")
			}
			reauth := err != nil
			token, err = p.getTokenWithDeviceAuthorization(ctx)
			if err != nil {
				if reauth {
					return nil, tokenrefresh.Rejection{Cause: err}
				}
				return nil, err
			}
			p.persistNewSession(ctx, token)
		}
		logger.Default().Info(ctx, "token refresh time",
			"event", "human.token_refresh", "timestamp", cache.GetClock().Now().UnixMilli())
	}

	if err := token.Normalize(token.ReceivedAt, cache.GetClock().Now()); err != nil {
		return nil, err
	}
	var initial *cache.RefreshResult[tokenrefresh.Personal]
	// The supplier owns publication. Never acquire a supplier lock while
	// holding tokenMu, including on peer retirement.
	personal := p.Authority.Personal(*token, retained, func() {
		p.tokenMu.Lock()
		p.restored = initial
		p.lastToken = token
		p.revoked = false
		p.tokenMu.Unlock()
	})
	result, err := cache.NewRefreshResultWithExpiration(personal, token.ReceivedAt, token.ExpirationTime())
	if err != nil {
		return nil, err
	}
	if restored && result.ShouldPrefetch() {
		initial = &result
	}
	return &result, nil
}

// Retire only the rejected login. A concurrent writer may already have replaced
// the file with credentials belonging to another login.
func (p *HumanFederatedOidcTokenProvider) retireLogin(ctx context.Context) {
	p.tokenMu.Lock()
	p.revoked = true
	p.lastToken = nil
	p.Authority.RevokeLogin()
	p.tokenMu.Unlock()
	p.writeSessionIf(ctx, nil, func() bool {
		current, _ := p.readLocalSession(ctx, false)
		return current != nil && current.SessionID == p.sessionID
	})
}

// readLocalSession accepts only a private cache bound to this provider's full identity.
func (p *HumanFederatedOidcTokenProvider) readLocalSession(ctx context.Context, allowLegacy bool) (*humanSessionCache, bool) {
	if p.localHumanCachePath == "" {
		return nil, false
	}
	data, err := readPrivateHumanCache(p.localHumanCachePath)
	fromLegacy := allowLegacy && os.IsNotExist(err) && p.legacyHumanCachePath != ""
	if fromLegacy {
		data, err = readPrivateHumanCache(p.legacyHumanCachePath)
	}
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Default().Debug(ctx, "unable to read private human session", "event", "human.cache_read")
		}
		return nil, false
	}

	var stored humanSessionCache
	if err := json.Unmarshal(data, &stored); err != nil {
		logger.Default().Debug(ctx, "parse local cache failed", "event", "human.cache_parse")
		return nil, false
	}
	// Old unbound files and explicitly shared paths must never cross identities
	// or requested scopes. Granted scope may differ from the requested set.
	if stored.Token == nil || stored.InstanceID != p.instanceId || stored.ClientID != p.clientId ||
		stored.TokenEndpoint != p.tokenEndpoint || stored.DeviceAuthorizationEndpoint != p.deviceAuthorizationEndpoint || stored.Scope != util.CanonicalizeScope(p.scope) {
		return nil, false
	}
	localToken := stored.Token

	if err := localToken.ValidateLocalToken(); err != nil {
		logger.Default().Debug(ctx, "invalid local session token", "event", "human.cache_parse")
		return nil, false
	}

	if stored.SessionID == "" && localToken.RefreshToken != "" {
		// Readers of a pre-lineage file must agree on its first rotation.
		digest := sha256.Sum256([]byte(localToken.RefreshToken))
		stored.SessionID = hex.EncodeToString(digest[:])
	}
	return &stored, fromLegacy
}

func (p *HumanFederatedOidcTokenProvider) bindLogin() {
	if p.sessionID != "" {
		p.Authority.Bind(p.cacheFilename() + "\x00" + p.sessionID)
	}
}

func (p *HumanFederatedOidcTokenProvider) persistNewSession(ctx context.Context, token *credential.IDaaSTokenResponse) {
	p.sessionID = uuid.NewString()
	p.bindLogin()
	p.writeToLocalCache(ctx, token)
}

func (p *HumanFederatedOidcTokenProvider) tryReuseLocalCache(ctx context.Context) (*credential.IDaaSTokenResponse, error) {
	session, fromLegacy := p.readLocalSession(ctx, true)
	if session == nil {
		return nil, nil
	}
	p.sessionID = session.SessionID
	p.bindLogin()
	if p.Authority.Retired() {
		return nil, nil
	}
	localToken := session.Token
	if fromLegacy {
		p.writeSessionIf(ctx, localToken, func() bool {
			_, err := os.Lstat(p.localHumanCachePath)
			return os.IsNotExist(err)
		})
	}
	if !localToken.ReceivedAt.IsZero() {
		restored := localToken.Clone()
		if err := restored.Normalize(restored.ReceivedAt, cache.GetClock().Now()); err == nil {
			return restored, nil
		}
	}
	if localToken.RefreshToken == "" {
		return nil, nil
	}
	token, _, err := p.refreshSession(ctx, localToken)
	if err != nil {
		if isInvalidGrantError(err) {
			p.retireLogin(ctx)
			logger.Default().Debug(ctx, "cached refresh token invalid (invalid_grant)",
				"event", "human.cache_refresh", "error_code", "invalid_grant")
			return nil, nil
		}
		logger.Default().Warn(ctx, "refresh token failed in cache reuse (transient)",
			"event", "human.cache_refresh", "error_class", "refresh_failed")
		return nil, err
	}
	logger.Default().Info(ctx, "token refresh time",
		"event", "human.token_refresh", "timestamp", cache.GetClock().Now().UnixMilli())
	return token, nil
}

func freshHumanCacheToken(token *credential.IDaaSTokenResponse) *credential.IDaaSTokenResponse {
	if token.ReceivedAt.IsZero() {
		return nil
	}
	normalized := token.Clone()
	if err := normalized.Normalize(token.ReceivedAt, cache.GetClock().Now()); err != nil ||
		normalized.WillSoonExpire(normalized.ExpiresIn/3) {
		return nil
	}
	return normalized
}

// Keep the original receipt time and deadline of a longer-lived assertion,
// but always advance its refresh token to the latest generation of this login.
func retainLongerHumanAssertion(previous, renewed *credential.IDaaSTokenResponse) *credential.IDaaSTokenResponse {
	if previous.ReceivedAt.IsZero() || !previous.ExpirationTime().After(renewed.ExpirationTime()) {
		return renewed
	}
	retained := previous.Clone()
	if err := retained.Normalize(retained.ReceivedAt, cache.GetClock().Now()); err != nil ||
		!retained.ExpirationTime().After(renewed.ExpirationTime()) {
		return renewed
	}
	retained.RefreshToken = renewed.RefreshToken
	return retained
}

// Another process may already have rotated the rejected refresh token. Re-read
// the bound cache once; a second rejection follows the normal login path.
func (p *HumanFederatedOidcTokenProvider) refreshSession(ctx context.Context, previous *credential.IDaaSTokenResponse) (*credential.IDaaSTokenResponse, bool, error) {
	expected := previous
	var recovered *credential.IDaaSTokenResponse
	refreshToken := expected.RefreshToken
	token, err := p.refreshToken(ctx, refreshToken)
	if isInvalidGrantError(err) {
		session, _ := p.readLocalSession(ctx, false)
		if session == nil || p.sessionID == "" || session.SessionID != p.sessionID {
			return nil, false, err
		}
		localToken := session.Token
		if localToken.RefreshToken == "" || localToken.RefreshToken == refreshToken {
			return nil, false, err
		}
		expected = localToken
		refreshToken = localToken.RefreshToken
		recovered = freshHumanCacheToken(localToken)
		if recovered != nil {
			token, err = recovered, nil
		} else {
			token, err = p.refreshToken(ctx, refreshToken)
		}
	}
	if err != nil {
		return nil, false, err
	}
	if token.RefreshToken == "" {
		token.RefreshToken = refreshToken
	}
	// Select the pair before the guarded disk write and supplier commit.
	raw := token
	token = retainLongerHumanAssertion(previous, token)
	if token == recovered {
		return token, token != raw, nil // The peer already persisted this exact pair.
	}
	if expected != previous && recovered == nil {
		token = retainLongerHumanAssertion(expected, token)
	}
	p.writeSessionIf(ctx, token, func() bool {
		current, _ := p.readLocalSession(ctx, false)
		if current == nil || current.SessionID != p.sessionID || current.Token.RefreshToken != expected.RefreshToken {
			return false
		}
		return token.RefreshToken != expected.RefreshToken ||
			(current.Token.AccessToken == expected.AccessToken &&
				current.Token.ExpirationTime().Unix() == expected.ExpirationTime().Unix())
	})
	return token, token != raw, nil
}

// getTokenWithDeviceAuthorization 通过 Device Code 流程获取令牌 (ctx 透传)
func (p *HumanFederatedOidcTokenProvider) getTokenWithDeviceAuthorization(ctx context.Context) (*credential.IDaaSTokenResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	handler := p.userCodeHandler
	if handler == nil {
		handler = deviceprompt.ForTerminal(os.Stdout)
		if handler == nil {
			return nil, sdkerrors.NewCredentialError(constants.DeviceAuthorizationInteractionRequired, "device authorization requires an interactive terminal or WithUserCodeHandler", nil)
		}
	}
	requestedAt := cache.GetClock().Now()
	flowCtx, cancelFlow := context.WithTimeout(ctx, MaxWaitIntervalSeconds*time.Second)
	defer cancelFlow()
	deviceCodeResponse, err := p.oauth2Util.GetDeviceCodeWithContext(
		flowCtx,
		p.deviceAuthorizationEndpoint,
		p.clientId,
		p.scope,
	)
	if flowCtx.Err() != nil {
		return nil, deviceAuthorizationStopped(ctx)
	}
	if err != nil {
		return nil, err
	}

	if deviceCodeResponse == nil || deviceCodeResponse.DeviceCode == "" ||
		deviceCodeResponse.Interval < 0 || deviceCodeResponse.ExpiresIn < 0 || deviceCodeResponse.ExpiresAt < 0 {
		return nil, sdkerrors.NewCredentialError(constants.InvalidDeviceCodeResponse, "invalid OAuth device authorization response", nil)
	}
	for _, value := range []string{deviceCodeResponse.DeviceCode, deviceCodeResponse.UserCode, deviceCodeResponse.VerificationURI, deviceCodeResponse.VerificationURIComplete} {
		if strings.IndexFunc(value, func(c rune) bool { return c < 32 || c == 127 }) >= 0 {
			return nil, sdkerrors.NewCredentialError(constants.InvalidDeviceCodeResponse, "invalid device authorization field", nil)
		}
	}
	for _, value := range []string{deviceCodeResponse.VerificationURI, deviceCodeResponse.VerificationURIComplete} {
		if value == "" {
			continue
		}
		parsed, parseErr := url.Parse(value)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			return nil, sdkerrors.NewCredentialError(constants.InvalidDeviceCodeResponse, "invalid device verification URI", nil)
		}
	}
	if deviceCodeResponse.VerificationURIComplete == "" && (deviceCodeResponse.VerificationURI == "" || deviceCodeResponse.UserCode == "") {
		return nil, sdkerrors.NewCredentialError(constants.InvalidDeviceCodeResponse, "missing device verification prompt", nil)
	}
	if deviceCodeResponse.ExpiresAt > 0 && !time.Unix(deviceCodeResponse.ExpiresAt, 0).After(cache.GetClock().Now()) {
		return nil, sdkerrors.NewCredentialError(constants.InvalidDeviceCodeResponse, "device authorization response already expired", nil)
	}

	uri := deviceCodeResponse.VerificationURIComplete
	if uri == "" {
		uri = deviceCodeResponse.VerificationURI
	}
	deadline := resolveDeviceCodeDeadline(deviceCodeResponse.ExpiresAt, deviceCodeResponse.ExpiresIn, requestedAt)
	pollCtx, cancelPoll := context.WithTimeout(flowCtx, deadline.Sub(cache.GetClock().Now()))
	defer cancelPoll()
	if pollCtx.Err() != nil {
		return nil, deviceAuthorizationStopped(ctx)
	}
	logger.Default().Info(ctx, "device authorization code received, awaiting user completion",
		"event", "human.device_code")
	if !p.promptMu.TryLock() {
		return nil, sdkerrors.NewCredentialError("DeviceAuthorizationPromptBusy", "previous device prompt is still active", nil)
	}
	done := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			if recover() != nil {
				err = sdkerrors.NewCredentialError("DeviceAuthorizationPromptFailed", "device prompt failed", nil)
			}
			p.promptMu.Unlock()
			done <- err
		}()
		if pollCtx.Err() == nil {
			handler(uri, deviceCodeResponse.UserCode)
		}
	}()
	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
	case <-pollCtx.Done():
		return nil, deviceAuthorizationStopped(ctx)
	}

	// 轮询获取令牌。优先尊重服务端返回的 expires_at / expires_in，缺失时再使用默认等待上限。
	pollInterval := deviceCodeResponse.Interval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}
	for pollCtx.Err() == nil && cache.GetClock().Now().Before(deadline) {
		sleepDuration := util.DurationFromSeconds(pollInterval)
		// 用注入时钟计算剩余时间,与循环条件 cache.GetClock().Now() 同源,
		// 避免 MockClock 注入时两者读数不一致导致 sleepDuration 计算错误(time.Until 会用真实时钟)。
		if remaining := deadline.Sub(cache.GetClock().Now()); remaining < sleepDuration {
			sleepDuration = remaining
		}
		if sleepDuration <= 0 {
			break
		}
		// Stop the pending poll timer when the operation is canceled.
		timer := time.NewTimer(sleepDuration)
		select {
		case <-timer.C:
		case <-pollCtx.Done():
			timer.Stop()
			return nil, deviceAuthorizationStopped(ctx)
		}

		if !cache.GetClock().Now().Before(deadline) {
			break
		}
		token, err := p.oauth2Util.GetTokenByDeviceCodeWithContext(
			pollCtx,
			p.tokenEndpoint,
			p.clientId,
			deviceCodeResponse.DeviceCode,
		)
		if pollCtx.Err() != nil || !cache.GetClock().Now().Before(deadline) {
			return nil, deviceAuthorizationStopped(ctx)
		}
		if err != nil {
			// 优先识别 OAuth2 标准 error code（RFC 8628）：
			// authorization_pending → 用户尚未完成授权，继续 poll
			// slow_down → 服务端要求降低 poll 频率，应增加 interval
			// access_denied → 用户拒绝授权，立即终止
			// expired_token → device_code 已过期，立即终止
			// 其它 OAuth2 错误 → 立即抛出
			if oauth2Err := oauthClientError(err); oauth2Err != nil {
				switch oauth2Err.OAuthCode {
				case "authorization_pending":
					continue
				case "slow_down":
					pollInterval += 5
					continue
				case "access_denied", "expired_token":
					return nil, sdkerrors.NewClientError(
						oauth2Err.OAuthCode,
						"device authorization terminated: "+oauth2Err.OAuthCode,
						err,
					)
				default:
					return nil, err
				}
			}

			return nil, err
		}

		if token != nil && token.GetAccessToken() != "" {
			return token, nil
		}
	}

	return nil, deviceAuthorizationStopped(ctx)
}

func deviceAuthorizationStopped(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return sdkerrors.NewClientError(constants.DeviceCodeTimeout, "waiting for token timeout", nil)
}

// resolveDeviceCodeDeadline uses the earliest relative, absolute and 180-second
// deadline, including time spent obtaining the authorization response.
func resolveDeviceCodeDeadline(expiresAt, expiresIn int64, requested ...time.Time) time.Time {
	start := cache.GetClock().Now()
	if len(requested) > 0 {
		start = requested[0]
	}
	deadline := start.Add(MaxWaitIntervalSeconds * time.Second)
	if expiresIn > 0 {
		relative := start.Add(util.DurationFromSeconds(expiresIn))
		if relative.Before(deadline) {
			deadline = relative
		}
	}
	if expiresAt > 0 {
		absolute := time.Unix(expiresAt, 0)
		if absolute.Before(deadline) {
			deadline = absolute
		}
	}
	return deadline
}

// isInvalidGrantError 判断错误是否表示 refresh_token 已失效。
//
// OAuth2 token endpoint在 refresh_token 过期 / 被撤销时返回 error="invalid_grant"
// (RFC 6749)。这类错误意味着继续重试 refresh 不会成功,应回退到 device flow
// 让用户重新授权;而网络抖动 / 5xx 等瞬时错误不应触发回退,避免强迫用户重新扫码。
func isInvalidGrantError(err error) bool {
	oauth2Err := oauthClientError(err)
	return oauth2Err != nil && oauth2Err.OAuthCode == "invalid_grant" && !sdkerrors.IsRetryable(err)
}

func oauthClientError(err error) *sdkerrors.OAuth2Error {
	var serverErr *sdkerrors.ServerError
	if errors.As(err, &serverErr) {
		return nil
	}
	var oauth2Err *sdkerrors.OAuth2Error
	if errors.As(err, &oauth2Err) && oauth2Err.HTTPStatus >= 400 && oauth2Err.HTTPStatus < 500 {
		return oauth2Err
	}
	return nil
}

// refreshToken 通过 refresh_token 刷新令牌 (ctx 透传)
func (p *HumanFederatedOidcTokenProvider) refreshToken(ctx context.Context, refreshToken string) (*credential.IDaaSTokenResponse, error) {
	return p.oauth2Util.RefreshTokenWithContext(
		ctx,
		p.tokenEndpoint,
		p.clientId,
		refreshToken,
	)
}

// GetClientId 获取 Client ID
func (p *HumanFederatedOidcTokenProvider) GetClientId() string {
	return p.clientId
}

// GetTokenEndpoint 获取 Token Endpoint
func (p *HumanFederatedOidcTokenProvider) GetTokenEndpoint() string {
	return p.tokenEndpoint
}

// GetDeviceAuthorizationEndpoint 获取 Device Authorization Endpoint
func (p *HumanFederatedOidcTokenProvider) GetDeviceAuthorizationEndpoint() string {
	return p.deviceAuthorizationEndpoint
}
