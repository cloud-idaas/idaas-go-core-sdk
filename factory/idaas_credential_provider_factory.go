package factory

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"math"
	mathrand "math/rand"
	"sync"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation/authentication"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/tokenrefresh"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// IDaaSCredentialProviderFactory 凭证提供者工厂，按 canonicalScope 维度注册并缓存 provider。
type IDaaSCredentialProviderFactory struct {
	mu                   sync.RWMutex
	initialized          bool
	initialization       *initializationCall
	creating             map[string]*providerCreation
	scopeLimits          map[string]scopeLimit
	oidcSource           provider.OidcTokenProvider
	pkcs7Source          provider.Pkcs7AttestedDocumentProvider
	sourceTimeout        time.Duration
	humanSource          *authentication.HumanFederatedOidcTokenProvider
	customHumanAuthority *tokenrefresh.Authority
	metadataOwner        *implementation.DefaultMetadataSourceOwner
	config               *config.IDaaSClientConfig
	resolvedProxyConfig  *config.ProxyConfiguration
	httpClient           http.HttpClient
	ownedHTTPClient      http.ResourceCloser
	pluginHTTPClient     *http.DefaultHttpClient
	pluginHTTPError      error
	// httpClientOverride 允许外部注入自定义 HTTP client。
	// Initialize 时若已设置则跳过内部创建，直接使用注入的实例。
	httpClientOverride http.HttpClient

	// loggerOverride 宿主注入的 logger 实例。Initialize 期的
	// 安全降级 WARN 等日志优先用它;未注入时回退 logger.Default() 兜底。
	loggerOverride logger.Logger

	// tlsEnforcement 生产强制 TLS 模式("生产路径不可降级开启")。
	// opt-in:宿主显式 WithTLSEnforcement() 启用;默认 false(零回归,测试可关 TLS)。
	// 启用后 Initialize 检测 unsafeIgnoreSslCert=true 立即硬拒
	// (InsecureTLSDisallowed),库无法判"是否生产",故以 opt-in hook 给到生产宿主。
	tlsEnforcement bool

	// userCodeHandler Device Code 流程(RFC 8628)展示 user_code/验证 URI 的宿主回调。
	// 在 createHumanProvider 构造 HumanFederatedOidcTokenProvider
	// 后注入;provider 收到 device code 时调它而非写日志(避免一次性展示码进入
	// 持久化集中式日志被他人抢在合法用户前完成授权)。nil 时 provider 用默认
	// 默认仅在交互终端显示。
	userCodeHandler util.UserCodeHandler

	// tracePropagator 宿主注入的分布式 trace context 透传器(W3C TraceContext)。
	// Initialize 构造内部 DefaultHttpClient 时经 WithTracePropagator 下发;
	// 外部注入的 httpClientOverride 自行负责 trace 透传(见 WithHttpClient / WithTracePropagator 文档)。
	// nil 表示不注入(beta 默认,零回归)。
	tracePropagator http.TracePropagator

	// scope 维度注册表:key = cacheKey(instanceId, identityType, effectiveClientId, canonicalScope, providerKind)
	providers         map[string]provider.IDaaSCredentialProvider
	exchangeProviders map[string]provider.IDaaSTokenExchangeCredentialProvider

	// baseCtx 是工厂级宿主生命周期 ctx:Initialize 时创建,
	// Reset 时取消。经 WithBaseContext 注入每个 provider 的 supplier,使其后台
	// worker(leader 同步 worker / async worker)能感知宿主关闭、取消尚未完成的刷新。
	// 默认满足(非 opt-in)。生产路径非 nil;直接构造(测试) 未注入时
	// supplier.effectiveBaseContext 回退 context.Background 零回归。
	baseCtx    context.Context
	baseCancel context.CancelFunc

	// initGeneration 在每次 Initialize 时递增、每次 Reset 时递增。
	// provider 注册时校验 generation 未变,防止旧 config 的 provider 写入新 cache。
	initGeneration uint64

	// GA 扩展点:token 生命周期事件 listener。
	// 独立于 mu 的锁,避免 notify 持快照时与 provider 缓存读写互相阻塞。
	listenersMu        sync.RWMutex
	listeners          []TokenListener
	listenerGeneration uint64 // Protected by listenersMu; advanced by Reset.

	// 有界事件队列,替代每次 forEachListener 的 unbounded go func()。
	// 单 worker goroutine 从 channel 消费事件,channel 满时 drop-and-warn,
	// 防止 listener 回调阻塞时 goroutine 无限堆积耗尽宿主资源。
	eventQueue chan eventTask
	eventOnce  sync.Once

	// 测试可注入钩子，用于零延迟验证初始化预热退避重试。
	warmupSleeper      func(context.Context, time.Duration) error
	warmupRandom       func() float64
	warmupMonotonicNow func() time.Duration
}

var (
	factoryInstance *IDaaSCredentialProviderFactory
	factoryOnce     sync.Once
)

// GetInstance 获取单例工厂实例。
//
// Deprecated: 使用包级函数 factory.Init / factory.InitWithConfig。
func GetInstance() *IDaaSCredentialProviderFactory {
	factoryOnce.Do(func() {
		factoryInstance = &IDaaSCredentialProviderFactory{
			providers:         make(map[string]provider.IDaaSCredentialProvider),
			exchangeProviders: make(map[string]provider.IDaaSTokenExchangeCredentialProvider),
		}
	})
	return factoryInstance
}

// WithHttpClient 注入自定义 HTTP client。
//
// 允许外部消费者注入自定义或 mock HTTP client，与 Java SDK 的构造器注入对齐。
// 必须在 Initialize 之前调用。传入 nil 等同于不调用（使用 SDK 内部创建的 client）。
func (f *IDaaSCredentialProviderFactory) WithHttpClient(client http.HttpClient) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	f.httpClientOverride = client
	f.mu.Unlock()
	return f
}

// WithLogger 注入宿主 logger 实例。
// Initialize 期的安全降级 WARN(unsafeIgnoreSslCert / allowInsecureEndpoint)与
// GA 字段忽略提示优先用它;未注入时回退 logger.Default() 兜底。必须在 Initialize
// 之前调用。传入 nil 保留已有设置；未注入时使用 Default。
func (f *IDaaSCredentialProviderFactory) WithLogger(l logger.Logger) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	if l != nil {
		f.loggerOverride = l
	}
	f.mu.Unlock()
	return f
}

// WithTLSEnforcement 启用强制 TLS 证书校验。
// 启用后 Initialize 检测 unsafeIgnoreSslCert=true 立即返回
// InsecureTLSDisallowed 错误,不让生产路径降级关闭证书校验。
// 默认不启用；需要该约束的宿主应在 Initialize 之前显式调用。
func (f *IDaaSCredentialProviderFactory) WithTLSEnforcement() *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	f.tlsEnforcement = true
	f.mu.Unlock()
	return f
}

// WithUserCodeHandler configures the device prompt before initialization. A host UI
// is required for interactive login when stdout is redirected. A nil callback is ignored.
func (f *IDaaSCredentialProviderFactory) WithUserCodeHandler(h util.UserCodeHandler) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	if h != nil {
		f.userCodeHandler = h
	}
	f.mu.Unlock()
	return f
}

// WithTracePropagator 注入分布式 trace context 透传器(W3C TraceContext)。
// 注入后,SDK 向 token endpoint / IMDS / OIDC provider 的出站请求会携带 traceparent,
// 使凭证获取这一跳关联到宿主应用的分布式 trace,避免在 IdP 侧断链。
//
// 必须在 Initialize 之前调用。传入 nil 等同于不调用(使用 beta 默认,不注入,零回归)。
// SDK 不内置 OTel 依赖;宿主注入 OTel propagator 时需写一行 adapter(见 http.TracePropagator 文档)。
//
// 注意:仅对 SDK 内部构造的 DefaultHttpClient 生效;若同时使用 WithHttpClient 注入
// 自定义 client,该 client 的 trace 透传由调用方自行配置(自定义 client 可选实现
// http.HttpClient 时自行在 ExecuteContext 内注入 trace 头)。
//
// Experimental:beta 阶段接入;GA 前若 propagator 接口扩展会保持向后兼容。
func (f *IDaaSCredentialProviderFactory) WithTracePropagator(p http.TracePropagator) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	if p != nil {
		f.tracePropagator = p
	}
	f.mu.Unlock()
	return f
}

// Initialize 初始化工厂。
//
// 幂等:已初始化时直接返回 nil,不重建任何东西。
// 显式重置走 Reset()(与 Python reset() 对齐)。
func (f *IDaaSCredentialProviderFactory) Initialize(cfg *config.IDaaSClientConfig) error {
	return f.InitializeWithProxy(cfg, nil)
}

// InitializeWithProxy 初始化凭据工厂并固定本次初始化使用的代理设置。
func (f *IDaaSCredentialProviderFactory) InitializeWithProxy(cfg *config.IDaaSClientConfig, proxy *config.ProxyConfiguration) (retErr error) {
	if cfg == nil {
		return errors.NewConfigError(constants.ClientConfigurationNotFound, "client configuration is nil", nil)
	}

	f.mu.Lock()
	if f.initialized {
		f.mu.Unlock()
		return nil
	}
	if call := f.initialization; call != nil {
		f.mu.Unlock()
		<-call.done
		return call.err
	}
	call := &initializationCall{done: make(chan struct{})}
	f.initialization = call
	startGeneration := f.initGeneration
	httpClientOverride, loggerOverride := f.httpClientOverride, f.loggerOverride
	tlsEnforcement, tracePropagator := f.tlsEnforcement, f.tracePropagator
	oidcSource, pkcs7Source, sourceTimeout := f.oidcSource, f.pkcs7Source, f.sourceTimeout
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		if f.initialization == call {
			f.initialization = nil
		}
		call.err = retErr
		close(call.done)
		f.mu.Unlock()
	}()
	if err := validateCredentialSourceTimeout(sourceTimeout); err != nil {
		return err
	}

	var err error
	cfg, err = prepareInitializationConfig(cfg, oidcSource != nil, pkcs7Source != nil, tlsEnforcement)
	if err != nil {
		return err
	}

	if cfg.AuthnConfiguration.IdentityType == enums.AuthenticationIdentityHuman {
		if client, ok := httpClientOverride.(interface{ RequireVerifiedTLS() error }); ok {
			if err := client.RequireVerifiedTLS(); err != nil {
				return err
			}
		}
	}
	logInitializationWarnings(cfg, loggerOverride)

	var httpClient http.HttpClient
	var resolvedProxyConfig *config.ProxyConfiguration
	var ownedHTTPClient http.ResourceCloser
	var pluginHTTPClient *http.DefaultHttpClient
	var pluginHTTPError error
	// 若外部已注入 HTTP client，优先使用注入的实例（使用 RLock 内快照的值）。
	switch {
	case httpClientOverride != nil:
		// 外部注入的 client 自行负责 trace 透传(见 WithTracePropagator 文档)。
		httpClient = httpClientOverride
		resolvedProxyConfig = http.ProxyConfigSnapshot(httpClientOverride)
		// 自定义客户端未公开快照时，工厂无法推断其实际路由。
	default:
		dhc, proxyErr := http.NewDefaultHttpClientWithProxy(cfg.HttpConfiguration, proxy)
		if proxyErr != nil {
			return proxyErr
		}
		if tracePropagator != nil {
			dhc.WithTracePropagator(tracePropagator)
		}
		resolvedProxyConfig = dhc.ResolvedProxyConfig()
		httpClient = dhc
		ownedHTTPClient = dhc
		if cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPlugin {
			pluginHTTPClient = dhc
		}
	}

	if cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPlugin && httpClientOverride != nil {
		// A Core override controls Core requests. Only its routing snapshot is
		// inherited by the plugin, which requires its own verified transport.
		pluginProxy := resolvedProxyConfig
		if pluginProxy == nil {
			direct := false
			pluginProxy = &config.ProxyConfiguration{UseHttpsProxy: &direct}
		}
		// Only plugins borrowing this transport need its preparation result.
		pluginHTTPClient, pluginHTTPError = http.NewDefaultHttpClientWithProxy(cfg.HttpConfiguration, pluginProxy)
	}

	published := false
	defer func() {
		if !published {
			closeFactoryHTTPClients(ownedHTTPClient, pluginHTTPClient)
		}
	}()
	var uaErr error
	httpClient, uaErr = http.WithUserAgentConfiguration(httpClient, cfg.HttpConfiguration)
	if uaErr != nil {
		return uaErr
	}
	// Do not publish a new candidate while legacy code can still read globals.
	gateCtx, gateCancel := context.WithTimeout(context.Background(), implementation.CredentialTimeout(cfg, oidcSource != nil || pkcs7Source != nil, sourceTimeout))
	defer gateCancel()
	if err := implementation.AcquirePluginConfiguration(gateCtx); err != nil {
		return errors.NewConfigError(constants.LegacyPluginCallInProgress, "a previous legacy plugin invocation is still running; retry after it returns", err)
	}
	f.mu.Lock()
	if f.initGeneration != startGeneration || f.initialization != call {
		f.mu.Unlock()
		implementation.ReleasePluginConfiguration()
		return errors.NewConfigError(constants.ConcurrentOperationFailed, "factory reset during initialization", nil)
	}
	f.config, f.httpClient = cfg, httpClient
	f.ownedHTTPClient, f.pluginHTTPClient = ownedHTTPClient, pluginHTTPClient
	f.pluginHTTPError = pluginHTTPError
	published = true
	f.providers = make(map[string]provider.IDaaSCredentialProvider)
	f.exchangeProviders = make(map[string]provider.IDaaSTokenExchangeCredentialProvider)
	f.creating = make(map[string]*providerCreation)
	f.scopeLimits = nil
	f.baseCtx, f.baseCancel = context.WithCancel(context.Background())
	f.metadataOwner = implementation.NewDefaultMetadataSourceOwner(cfg, httpClient, f.baseCtx)
	f.initGeneration++
	myGen := f.initGeneration
	f.mu.Unlock()
	implementation.ReleasePluginConfiguration()
	cache.SetRefreshObserverHook(f.dispatchRefreshEvent)
	// Federated HUMAN warms the target application just like CLIENT. The legacy
	// standalone HUMAN entry remains lazy for compatibility.
	if cfg.AuthnConfiguration.IdentityType != enums.AuthenticationIdentityHuman || cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc {
		if err := f.warmDefaultCredentialProviderWithRetry(cfg.Scope, myGen, call); err != nil {
			f.failInitialization(myGen)
			return err
		}
	}
	f.mu.Lock()
	if f.initGeneration != myGen || f.initialization != call {
		f.mu.Unlock()
		return errors.NewConfigError(constants.ConcurrentOperationFailed, "factory reset during initialization", nil)
	}
	// 预热成功后再一次性发布就绪状态和对应的代理快照。
	f.resolvedProxyConfig = resolvedProxyConfig
	f.initialized = true
	f.mu.Unlock()

	return nil
}

// Reset 重置工厂状态 (与 Python reset() 对齐)。
//
// 仅用于测试 / CLI 场景。清除 initialized 标志、config、httpClient 和所有 provider 缓存,
// 使下一次 Initialize 可以用新配置重新初始化。
func (f *IDaaSCredentialProviderFactory) Reset() {
	f.mu.Lock()
	// 快照待清理的资源,锁内只做纯内存的清空,Close 在锁外执行:
	// 注入的 PrefetchStrategy.Close 可能 wg.Wait(阻塞),不应在 f.mu 持有期间进行。
	ownedHTTPClient, pluginHTTPClient := f.ownedHTTPClient, f.pluginHTTPClient
	providers := f.providers
	exchangeProviders := f.exchangeProviders
	humanSource := f.humanSource
	f.humanSource = nil
	metadataOwner := f.metadataOwner
	f.metadataOwner = nil
	// 清除 cache 包级观察 hook,避免 Reset 后旧 factory 实例(或新 Initialize
	// 之前)仍向已失效的 listener 快照派发事件;Initialize 时重新安装。
	cache.SetRefreshObserverHook(nil)

	// Invalidate any initializing/provider generation before releasing the lock.
	// 摘取 baseCancel:取消所有 supplier 后台 worker,
	// 使其在 provider Close 之前/期间收到取消信号停止刷新。置 nil 防止
	// 并发 Initialize 误用旧句柄。新 Initialize 会创建新 baseCtx。
	baseCancel := f.baseCancel
	// Cancel while the state lock still excludes the next generation. Resource
	// cleanup can call external code and must happen only after this barrier.
	if baseCancel != nil {
		baseCancel()
	}
	f.baseCtx = nil
	f.baseCancel = nil
	f.initGeneration++

	f.initialized = false
	f.initialization = nil
	f.creating = make(map[string]*providerCreation)
	f.oidcSource, f.pkcs7Source, f.sourceTimeout = nil, nil, 0
	f.customHumanAuthority = nil
	if !implementation.HasLegacyPluginInvocations() {
		f.config = nil
	}
	f.resolvedProxyConfig = nil
	f.httpClient = nil
	f.ownedHTTPClient, f.pluginHTTPClient = nil, nil
	f.pluginHTTPError = nil
	f.httpClientOverride = nil
	f.warmupSleeper = nil
	f.warmupRandom = nil
	f.warmupMonotonicNow = nil
	f.scopeLimits = nil
	f.providers = make(map[string]provider.IDaaSCredentialProvider)
	f.exchangeProviders = make(map[string]provider.IDaaSTokenExchangeCredentialProvider)
	// Invalidate listener tasks before allowing the next initialization to start.
	// No listener callback runs while either lock is held.
	f.listenersMu.Lock()
	f.listenerGeneration++
	f.listeners = nil
	f.listenersMu.Unlock()
	f.mu.Unlock()

	_ = metadataOwner.Close()
	if humanSource != nil {
		closeProviderIfCloser(humanSource)
	}
	// 释放 provider 持有的后台资源(注入的 PrefetchStrategy / supplier goroutine)。
	// 注入 NonBlockingPrefetchStrategy 的 provider 若不 Close,Reset 后其 ticker/goroutine 仍泄漏。
	// 实现了 io.Closer 的 provider(机器凭证经 AbstractRefreshedCredentialProvider、
	// human provider 自带 Close)会被关闭；exchange provider 也会关闭并取消在飞请求。
	for _, p := range providers {
		closeProviderIfCloser(p)
	}
	for _, p := range exchangeProviders {
		closeProviderIfCloser(p)
	}
	closeFactoryHTTPClients(ownedHTTPClient, pluginHTTPClient)
}

// closeProviderIfCloser 在 v 实现了 Close() error 时调用其 Close,忽略返回值。
// 用 interface 类型断言而非 io.Closer,避免在接口定义中强制要求所有 provider 实现 Close。
func closeProviderIfCloser(v interface{}) {
	type closer interface {
		Close() error
	}
	if c, ok := v.(closer); ok {
		_ = c.Close()
	}
}

// cloneConfig 复制配置，Initialize 内的 Defaulting / Normalize 只作用于副本。
// 被修改的嵌套结构（AuthnConfiguration / HttpConfiguration）一并复制；其余字段为值类型。
func cloneConfig(cfg *config.IDaaSClientConfig) *config.IDaaSClientConfig {
	return cfg.Clone()
}

// applyConfigDefaults 对配置中未设置的值填充默认值 (Defaulting 阶段)。
//
// 目前覆盖:
// - HttpConfiguration 为 nil → 创建默认配置 (5000/10000/false)
// - HttpConfiguration 超时为 0 → 填充默认值 (5000/10000)
// - AuthnConfiguration.IdentityType 为空 → CLIENT (与 Java 默认值一致)
func applyConfigDefaults(cfg *config.IDaaSClientConfig) {
	if cfg.AuthnConfiguration != nil && cfg.AuthnConfiguration.IdentityType == "" {
		cfg.AuthnConfiguration.IdentityType = enums.AuthenticationIdentityClient
	}
	if cfg.HttpConfiguration == nil {
		cfg.HttpConfiguration = config.DefaultHttpConfiguration()
		return
	}
	cfg.HttpConfiguration.ApplyDefaults()
}

// buildCacheKey 构造带身份维度的缓存键。
//
// 格式:{instanceId}|{identityType}|{effectiveClientId}|{canonicalScope}|{providerKind}
// 其中 effectiveClientId 对 HUMAN 取 HumanAuthenticateClientId(含默认值回落),
// providerKind 区分 credential / token-exchange。
func (f *IDaaSCredentialProviderFactory) buildCacheKey(
	identityType enums.AuthenticationIdentityEnum,
	canonicalScope string,
	providerKind string,
) string {
	// 防御性 nil 检查，与其他方法的 nil guard 模式保持一致。
	if f.config == nil {
		return ""
	}
	effectiveClientId := f.config.ClientId
	if identityType == enums.AuthenticationIdentityHuman {
		humanClientId := f.config.AuthnConfiguration.HumanAuthenticateClientId
		if humanClientId == "" {
			humanClientId = constants.DefaultHumanAuthenticateClientId
		}
		effectiveClientId = humanClientId
	}
	return f.config.InstanceId + "|" +
		string(identityType) + "|" +
		effectiveClientId + "|" +
		canonicalScope + "|" +
		providerKind
}

// CreateCredentialProvider 创建凭证提供者。
// Deprecated: 使用 GetIDaaSCredentialProvider / GetIDaaSCredentialProviderByScope 替代。
func (f *IDaaSCredentialProviderFactory) CreateCredentialProvider() (provider.IDaaSCredentialProvider, error) {
	// 传空 scope，由 createCredentialProviderByScope 在读锁内回落到配置的默认 scope；
	// 不在这里直接读 f.config，否则工厂未初始化时会 nil 解引用而不是返回 NotInit。
	return f.GetIDaaSCredentialProviderByScope("")
}

// createCredentialProviderByScope 创建指定 scope 的凭证提供者。
// 构造用写锁(纯内存),查表用读锁,网络 IO 一律在锁外。
func (f *IDaaSCredentialProviderFactory) createCredentialProviderByScope(scope string) (provider.IDaaSCredentialProvider, error) {
	return f.acquireCredentialProvider(scope, false)
}

func (f *IDaaSCredentialProviderFactory) acquireCredentialProvider(scope string, initializing bool) (provider.IDaaSCredentialProvider, error) {
	f.mu.Lock()
	if !f.initialized && !(initializing && f.initialization != nil && f.config != nil) {
		f.mu.Unlock()
		return nil, factoryNotReady()
	}
	if scope == "" {
		scope = f.config.Scope
	}
	if err := config.ValidateCredentialScope(f.config, scope); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	scope = util.CanonicalizeScope(scope)
	identityType := f.config.AuthnConfiguration.IdentityType
	key := f.buildCacheKey(identityType, scope, "credential")
	if existing := f.providers[key]; existing != nil {
		f.mu.Unlock()
		return existing, nil
	}
	if limit, ok := f.scopeLimits[key]; ok {
		if f.scopeNow() < limit.until {
			f.mu.Unlock()
			return nil, limit.failure()
		}
		delete(f.scopeLimits, key)
	}
	if f.creating == nil {
		f.creating = make(map[string]*providerCreation)
	}
	baseCtx := f.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if call := f.creating[key]; call != nil {
		f.mu.Unlock()
		select {
		case <-call.done:
			return call.result, call.err
		case <-baseCtx.Done():
			return nil, factoryNotReady()
		}
	}
	call := &providerCreation{done: make(chan struct{})}
	f.creating[key] = call
	cfg, client, generation, handler := f.config, f.httpClient, f.initGeneration, f.userCodeHandler
	pluginHTTPClient, pluginHTTPError := f.pluginHTTPClient, f.pluginHTTPError
	oidcSource, pkcs7Source, sourceTimeout := f.oidcSource, f.pkcs7Source, f.sourceTimeout
	metadataOwner := f.metadataOwner
	if identityType == enums.AuthenticationIdentityHuman && oidcSource != nil && f.customHumanAuthority == nil {
		f.customHumanAuthority = new(tokenrefresh.Authority)
	}
	authority := f.customHumanAuthority
	f.mu.Unlock()
	var created provider.IDaaSCredentialProvider
	var err error
	if identityType == enums.AuthenticationIdentityHuman &&
		(cfg.AuthnConfiguration.AuthnMethod != enums.TokenAuthnMethodOidc || oidcSource == nil) {
		created, err = f.createHumanProvider(cfg, scope, client, baseCtx, handler)
	} else {
		machine := implementation.NewIDaaSMachineCredentialProviderForScope(cfg, scope, effectiveStaleValueBehavior(cfg), client)
		machine.WithCredentialSources(oidcSource, pkcs7Source, sourceTimeout).WithLifecycleContext(baseCtx)
		machine.WithDefaultMetadataSource(metadataOwner)
		if identityType == enums.AuthenticationIdentityHuman {
			machine.WithHumanAuthority(authority)
		}
		if pluginHTTPClient != nil && pluginHTTPClient.RequireVerifiedTLS() == nil {
			machine.WithPluginHTTPClient(pluginHTTPClient, nil)
		} else if pluginHTTPError != nil {
			machine.WithPluginHTTPClient(nil, pluginHTTPError)
		}
		created = machine
		custom := cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc && oidcSource != nil || cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPkcs7 && pkcs7Source != nil
		ctx, cancel := context.WithTimeout(baseCtx, implementation.CredentialTimeout(cfg, custom, sourceTimeout))
		_, err = created.GetCredentialWithContext(ctx)
		cancel()
	}
	// Never retain a failed provider or expose a plugin error to future lookups.
	var limit scopeLimit
	if err != nil && !initializing && scope != cfg.Scope {
		limit = newScopeLimit(err)
	}
	f.mu.Lock()
	if f.initGeneration != generation || f.config != cfg {
		err = factoryNotReady()
	} else if limit.until != 0 {
		f.rememberScopeLimit(key, limit)
	}
	if err == nil {
		f.providers[key] = created
		call.result = created
	}
	call.err = err
	if f.creating[key] == call {
		delete(f.creating, key)
	}
	close(call.done)
	f.mu.Unlock()
	if err != nil {
		closeProviderIfCloser(created)
		return nil, err
	}
	return created, nil
}

// createHumanProvider 创建人类凭证提供者
func (f *IDaaSCredentialProviderFactory) createHumanProvider(cfg *config.IDaaSClientConfig, scope string, httpClient http.HttpClient, baseCtx context.Context, userCodeHandler util.UserCodeHandler) (provider.IDaaSCredentialProvider, error) {
	if cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc {
		return f.createHumanFederatedProvider(cfg, scope, httpClient, baseCtx, userCodeHandler)
	}
	if cfg.DeviceAuthorizationEndpoint == "" {
		return nil, errors.NewConfigError(constants.DeviceAuthorizationEndpointNotFound, "Device authorization endpoint is required for human authentication", nil)
	}

	humanClientId := cfg.AuthnConfiguration.HumanAuthenticateClientId
	if humanClientId == "" {
		humanClientId = constants.DefaultHumanAuthenticateClientId
	}

	p := authentication.NewHumanFederatedOidcTokenProvider(
		cfg.InstanceId,
		humanClientId,
		cfg.TokenEndpoint,
		cfg.DeviceAuthorizationEndpoint,
		effectiveStaleValueBehavior(cfg),
		scope,
		httpClient,
	)
	mode, err := cfg.EffectiveFailureMode()
	if err != nil {
		return nil, err
	}
	p.WithFailureMode(mode)
	// 注入工厂级 baseCtx:device flow 的 lazy supplier
	// (getOrCreateSupplier)据此时 baseCtx 在构造 supplier 时注入 WithBaseContext。
	if baseCtx != nil {
		p.WithBaseContext(baseCtx)
	}
	if userCodeHandler != nil {
		p.WithUserCodeHandler(userCodeHandler)
	}
	return p, nil
}

// effectiveStaleValueBehavior 规范化配置的 staleValueBehavior:空值回退 REFRESH。
// config.Validator 已拦截非法非空值,这里只处理空值默认,与 beta 阶段各 provider
// 硬编码 StaleValueBehaviorRefresh 的行为一致,保证旧配置无感升级。
func effectiveStaleValueBehavior(cfg *config.IDaaSClientConfig) enums.StaleValueBehavior {
	if cfg.StaleValueBehavior == "" {
		return enums.StaleValueBehaviorRefresh
	}
	return cfg.StaleValueBehavior
}

// createTokenExchangeProviderByScope 创建指定 scope 的令牌交换提供者。
// PLUGIN 方式不注册 token-exchange provider (与 Java 一致)。
func (f *IDaaSCredentialProviderFactory) createTokenExchangeProviderByScope(scope string) (provider.IDaaSTokenExchangeCredentialProvider, error) {
	for {
		f.mu.RLock()
		if !f.initialized {
			f.mu.RUnlock()
			return nil, errors.NewConfigError(constants.IDaaSCredentialProviderFactoryNotInit, "Factory not initialized", nil)
		}

		// 与 credential 路径一致，空 scope 先回落到配置的默认 scope 再计算缓存 key，
		// 使 ByScope("") 与 ByScope(cfg.Scope) 命中同一个 provider。
		if scope == "" {
			scope = f.config.Scope
		}
		canonicalScope := util.CanonicalizeScope(scope)
		identityType := f.config.AuthnConfiguration.IdentityType
		cacheKey := f.buildCacheKey(identityType, canonicalScope, "exchange")

		if existing, ok := f.exchangeProviders[cacheKey]; ok {
			f.mu.RUnlock()
			return existing, nil
		}
		cfg := f.config
		httpClient := f.httpClient
		// 快照 initGeneration,锁外构造 provider 后在写锁内校验。
		snapGen := f.initGeneration
		f.mu.RUnlock()

		// PLUGIN 不支持 token-exchange (与 Java 一致)
		if cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPlugin {
			return nil, errors.NewConfigError(constants.UnsupportedAuthenticationMethod,
				"Token exchange is not supported for PLUGIN authn method", nil)
		}
		// token exchange 需按 authnMethod 做客户端认证；HUMAN 可不配 authnMethod，
		// 此时在获取阶段直接报错，而不是等到 ExchangeToken 才失败。
		if cfg.AuthnConfiguration.AuthnMethod == "" {
			return nil, errors.NewConfigError(constants.AuthnConfigurationNotFound,
				"Token exchange requires authnMethod for client authentication", nil)
		}

		// 客户端认证材料由 provider 每次请求时按 authn method 构造。
		newProvider := implementation.NewIDaaSMachineTokenExchangeCredentialProvider(cfg, canonicalScope, httpClient)
		f.mu.RLock()
		oidcSource, sourceTimeout := f.oidcSource, f.sourceTimeout
		if oidcSource == nil && cfg.AuthnConfiguration.IdentityType == enums.AuthenticationIdentityHuman && cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc {
			if cfg != f.config || f.humanSource == nil {
				f.mu.RUnlock()
				_ = newProvider.Close()
				return nil, factoryNotReady()
			}
			oidcSource, sourceTimeout = f.humanSource, humanFederationSourceTimeout
		}
		newProvider.WithCredentialSources(oidcSource, f.pkcs7Source, sourceTimeout).WithLifecycleContext(f.baseCtx)
		newProvider.WithDefaultMetadataSource(f.metadataOwner)
		f.mu.RUnlock()

		// 锁内登记
		f.mu.Lock()
		// generation 校验:若期间 Reset/re-Initialize 发生,丢弃旧 config 的 provider。
		if f.initGeneration != snapGen || !f.initialized {
			closeProviderIfCloser(newProvider)
			if !f.initialized {
				f.mu.Unlock()
				return nil, errors.NewConfigError(constants.IDaaSCredentialProviderFactoryNotInit, "Factory was reset during provider creation", nil)
			}
			// 不在持写锁时递归调用(会 RLock 死锁——RWMutex 非重入),
			// 释放锁后 continue 重试。
			f.mu.Unlock()
			continue
		}
		if existing, ok := f.exchangeProviders[cacheKey]; ok {
			f.mu.Unlock()
			closeProviderIfCloser(newProvider)
			return existing, nil
		}
		f.exchangeProviders[cacheKey] = newProvider
		f.mu.Unlock()
		return newProvider, nil
	}
}

// GetIDaaSCredentialProviderByScope 获取指定 scope 的凭证提供者。
// scope 经 CanonicalizeScope 规范化后作为缓存键。
func (f *IDaaSCredentialProviderFactory) GetIDaaSCredentialProviderByScope(scope string) (provider.IDaaSCredentialProvider, error) {
	return f.createCredentialProviderByScope(scope)
}

// GetIDaaSTokenExchangeCredentialProviderByScope 获取指定 scope 的令牌交换提供者。
func (f *IDaaSCredentialProviderFactory) GetIDaaSTokenExchangeCredentialProviderByScope(scope string) (provider.IDaaSTokenExchangeCredentialProvider, error) {
	return f.createTokenExchangeProviderByScope(scope)
}

// IsInitialized 检查是否已初始化
func (f *IDaaSCredentialProviderFactory) IsInitialized() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.initialized
}

// GetConfig 返回当前配置的深拷贝（供插件读取 instanceId / clientId / openApiEndpoint 等）。
// 返回 cloneConfig 副本而非原始指针,与 GetHttpConfig 的深拷贝语义对齐,
// 防止调用方就地修改 AuthnConfiguration/Scope 等字段污染已冻结的配置快照。
func (f *IDaaSCredentialProviderFactory) GetConfig() *config.IDaaSClientConfig {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.config == nil || !f.initialized && f.initialization == nil && !implementation.HasLegacyPluginInvocations() {
		return nil
	}
	return cloneConfig(f.config)
}

// GetDeveloperApiEndpoint 返回 Developer API 端点。
func (f *IDaaSCredentialProviderFactory) GetDeveloperApiEndpoint() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.config == nil || !f.initialized && f.initialization == nil && !implementation.HasLegacyPluginInvocations() {
		return ""
	}
	return f.config.DeveloperApiEndpoint
}

// GetOpenApiEndpoint 返回 OpenAPI 端点。
func (f *IDaaSCredentialProviderFactory) GetOpenApiEndpoint() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.config == nil || !f.initialized && f.initialization == nil && !implementation.HasLegacyPluginInvocations() {
		return ""
	}
	return f.config.OpenApiEndpoint
}

// GetIDaaSInstanceId 返回实例 ID (IDaaS 大小写按规范)。
func (f *IDaaSCredentialProviderFactory) GetIDaaSInstanceId() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.config == nil || !f.initialized && f.initialization == nil && !implementation.HasLegacyPluginInvocations() {
		return ""
	}
	return f.config.InstanceId
}

// GetClientId 返回 Client ID。
func (f *IDaaSCredentialProviderFactory) GetClientId() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.config == nil || !f.initialized && f.initialization == nil && !implementation.HasLegacyPluginInvocations() {
		return ""
	}
	return f.config.ClientId
}

// GetHttpConfig 返回 HTTP 配置的深拷贝(对齐 Java HttpConfiguration.copy)。
func (f *IDaaSCredentialProviderFactory) GetHttpConfig() *config.HttpConfiguration {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.config == nil || f.config.HttpConfiguration == nil || !f.initialized && f.initialization == nil && !implementation.HasLegacyPluginInvocations() {
		return nil
	}
	return f.config.Clone().HttpConfiguration
}

// GetProxyConfig 返回初始化时实际代理配置的副本；工厂未初始化或客户端未公开快照时返回 nil。
func (f *IDaaSCredentialProviderFactory) GetProxyConfig() *config.ProxyConfiguration {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.initialized {
		return nil
	}
	return f.resolvedProxyConfig.Clone()
}

// GetPluginHTTPClient returns the HTTP client bound to a plugin invocation.
// The client is borrowed for the invocation and must not be closed or modified.
// Derived contexts preserve the binding. A missing binding returns nil, nil.
func (f *IDaaSCredentialProviderFactory) GetPluginHTTPClient(ctx context.Context) (http.HttpClient, error) {
	return implementation.PluginHTTPClient(ctx)
}

var (
	warmupRetryBases    = [3]time.Duration{500 * time.Millisecond, 1000 * time.Millisecond, 2000 * time.Millisecond}
	warmupSeededRand    *mathrand.Rand
	warmupSeededRandMux sync.Mutex
)

const warmupMaxRetryAfter = 5 * time.Second

func init() {
	seed := time.Now().UnixNano()
	var buf [8]byte
	if _, err := cryptorand.Read(buf[:]); err == nil {
		seed = int64(binary.LittleEndian.Uint64(buf[:]))
	}
	warmupSeededRand = mathrand.New(mathrand.NewSource(seed))
}

func sampleWarmupUnit(override func() float64) float64 {
	var v float64
	if override != nil {
		v = override()
	} else {
		warmupSeededRandMux.Lock()
		v = warmupSeededRand.Float64()
		warmupSeededRandMux.Unlock()
	}
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func sleepWarmup(ctx context.Context, delay time.Duration, sleeper func(context.Context, time.Duration) error) error {
	if sleeper != nil {
		return sleeper(ctx, delay)
	}
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *IDaaSCredentialProviderFactory) warmDefaultCredentialProviderWithRetry(
	scope string,
	myGen uint64,
	call *initializationCall,
) error {
	for attempt := 0; ; attempt++ {
		_, err := f.acquireCredentialProvider(scope, true)
		if err == nil {
			return nil
		}
		if attempt >= len(warmupRetryBases) || !errors.IsRetryable(err) || implementation.HasLegacyPluginInvocations() {
			return err
		}

		f.mu.Lock()
		if f.initGeneration != myGen || f.initialization != call || f.baseCtx == nil || f.baseCtx.Err() != nil {
			f.mu.Unlock()
			return err
		}
		baseCtx := f.baseCtx
		log := f.loggerOverride
		sleeper := f.warmupSleeper
		randFn := f.warmupRandom
		monoFn := f.warmupMonotonicNow
		metaOwner := f.metadataOwner
		oldHuman := f.humanSource
		f.humanSource = nil
		f.mu.Unlock()

		nowMono := internalretry.MonotonicNow()
		if monoFn != nil {
			nowMono = monoFn()
		}
		var retryAfter time.Duration
		hasRetryAfter := false
		if notBefore, ok := retry.FromError(err).NotBefore(); ok {
			hasRetryAfter = true
			if notBefore > nowMono {
				retryAfter = notBefore - nowMono
			}
		}
		if hasRetryAfter && retryAfter > warmupMaxRetryAfter {
			if oldHuman != nil {
				closeProviderIfCloser(oldHuman)
			}
			return err
		}

		if oldHuman != nil {
			closeProviderIfCloser(oldHuman)
		}
		if metaOwner != nil {
			metaOwner.ResetFailureCooldown()
		}

		base := warmupRetryBases[attempt]
		half := base / 2
		delay := half + time.Duration(math.Round(float64(base-half)*sampleWarmupUnit(randFn)))
		if hasRetryAfter && retryAfter > delay {
			delay = retryAfter
		}
		if log == nil {
			log = logger.Default()
		}
		failure := errors.Classify(err)
		if !errors.IsBoundedErrorCode(failure.ErrorCode) {
			failure.ErrorCode = ""
		}
		if !errors.IsValidRequestId(failure.RequestId) {
			failure.RequestId = ""
		}
		log.Warn(baseCtx, "credential warmup failed, retrying",
			"event", "factory.init", "attempt", attempt+1, "maxAttempts", len(warmupRetryBases)+1,
			"errorCode", failure.ErrorCode, "requestId", failure.RequestId, "nextBackoffMs", delay.Milliseconds())
		if sleepErr := sleepWarmup(baseCtx, delay, sleeper); sleepErr != nil {
			f.mu.RLock()
			superseded := f.initGeneration != myGen || f.initialization != call
			f.mu.RUnlock()
			if superseded {
				return errors.NewConfigError(constants.ConcurrentOperationFailed, "factory reset during initialization", nil)
			}
			return err
		}
	}
}
