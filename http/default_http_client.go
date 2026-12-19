package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type DefaultHttpClient struct {
	// These internal clock hooks support independent receive/body timing tests.
	wallNow            func() time.Time
	monotonicNow       func() time.Duration
	client             *http.Client
	connectTimeout     time.Duration
	readTimeout        time.Duration
	resolvedProxy      ResolvedProxyConfig
	proxyConfigInvalid bool
	// propagator 注入分布式 trace context(W3C TraceContext / B3)。
	// nil 表示不注入(beta 默认,零回归);非 nil 时 ExecuteContext 在发起请求前
	// 把 ctx 中的 trace 上下文写入请求头,使出站请求关联到宿主 trace。
	propagator TracePropagator
}

// maxResponseBodySize 是单次响应体读取的硬上限。
// 4 MiB 既给大错误页/JWKS 留足余量，又能在恶意/故障服务返回超大响应时保护进程内存。
const maxResponseBodySize = 4 << 20 // 4 MiB

const maxRedirects = 5

// secureCheckRedirect permits redirects only within the initial HTTP origin.
func secureCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if req.URL.User != nil {
		return stderrors.New("redirect URL userinfo is not allowed")
	}
	if len(via) > 0 && !sameHTTPOrigin(via[0].URL, req.URL) {
		return stderrors.New("redirect to a different origin is not allowed")
	}
	return nil
}

func sameHTTPOrigin(a, b *url.URL) bool {
	if !strings.EqualFold(a.Scheme, b.Scheme) ||
		(!strings.EqualFold(a.Scheme, "http") && !strings.EqualFold(a.Scheme, "https")) {
		return false
	}
	return strings.EqualFold(a.Hostname(), b.Hostname()) && effectiveHTTPPort(a) == effectiveHTTPPort(b)
}

func effectiveHTTPPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// NewDefaultHttpClient 创建 DefaultHttpClient（使用默认超时、启用证书校验）。
// connectTimeoutMs / readTimeoutMs 单位为毫秒，<=0 时回退到默认值。
func NewDefaultHttpClient(connectTimeoutMs, readTimeoutMs int) *DefaultHttpClient {
	return NewDefaultHttpClientWithOptions(connectTimeoutMs, readTimeoutMs, false)
}

// NewDefaultHttpClientWithOptions 创建 DefaultHttpClient，支持自定义超时（毫秒）与是否跳过 TLS 证书校验。
// insecureSkipVerify 仅应在测试/自签名证书的内网联调场景使用，生产环境务必保持 false。
func NewDefaultHttpClientWithOptions(connectTimeoutMs, readTimeoutMs int, insecureSkipVerify bool) *DefaultHttpClient {
	return NewDefaultHttpClientWithConfig(&config.HttpConfiguration{
		ConnectTimeout:      connectTimeoutMs,
		ReadTimeout:         readTimeoutMs,
		UnsafeIgnoreSSLCert: insecureSkipVerify,
	})
}

// NewDefaultHttpClientWithConfig creates a DefaultHttpClient using timeouts, TLS, and proxy settings from cfg.
func NewDefaultHttpClientWithConfig(cfg *config.HttpConfiguration) *DefaultHttpClient {
	client, _ := newDefaultHttpClientWithConfig(cfg, nil, false)
	return client
}

// NewDefaultHttpClientWithConfigE creates a DefaultHttpClient and fails fast if proxy settings are invalid.
func NewDefaultHttpClientWithConfigE(cfg *config.HttpConfiguration) (*DefaultHttpClient, error) {
	return NewDefaultHttpClientWithProxy(cfg, nil)
}

// NewDefaultHttpClientWithProxy 用独立的代理配置构建 HTTP 客户端。
func NewDefaultHttpClientWithProxy(cfg *config.HttpConfiguration, proxy *config.ProxyConfiguration) (*DefaultHttpClient, error) {
	return newDefaultHttpClientWithConfig(cfg, proxy, true)
}

func newDefaultHttpClientWithConfig(cfg *config.HttpConfiguration, proxyConfig *config.ProxyConfiguration, failFast bool) (*DefaultHttpClient, error) {
	var connectTimeoutMs, readTimeoutMs int
	var insecureSkipVerify bool
	if cfg != nil {
		connectTimeoutMs = cfg.ConnectTimeout
		readTimeoutMs = cfg.ReadTimeout
		insecureSkipVerify = cfg.UnsafeIgnoreSSLCert
	}
	if connectTimeoutMs <= 0 {
		connectTimeoutMs = constants.DefaultConnectTimeoutMs
	}
	if readTimeoutMs <= 0 {
		readTimeoutMs = constants.DefaultReadTimeoutMs
	}

	resolved, resolveErr := ResolveProxyConfig(proxyConfig)
	proxy, proxyErr := newProxyFuncFromResolved(resolved, resolveErr)
	if failFast && proxyErr != nil {
		if proxyErr == errInvalidProxyConfig {
			return nil, errors.NewConfigError(constants.InvalidProxyConfiguration, "invalid HTTPS proxy URL", nil)
		}
		return nil, proxyErr
	}

	if proxyErr != nil {
		// 旧构造器无法返回配置错误；禁止静默直连，并在初始化时给出脱敏告警。
		logger.Default().Warn(context.Background(), "invalid HTTPS proxy configuration; HTTPS requests requiring proxy routing will fail", "event", "http.proxy.invalidConfiguration")
	}
	connectTimeout := time.Duration(connectTimeoutMs) * time.Millisecond
	readTimeout := time.Duration(readTimeoutMs) * time.Millisecond

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   connectTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: 0,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureSkipVerify,
		},
		Proxy: proxy,
	}
	return &DefaultHttpClient{
		connectTimeout:     connectTimeout,
		readTimeout:        readTimeout,
		resolvedProxy:      resolved,
		proxyConfigInvalid: proxyErr != nil,
		client: &http.Client{
			Timeout:       0,
			Transport:     transport,
			CheckRedirect: secureCheckRedirect,
		},
	}, nil
}

// ResolvedProxyConfig returns a frozen snapshot of the effective proxy routing configuration
// selected when this client was initialized.
func (c *DefaultHttpClient) ResolvedProxyConfig() *config.ProxyConfiguration {
	if c == nil || c.proxyConfigInvalid {
		return nil
	}
	return c.resolvedProxy.Snapshot()
}

// Snapshot 仅复制生效的代理开关和地址，供后续客户端复用。
func (r ResolvedProxyConfig) Snapshot() *config.ProxyConfiguration {
	enabled := r.UseHttpsProxy
	snapshot := &config.ProxyConfiguration{
		UseHttpsProxy: &enabled,
	}
	if enabled {
		httpsProxy := r.HttpsProxy
		snapshot.HttpsProxy = &httpsProxy
	}
	return snapshot
}

// RequireVerifiedTLS rejects a built-in transport configured to skip peer verification.
func (c *DefaultHttpClient) RequireVerifiedTLS() error {
	if c == nil || c.client == nil {
		return errors.NewConfigError("InvalidHttpClient", "HUMAN authentication requires a configured HTTP client", nil)
	}
	if transport, ok := c.client.Transport.(*http.Transport); ok && transport.TLSClientConfig != nil &&
		transport.TLSClientConfig.InsecureSkipVerify {
		return errors.NewConfigError(constants.HumanTlsVerificationRequired, "HUMAN authentication requires verified HTTPS", nil)
	}
	return nil
}

// WithTracePropagator 注入分布式 trace context 透传器(W3C TraceContext / B3)。
// 注入后,ExecuteContext 在发起请求前把 ctx 中的 trace 上下文写入请求头(traceparent 等),
// 使 SDK 向 token endpoint / IMDS / OIDC provider 的出站请求能关联到宿主的分布式 trace,
// 避免凭证获取这一跳在 IdP 侧断链。
//
// nil 等同于不调用(beta 默认不注入,零回归)。SDK 不内置 OTel 依赖,实现方负责按
// 约定写头;OTel 桥接见 TracePropagator 文档。
//
// Experimental:beta 阶段接入;GA 前若 propagator 接口扩展会保持
// Inject 向后兼容。
func (c *DefaultHttpClient) WithTracePropagator(p TracePropagator) *DefaultHttpClient {
	if p != nil {
		c.propagator = p
	}
	return c
}

// Execute 执行 HTTP 请求，等价于 ExecuteContext(context.Background(), request)。
func (c *DefaultHttpClient) Execute(request *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), request)
}

// ExecuteContext 执行带 context 的 HTTP 请求，ctx 取消/deadline 能中断进行中的网络 IO。
func (c *DefaultHttpClient) ExecuteContext(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, error) {
	resp, _, err := c.executeWithRetryMetadata(ctx, request)
	return resp, err
}

// executeWithRetryMetadata fixes a safe snapshot before reading the body.
func (c *DefaultHttpClient) executeWithRetryMetadata(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	var metadata retry.Metadata
	resp, err := c.executeContext(ctx, request, &metadata)
	return resp, metadata, errors.WithRetryMetadata(err, metadata)
}

func (c *DefaultHttpClient) executeContext(ctx context.Context, request *domain.HttpRequest, metadata *retry.Metadata) (*domain.HttpResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	callerCtx := ctx
	if request == nil {
		return nil, newHTTPFailure(constants.InvalidParameter, "HTTP request is nil", 0, nil)
	}
	connect, read := c.connectTimeout, c.readTimeout
	if connect <= 0 {
		connect = time.Duration(constants.DefaultConnectTimeoutMs) * time.Millisecond
	}
	if read <= 0 {
		read = time.Duration(constants.DefaultReadTimeoutMs) * time.Millisecond
	}
	budgetCtx, cancel := context.WithTimeout(ctx, connect+2*read)
	defer cancel()
	phase := newRequestPhases(cancel, connect, read)
	defer phase.close()
	ctx = httptrace.WithClientTrace(budgetCtx, &httptrace.ClientTrace{
		GetConn:           func(string) { phase.beginConnect() },
		GotConn:           func(httptrace.GotConnInfo) { phase.markGotConn(); phase.advance(1, read) },
		TLSHandshakeStart: func() { phase.markTLSStart() },
		WroteRequest:      func(httptrace.WroteRequestInfo) { phase.advance(2, read) },
	})
	var req *http.Request
	var err error

	fullURL := request.URL
	if len(request.QueryParams) > 0 {
		u, err := url.Parse(request.URL)
		if err != nil {
			return nil, newHTTPFailure(constants.InvalidURL, "Failed to parse request URL", 0, err)
		}
		q := u.Query()
		for k, v := range request.QueryParams {
			for _, val := range v {
				q.Add(k, val)
			}
		}
		u.RawQuery = q.Encode()
		fullURL = u.String()
	}

	var bodyReader io.Reader
	if request.Body != nil {
		switch request.ContentType {
		case enums.ContentTypeForm:
			switch body := request.Body.(type) {
			case url.Values:
				bodyReader = bytes.NewBufferString(body.Encode())
			case string:
				bodyReader = bytes.NewBufferString(body)
			}
		case enums.ContentTypeJson:
			jsonData, err := json.Marshal(request.Body)
			if err != nil {
				return nil, errors.NewEncodingError(constants.EncodeFailed, "Failed to marshal JSON body", protectHTTPFailure(err))
			}
			bodyReader = bytes.NewBuffer(jsonData)
		default:
			if strBody, ok := request.Body.(string); ok {
				bodyReader = bytes.NewBufferString(strBody)
			}
		}
	}

	req, err = http.NewRequestWithContext(ctx, string(request.Method), fullURL, bodyReader)
	if err != nil {
		return nil, newHTTPFailure(constants.ClientError, "Failed to create HTTP request", 0, err)
	}

	// Apply explicit headers before constructing the default User-Agent. This
	// avoids collecting hostname metadata when a configured/explicit UA omits it.
	for k, v := range request.Headers {
		if strings.EqualFold(k, constants.HeaderUserAgent) {
			continue
		}
		req.Header.Set(k, v)
	}
	if explicitUA, hasExplicit := resolveExplicitUserAgent(request.Headers); hasExplicit && explicitUA != "" {
		req.Header.Set(constants.HeaderUserAgent, explicitUA)
	} else {
		req.Header.Set(constants.HeaderUserAgent, BuildUserAgent())
	}

	if request.ContentType != "" {
		switch request.ContentType {
		case enums.ContentTypeForm:
			req.Header.Set(constants.HeaderContentType, constants.ContentTypeFormUrlEncoded)
		case enums.ContentTypeJson:
			req.Header.Set(constants.HeaderContentType, constants.ContentTypeJson)
		case enums.ContentTypeXml:
			req.Header.Set(constants.HeaderContentType, constants.ContentTypeXml)
		}
	}

	// 注入分布式 trace context(若宿主配置):把 ctx 中的 traceparent/tracestate 等
	// 写入请求头,使出站请求关联到宿主 trace。beta 默认不注入(propagator==nil)。
	// 放在所有 header 设置之后、Do 之前,确保 propagator 看到最终请求头。
	if c.propagator != nil {
		c.propagator.Inject(callerCtx, req.Header)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		usedProxy := isProxyConnectError(err)
		beforeTLS := !phase.hasGotConn() && phase.tlsHandshakesStarted() == 0
		if transport, ok := c.client.Transport.(*http.Transport); ok && transport.Proxy != nil && !phase.hasGotConn() {
			if proxyURL, proxyErr := transport.Proxy(req); proxyURL != nil || proxyErr != nil {
				usedProxy = true
				// HTTPS 代理的第一次握手属于代理，第二次才属于目标服务。
				if proxyURL != nil && strings.EqualFold(proxyURL.Scheme, "https") {
					beforeTLS = phase.tlsHandshakesStarted() < 2
				}
			}
		}
		if code := phase.timeoutCode(); code != "" {
			if code == constants.ConnectTimeOut && usedProxy && beforeTLS {
				return nil, newHTTPFailure(constants.ProxyConnectError, "Proxy connection timed out", 0, context.DeadlineExceeded)
			}
			return nil, newHTTPFailure(code, "HTTP phase deadline exceeded", 0, context.DeadlineExceeded)
		}
		return nil, classifyHttpErrorWithContext(err, usedProxy, beforeTLS)
	}
	defer resp.Body.Close()
	wall, mono := time.Now, internalretry.MonotonicNow
	if c.wallNow != nil {
		wall = c.wallNow
	}
	if c.monotonicNow != nil {
		mono = c.monotonicNow
	}
	*metadata = internalretry.Parse(resp.StatusCode, resp.Header, wall(), mono())

	// LimitReader 封顶防超大响应拖垮内存；多读 1 字节判断是否被截断，超限直接返回错误不返回部分体。
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize+1))
	if err != nil {
		if code := phase.timeoutCode(); code != "" {
			return nil, responseBodyFailure(resp, newHTTPFailure(code, "HTTP phase deadline exceeded", resp.StatusCode, context.DeadlineExceeded))
		}
		return nil, responseBodyFailure(resp, classifyReadBodyError(err, resp.StatusCode))
	}
	if int64(len(body)) > maxResponseBodySize {
		return nil, responseBodyFailure(resp, newHTTPFailure(
			constants.ResponseTooLarge,
			fmt.Sprintf("response body exceeds %d-byte limit (got %d bytes)", maxResponseBodySize, len(body)),
			resp.StatusCode,
			nil,
		))
	}

	httpResp := &domain.HttpResponse{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       body,
	}

	return httpResp, nil
}

func (c *DefaultHttpClient) Get(rawURL string, headers map[string]string) (*domain.HttpResponse, error) {
	request := &domain.HttpRequest{
		Method:  enums.HttpMethodGet,
		URL:     rawURL,
		Headers: headers,
	}
	return c.Execute(request)
}

func (c *DefaultHttpClient) Post(rawURL string, headers map[string]string, body interface{}) (*domain.HttpResponse, error) {
	request := &domain.HttpRequest{
		Method:      enums.HttpMethodPost,
		URL:         rawURL,
		Headers:     headers,
		Body:        body,
		ContentType: enums.ContentTypeJson,
	}
	return c.Execute(request)
}

// CloseIdleConnections 释放底层 Transport 持有的空闲 TCP 连接，
// 供 factory Reset 调用避免泄漏；调用后 client 仍可用，新连接按需建立。
func (c *DefaultHttpClient) CloseIdleConnections() {
	c.client.CloseIdleConnections()
}

func isProxyConnectError(err error) bool {
	var opErr *net.OpError
	return stderrors.As(err, &opErr) && opErr.Op == "proxyconnect"
}

// classifyHttpError 把 client.Do 返回的错误按根因归类为具体错误码。
// 原实现一律标为 ConnectTimeOut，DNS/TLS/RST/EOF 全被误标，导致排查方向错误
// （TLS 证书错误重试无意义、DNS 故障应查网络而非超时）。
// 分类优先级（从最具体到最通用）：proxy 配置错误 → context 取消 → 代理连接 → TLS（x509 证书校验 / tls.RecordHeader）→ DNS → RST → 超时 → 兜底。
// Go 1.18 约束：tls.CertificateVerificationError (1.20) 不可用，退回 x509 错误类型断言。
func classifyHttpError(err error) error {
	return classifyHttpErrorWithContext(err, false, false)
}

func classifyHttpErrorWithContext(err error, usedProxy, beforeTLS bool) error {
	var cfgErr *errors.ConfigError
	if stderrors.As(err, &cfgErr) {
		return cfgErr
	}
	if stderrors.Is(err, errInvalidProxyConfig) {
		return newHTTPFailure(constants.ProxyError, "Invalid proxy configuration", 0, err)
	}
	if stderrors.Is(err, context.Canceled) {
		return newHTTPFailure(constants.ClientError, "request cancelled by context", 0, err)
	}
	if isProxyConnectError(err) || (usedProxy && beforeTLS) {
		var netErr net.Error
		if stderrors.As(err, &netErr) && netErr.Timeout() {
			return newHTTPFailure(constants.ProxyConnectError, "Proxy connection timed out", 0, err)
		}
		return newHTTPFailure(constants.ProxyError, "Proxy connection or tunnel negotiation failed", 0, err)
	}
	if stderrors.Is(err, context.DeadlineExceeded) {
		return newHTTPFailure(constants.ConnectTimeOut, "request deadline exceeded", 0, err)
	}

	// x509 三个错误类型 Error() 用值接收器，实际返回值类型，stderrors.As 目标也须用值类型。
	var unknownAuthErr x509.UnknownAuthorityError
	var certInvalidErr x509.CertificateInvalidError
	var hostnameErr x509.HostnameError
	if stderrors.As(err, &unknownAuthErr) || stderrors.As(err, &certInvalidErr) || stderrors.As(err, &hostnameErr) {
		return newHTTPFailure(constants.TlsHandshakeFailed, "TLS certificate verification failed", 0, err)
	}

	// tls.RecordHeaderError：目标端点返回了非 TLS 数据（如 HTTPS 端口实际服务 HTTP），
	// 导致 TLS 握手在读取 record header 阶段失败。归为 TlsHandshakeFailed 而非兜底 ClientError。
	var recordHeaderErr tls.RecordHeaderError
	if stderrors.As(err, &recordHeaderErr) || strings.Contains(err.Error(), "remote error: tls:") {
		return newHTTPFailure(constants.TlsHandshakeFailed, "TLS handshake failed", 0, err)
	}

	var opErr *net.OpError
	if stderrors.As(err, &opErr) {
		if opErr.Op == "dial" {
			var dnsErr *net.DNSError
			if stderrors.As(err, &dnsErr) {
				return newHTTPFailure(constants.DnsLookupFailed, "DNS resolution failed", 0, err)
			}
			if stderrors.Is(opErr.Err, syscall.ECONNREFUSED) {
				return newHTTPFailure(constants.ConnectionRefused, "connection refused", 0, err)
			}
			if isConnectionReset(opErr.Err) {
				return newHTTPFailure(constants.ConnectionReset, "connection reset by peer", 0, err)
			}
			var netErr net.Error
			if stderrors.As(err, &netErr) && netErr.Timeout() {
				return newHTTPFailure(constants.ConnectTimeOut, "connection timed out", 0, err)
			}
			return newHTTPFailure(constants.ConnectError, "connection failed", 0, err)
		}
		// Transport.Do can encounter RST while reading response headers or
		// writing a request, before the response-body classifier is reached.
		if isConnectionReset(opErr.Err) {
			return newHTTPFailure(constants.ConnectionReset, "connection reset by peer", 0, err)
		}
		var netErr net.Error
		if stderrors.As(err, &netErr) && netErr.Timeout() {
			return newHTTPFailure(constants.ConnectTimeOut, "connection timed out", 0, err)
		}
	}

	var netErr net.Error
	if stderrors.As(err, &netErr) && netErr.Timeout() {
		return newHTTPFailure(constants.ConnectTimeOut, "network operation timed out", 0, err)
	}

	return newHTTPFailure(constants.ClientError, "HTTP request failed", 0, err)
}

// classifyReadBodyError 对 io.ReadAll 返回的错误做精确分类。
// context.Canceled 是调用方主动取消，映射为 ClientError 而非 ReadTimeOut，避免误导重试。
func classifyReadBodyError(err error, statusCode int) *errors.HttpError {
	if stderrors.Is(err, context.Canceled) {
		return newHTTPFailure(constants.ClientError, "read cancelled by context", statusCode, err)
	}
	if stderrors.Is(err, context.DeadlineExceeded) {
		return newHTTPFailure(constants.ReadTimeOut, "read deadline exceeded", statusCode, err)
	}
	if stderrors.Is(err, io.ErrUnexpectedEOF) || stderrors.Is(err, io.EOF) {
		return newHTTPFailure(constants.ResponseTruncated, "response body truncated", statusCode, err)
	}
	if isConnectionReset(err) {
		return newHTTPFailure(constants.ConnectionReset, "connection reset while reading response", statusCode, err)
	}
	var netErr net.Error
	if stderrors.As(err, &netErr) && netErr.Timeout() {
		return newHTTPFailure(constants.ReadTimeOut, "read timed out", statusCode, err)
	}
	// 兜底归为 ClientError，避免未知读错误被误标为超时导致误导重试。
	return newHTTPFailure(constants.ClientError, "failed to read response body", statusCode, err)
}

// isConnectionReset 精确匹配 ECONNRESET/EPIPE 而非任意 syscall.Errno。
// 原实现用 errors.As(*syscall.Errno) 会匹配 ETIMEDOUT/ECONNREFUSED 等，
// 导致读取超时被误分类为 ConnectionReset (F-01 修复)。
func isConnectionReset(err error) bool {
	if err == nil {
		return false
	}
	if stderrors.Is(err, syscall.ECONNRESET) || stderrors.Is(err, syscall.EPIPE) {
		return true
	}
	// 字符串兜底：不同平台/Go 版本的包装层可能未暴露结构化类型。
	msg := err.Error()
	return strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe")
}
