package credential

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

type IDaaSTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IdToken      string `json:"id_token,omitempty"`

	// ReceivedAt 记录接收时间，用于计算是否即将过期
	ReceivedAt time.Time `json:"-"`

	ExpiresAt       *int64 `json:"expires_at,omitempty"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`

	// normalized prevents a cached/plugin response from acquiring a new lifetime.
	normalized bool
}

// Clone returns an independent response, including its optional deadline.
func (r *IDaaSTokenResponse) Clone() *IDaaSTokenResponse {
	if r == nil {
		return nil
	}
	result := *r
	if r.ExpiresAt != nil {
		expiry := *r.ExpiresAt
		result.ExpiresAt = &expiry
	}
	return &result
}

// MarshalJSON 自定义序列化：time.Time 零值 .Unix() 会产生大负数，零值时省略
// received_at 字段，由 UnmarshalJSON 回退到 time.Now()。
func (r *IDaaSTokenResponse) MarshalJSON() ([]byte, error) {
	type Alias IDaaSTokenResponse
	var receivedAt int64
	if !r.ReceivedAt.IsZero() {
		receivedAt = r.ReceivedAt.Unix()
	}
	return json.Marshal(&struct {
		*Alias
		ReceivedAt int64 `json:"received_at,omitempty"`
	}{
		Alias:      (*Alias)(r),
		ReceivedAt: receivedAt,
	})
}

// UnmarshalJSON 自定义 JSON 反序列化
func (r *IDaaSTokenResponse) UnmarshalJSON(data []byte) error {
	type Alias IDaaSTokenResponse
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if raw, present := fields["expires_at"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.NewCredentialError(constants.InvalidExpiresAt, "expires_at must be a Unix timestamp when provided", nil)
	}
	var decoded Alias
	aux := &struct {
		*Alias
		ReceivedAt int64 `json:"received_at,omitempty"`
	}{
		Alias: &decoded,
	}

	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}
	*r = IDaaSTokenResponse(decoded)

	if aux.ReceivedAt > 0 {
		r.ReceivedAt = time.Unix(aux.ReceivedAt, 0)
	} else {
		r.ReceivedAt = time.Now()
	}

	return nil
}

// WillSoonExpire 判断令牌是否即将过期
// threshold: 提前多少秒认为即将过期
func (r *IDaaSTokenResponse) WillSoonExpire(thresholdSeconds int64) bool {
	if r.ExpiresIn <= 0 {
		return true
	}
	// SE与 cache.NewRefreshResult 一致,超大 expires_in 在 int64 纳秒乘法下会溢出
	// 回绕为负值。这里用 util.DurationFromSeconds 钳位换算,避免 expiryTime 计算错误。
	expiryTime := r.ExpirationTime()
	thresholdTime := time.Now().Add(util.DurationFromSeconds(thresholdSeconds))
	return !thresholdTime.Before(expiryTime)
}

func (r *IDaaSTokenResponse) GetAccessToken() string {
	return r.AccessToken
}

func (r *IDaaSTokenResponse) GetTokenType() string {
	return r.TokenType
}

func (r *IDaaSTokenResponse) GetExpiresIn() int64 {
	return r.ExpiresIn
}

func (r *IDaaSTokenResponse) GetScope() string {
	return r.Scope
}

func (r *IDaaSTokenResponse) GetRefreshToken() string {
	return r.RefreshToken
}

// GetExpiresAt returns Unix seconds, or zero when ExpiresAt is absent.
// Inspect ExpiresAt itself to distinguish absence from an explicitly supplied zero.
func (r *IDaaSTokenResponse) GetExpiresAt() int64 {
	if r.ExpiresAt == nil {
		return 0
	}
	return *r.ExpiresAt
}

func (r *IDaaSTokenResponse) GetIssuedTokenType() string {
	return r.IssuedTokenType
}

// ExpirationTime is the same absolute deadline used by the Core token cache.
func (r *IDaaSTokenResponse) ExpirationTime() time.Time {
	if r.ExpiresAt != nil {
		return time.Unix(*r.ExpiresAt, 0)
	}
	return r.ReceivedAt.Add(util.DurationFromSeconds(r.ExpiresIn))
}

// Normalize validates a response and computes its conservative deadline once.
// requestStartedAt is taken before HTTP/plugin work; receivedAt is the delivery
// clock. Repeated normalization preserves the existing absolute expiry; the Core
// plugin boundary additionally bounds it by the invocation's start time.
func (r *IDaaSTokenResponse) Normalize(requestStartedAt, receivedAt time.Time) error {
	if r == nil {
		return errors.NewCredentialError(constants.InvalidTokenResponse, "token response is nil", nil)
	}
	if err := r.ValidateLocalToken(); err != nil {
		return err
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now()
	}
	if r.normalized {
		if !receivedAt.Before(r.ExpirationTime()) {
			return errors.NewCredentialError(constants.InvalidExpiresAt, "token has expired before delivery", nil)
		}
		r.TokenType = "Bearer"
		return nil
	}
	if requestStartedAt.IsZero() {
		requestStartedAt = receivedAt
	}
	expiry := requestStartedAt.Add(util.DurationFromSeconds(r.ExpiresIn)).Truncate(time.Second)
	if r.ExpiresAt != nil {
		absolute := time.Unix(*r.ExpiresAt, 0)
		if *r.ExpiresAt <= 0 || !receivedAt.Before(absolute) {
			return errors.NewCredentialError(constants.InvalidExpiresAt, "expires_at must be a future Unix timestamp", nil)
		}
		if absolute.Before(expiry) {
			expiry = absolute
		}
	}
	if !receivedAt.Before(expiry) {
		return errors.NewCredentialError(constants.InvalidExpiresAt, "token has expired before delivery", nil)
	}
	unix := expiry.Unix()
	r.ExpiresAt = &unix
	r.TokenType = "Bearer"
	if r.ReceivedAt.IsZero() {
		r.ReceivedAt = receivedAt
	}
	r.normalized = true
	return nil
}

// ValidateLocalToken 校验 token endpoint 响应的基本完整性：
// access_token 非空（RFC 6749）、token_type 必须为 Bearer（SDK 不支持其他类型）。
// refresh_token / id_token 可选，不强制非空。
func (r *IDaaSTokenResponse) ValidateLocalToken() error {
	if strings.TrimSpace(r.AccessToken) == "" {
		return errors.NewCredentialError(
			constants.AccessTokenNotFound,
			"access_token is missing or empty in token response",
			nil,
		)
	}
	if !strings.EqualFold(r.TokenType, "Bearer") {
		return errors.NewCredentialError(
			constants.InvalidTokenType,
			"token_type must be \"Bearer\"",
			nil,
		)
	}
	// expires_in 非正数会导致退化缓存（立即过期 → 刷新风暴）。
	// 在本地校验阶段拦截，避免退化值进入缓存层。
	if r.ExpiresIn <= 0 {
		return errors.NewCredentialError(
			constants.InvalidExpiresIn,
			"expires_in must be a positive integer, got: "+strconv.FormatInt(r.ExpiresIn, 10),
			nil,
		)
	}
	return nil
}

// String 返回脱敏摘要，避免 %v/fmt.Println 把凭证明文落日志。
// 敏感值只保留字节长度，不暴露前缀或可用于离线枚举的摘要。
//
// TokenType/Scope 来自服务端响应,若含换行/控制字符会伪造额外日志行
// (log injection)。sanitizeForLog 将控制字符替换为可视转义,防止行注入。
func (r IDaaSTokenResponse) String() string {
	return "IDaaSCredential{type=" + sanitizeForLog(r.TokenType) +
		", tok=" + logger.Redact(r.AccessToken) +
		", rtok=" + logger.Redact(r.RefreshToken) +
		", exp=" + strconv.FormatInt(r.ExpiresIn, 10) +
		", scope=" + sanitizeForLog(r.Scope) + "}"
}

// GoString also protects Go-syntax formatting (%#v), for both values and pointers.
func (r IDaaSTokenResponse) GoString() string {
	return r.String()
}

// sanitizeForLog 把字符串中的控制字符（换行、制表符、其他 C0 控制字符）替换为
// 可视转义形式,防止服务端响应中的恶意控制字符伪造额外日志行(log injection)。
// 返回的值只用于日志/错误消息摘要,不参与协议逻辑。
func sanitizeForLog(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString("\\n")
		case r == '\r':
			b.WriteString("\\r")
		case r == '\t':
			b.WriteString("\\t")
		case r < 0x20 || r == 0x7f:
			b.WriteString("?")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
