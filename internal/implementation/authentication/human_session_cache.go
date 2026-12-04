package authentication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// humanSessionCache binds persisted credentials to their request context.
// Legacy token-only files are ignored because their ownership is ambiguous.
type humanSessionCache struct {
	InstanceID                  string                         `json:"instance_id"`
	ClientID                    string                         `json:"client_id"`
	TokenEndpoint               string                         `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string                         `json:"device_authorization_endpoint"`
	Scope                       string                         `json:"requested_scope"`
	SessionID                   string                         `json:"session_id,omitempty"`
	Token                       *credential.IDaaSTokenResponse `json:"token"`
}

func (c *humanSessionCache) UnmarshalJSON(data []byte) error {
	type cacheFields humanSessionCache
	var decoded struct {
		cacheFields
		Token json.RawMessage `json:"token"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if decoded.Token != nil {
		if err := json.Unmarshal(decoded.Token, &decoded.cacheFields.Token); err != nil {
			return err
		}
	}
	if token := decoded.cacheFields.Token; token != nil {
		var timing struct {
			ReceivedAt *int64 `json:"received_at"`
		}
		if err := json.Unmarshal(decoded.Token, &timing); err != nil {
			return err
		}
		// Token responses default to the current time. Cached tokens need the stored receipt time.
		if timing.ReceivedAt == nil || *timing.ReceivedAt <= 0 {
			token.ReceivedAt = time.Time{}
		}
	}
	*c = humanSessionCache(decoded.cacheFields)
	return nil
}

const humanCacheMaxBytes = 1 << 20

func (p *HumanFederatedOidcTokenProvider) cacheIdentity() humanSessionCache {
	return humanSessionCache{
		InstanceID: p.instanceId, ClientID: p.clientId, TokenEndpoint: p.tokenEndpoint,
		DeviceAuthorizationEndpoint: p.deviceAuthorizationEndpoint,
		Scope:                       util.CanonicalizeScope(p.scope),
	}
}

func (p *HumanFederatedOidcTokenProvider) cacheFilename() string {
	identity, _ := json.Marshal(p.cacheIdentity()) // The identity contains only strings and a nil token.
	sum := sha256.Sum256(identity)
	return "go-" + hex.EncodeToString(sum[:]) + ".json"
}

func (p *HumanFederatedOidcTokenProvider) writeToLocalCache(ctx context.Context, token *credential.IDaaSTokenResponse) {
	p.writeSessionIf(ctx, token, nil)
}

func (p *HumanFederatedOidcTokenProvider) writeSessionIf(ctx context.Context, token *credential.IDaaSTokenResponse, matches func() bool) {
	if p.localHumanCachePath == "" {
		return
	}
	session := p.cacheIdentity()
	session.SessionID = p.sessionID
	session.Token = token
	data, err := json.Marshal(session)
	if err != nil {
		logger.Default().Warn(context.Background(), "marshal token failed",
			"event", "human.cache_write")
		return
	}
	if err := writePrivateHumanCacheIf(ctx, p.localHumanCachePath, data, matches); err != nil {
		logger.Default().Warn(context.Background(), "unable to persist private human session",
			"event", "human.cache_write")
	}
}
