package superagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/superagent-ai/security-graph/pkg/postgres"
	"github.com/superagent-ai/security-graph/pkg/storage"
)

const gatewayPrefix = "sg_gateway_"

// authenticateGateway accepts the App's five-minute credential for an MCP
// OAuth session. The App issues it only while the user's OAuth grant resolves
// to an organization they own; ownership is rechecked here on every request.
// The session acts as that user with the same organization-wide access as an
// organization API key.
func (a *Adapter) authenticateGateway(ctx context.Context, s *postgres.Store, token string) (storage.Principal, error) {
	var p storage.Principal
	if len(token) != len(gatewayPrefix)+64 {
		return p, storage.ErrForbidden
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(token, gatewayPrefix)); err != nil {
		return p, storage.ErrForbidden
	}
	h := sha256.Sum256([]byte(token))
	var user string
	err := s.Pool.QueryRow(ctx, `SELECT c.organization_id::text,c.user_id::text,c.actor_name
 FROM security_graph.gateway_access_tokens c WHERE c.token_hash=$1 AND c.expires_at>now()
 AND EXISTS(SELECT 1 FROM public.organization_members m WHERE m.organization_id=c.organization_id AND m.user_id=c.user_id AND m.role='owner')`, hex.EncodeToString(h[:])).Scan(&p.OrganizationID, &user, &p.ActorName)
	if err != nil {
		return storage.Principal{}, storage.ErrForbidden
	}
	p.ActorID = "user:" + user
	p.AllAssets = true
	p.Scopes = []string{"read", "submit", "disposition", "graph:write", "export"}
	p.AssetIDs = []string{}
	return p, nil
}
