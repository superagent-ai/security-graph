package integration_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/superagent-ai/security-graph/internal/engine"
	"github.com/superagent-ai/security-graph/internal/server"
	"github.com/superagent-ai/security-graph/pkg/postgres"
	"github.com/superagent-ai/security-graph/pkg/superagent"
)

// App MCP OAuth sessions reach Graph with the App's five-minute sg_gateway_
// credential. The App issues it through its own database function, only for a
// valid OAuth grant; Graph rechecks ownership and attributes writes to the user.
func TestGatewayOAuthSessionMCPWorkflow(t *testing.T) {
	url := os.Getenv("TEST_APP_DATABASE_URL")
	if url == "" {
		t.Skip("requires disposable PostgreSQL with the App schema")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil || !strings.Contains(cfg.ConnConfig.Database, "test") {
		t.Fatal("requires explicitly disposable test database")
	}
	ctx := context.Background()
	db, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = superagent.Enable(ctx, db); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	org, user, clientID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO auth.users(id,email) VALUES($1,$2)`, user, "gateway-"+user+"@example.test")
	defer db.Pool.Exec(ctx, `DELETE FROM auth.users WHERE id=$1`, user)
	exec(`INSERT INTO public.organizations(id,name,slug) VALUES($1,'Gateway fixture',$2)`, org, org)
	defer db.Pool.Exec(ctx, `DELETE FROM public.organizations WHERE id=$1`, org)
	exec(`INSERT INTO public.organization_members(organization_id,user_id,role) VALUES($1,$2,'owner')`, org, user)
	exec(`INSERT INTO public.mcp_oauth_grants(user_id,client_id,organization_id) VALUES($1,$2,$3)`, user, clientID, org)
	report, findingID := uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO public.repository_red_team_reports(id,organization_id,repo) VALUES($1,$2,$3)`, report, org, "https://github.com/example/"+org)
	exec(`INSERT INTO public.repository_red_team_advisories(id,report_id,title,description,cvss_vector,weakness) VALUES($1,$2,'Gateway fixture','OAuth session read','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','CWE-78')`, findingID, report)

	issue := func() (string, string) {
		t.Helper()
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		token := "sg_gateway_" + hex.EncodeToString(b)
		h := sha256.Sum256([]byte(token))
		hash := hex.EncodeToString(h[:])
		var issued string
		if err := db.Pool.QueryRow(ctx, `SELECT public.security_graph_issue_gateway_access($1,$2,$3,'Gateway Fixture')::text`, hash, user, clientID).Scan(&issued); err != nil {
			t.Fatal(err)
		}
		if issued != org {
			t.Fatalf("credential issued for %s, want %s", issued, org)
		}
		return token, hash
	}
	api := httptest.NewServer(server.Handler(&engine.Engine{Store: db}, db, "gateway-integration"))
	defer api.Close()
	read := map[string]any{"intent": "Read finding over an OAuth session.", "finding_id": findingID}

	token, hash := issue()
	c := client{api.URL, token}
	if f := c.record(t, "get_finding", read); f.ID != findingID {
		t.Fatalf("read %s, want %s", f.ID, findingID)
	}
	comment := writeArgs()
	comment["finding_id"], comment["body"] = findingID, "Reviewed from an OAuth session."
	if out := c.call(t, "create_finding_comment", comment); out.Result.IsError || len(out.Error) > 0 {
		t.Fatalf("create_finding_comment: %s %s", out.Error, out.Result.Content)
	}
	var authorType, authorID, authorName string
	if err := db.Pool.QueryRow(ctx, `SELECT author_type,author_id::text,author_name FROM public.finding_comments WHERE repository_advisory_id=$1`, findingID).Scan(&authorType, &authorID, &authorName); err != nil {
		t.Fatal(err)
	}
	if authorType != "user" || authorID != user || authorName != "Gateway Fixture" {
		t.Fatalf("comment author = %s/%s/%s, want user/%s/Gateway Fixture", authorType, authorID, authorName, user)
	}

	rejected := func(token, why string) {
		t.Helper()
		if _, err := (client{api.URL, token}).rpc("tools/call", map[string]any{"name": "get_finding", "arguments": read}); err == nil {
			t.Fatalf("%s: credential was accepted", why)
		}
	}
	exec(`UPDATE public.organization_members SET role='member' WHERE organization_id=$1 AND user_id=$2`, org, user)
	rejected(token, "demoted owner")
	exec(`UPDATE public.organization_members SET role='owner' WHERE organization_id=$1 AND user_id=$2`, org, user)
	exec(`SELECT public.security_graph_revoke_gateway_access($1)`, hash)
	rejected(token, "revoked credential")
	rejected("sg_gateway_"+strings.Repeat("z", 64), "malformed credential")

	// Only a grant for an organization the user owns yields a credential.
	exec(`DELETE FROM public.mcp_oauth_grants WHERE user_id=$1`, user)
	h := sha256.Sum256([]byte("sg_gateway_" + strings.Repeat("0", 64)))
	if _, err := db.Pool.Exec(ctx, `SELECT public.security_graph_issue_gateway_access($1,$2,$3,'Gateway Fixture')`, hex.EncodeToString(h[:]), user, clientID); err == nil {
		t.Fatal("issued a credential without an OAuth grant")
	}
}
