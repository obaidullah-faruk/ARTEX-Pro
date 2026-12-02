package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestCyberspaceDiscoveryCapabilities(t *testing.T) {
	want := map[string]bool{
		"fofa": true, "hunter_qax": true, "quake_360": true, "shodan": true,
		"zoomeye": true, "virustotal": true, "chaos": true, "securitytrails": true,
	}
	for _, provider := range cyberspaceProviders {
		capabilities := cyberspaceDiscoveryCapabilities(provider.id)
		if len(capabilities) == 0 && want[provider.id] {
			t.Errorf("provider %q has no discovery capability", provider.id)
		}
		if len(capabilities) > 0 && !cyberspaceSubdomainDiscoverySupported(provider.id) {
			t.Errorf("provider %q advertises discovery without an implementation", provider.id)
		}
	}
	if cyberspaceSubdomainDiscoverySupported("unknown") || cyberspaceSubdomainDiscoverySupported("hunter_how") {
		t.Fatal("unsupported provider was marked as a subdomain discovery source")
	}
	if got := cyberspaceDiscoveryCapabilities("fofa"); !reflect.DeepEqual(got, []string{"子域名", "ICP备案主体", "证书持有者组织", "域名/IP 被动服务标题/协议/端口/服务端"}) {
		t.Fatalf("FOFA capabilities = %v", got)
	}
	for _, providerID := range []string{"hunter_qax", "quake_360", "zoomeye", "virustotal", "chaos", "securitytrails"} {
		if got := cyberspaceDiscoveryCapabilities(providerID); !reflect.DeepEqual(got, []string{"子域名"}) {
			t.Errorf("provider %q capabilities = %v, want implemented subdomain lookup only", providerID, got)
		}
	}
	if got := cyberspaceDiscoveryCapabilities("shodan"); !reflect.DeepEqual(got, []string{"子域名", "公网 IP 被动 Web 服务记录"}) {
		t.Errorf("Shodan capabilities = %v, want implemented subdomain and IP service lookup", got)
	}
}

func TestCyberspaceFOFAOrganizationRequest(t *testing.T) {
	provider, ok := cyberspaceProviderByID("fofa")
	if !ok {
		t.Fatal("FOFA provider fixture is missing")
	}
	query := `cert.subject.org="Example Org"`
	req, err := newCyberspaceFOFAOrganizationRequest(context.Background(), provider, query, "synthetic-api-key", "")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(req.URL.Query().Get("qbase64"))
	if err != nil || string(decoded) != query {
		t.Fatalf("FOFA query = %q, err=%v", decoded, err)
	}
	if req.URL.Query().Get("fields") != "domain,icp,cert.subject.org,cert.subject.cn" || req.URL.Query().Get("size") != strconv.Itoa(cyberspaceDiscoveryPageSize) {
		t.Fatal("FOFA identity search omitted matching evidence fields or its result limit")
	}
}

func TestMergeFOFAIdentityRowsRequiresExactEvidenceAndMergesRelations(t *testing.T) {
	owned := []cyberspaceOwnedDomain{}
	indices := map[string]int{}
	mergeFOFAIdentityRows(&owned, indices, cyberspaceFixtureDomain, "icp", "ICP备案号 A-123", [][]string{
		{"unit-owned.net", "ICP备案号 A-123", "Different Org", ""},
		{"false-positive.net", "ICP备案号 A-123-OTHER", "Different Org", ""},
		{"unit-owned.net", "", "Example Org", ""},
	})
	mergeFOFAIdentityRows(&owned, indices, cyberspaceFixtureDomain, "certificate_subject_org", "Example Org", [][]string{
		{"unit-owned.net", "", "Example Org", ""},
		{"false-positive.net", "", "Example Organization", ""},
	})
	if len(owned) != 1 || owned[0].domain != "unit-owned.net" {
		t.Fatalf("accepted FOFA identity results = %+v", owned)
	}
	if !reflect.DeepEqual(owned[0].evidence, []string{"certificate_subject_org_match", "icp_match"}) {
		t.Fatalf("merged ownership evidence = %v", owned[0].evidence)
	}
	if owned[0].relation != "certificate_subject_org,icp" || owned[0].icp != "ICP备案号 A-123" {
		t.Fatalf("merged identity relation = %+v", owned[0])
	}
}

func TestCyberspaceSubdomainDiscoveryRequestBuilders(t *testing.T) {
	target := cyberspaceFixtureDomain
	key := "synthetic-api-key"
	cases := []struct {
		providerID string
		host       string
		method     string
	}{
		{providerID: "fofa", host: "fofa.info", method: http.MethodGet},
		{providerID: "hunter_qax", host: "hunter.qianxin.com", method: http.MethodGet},
		{providerID: "quake_360", host: "quake.360.net", method: http.MethodPost},
		{providerID: "shodan", host: "api.shodan.io", method: http.MethodGet},
		{providerID: "zoomeye", host: "api.zoomeye.ai", method: http.MethodPost},
		{providerID: "virustotal", host: "www.virustotal.com", method: http.MethodGet},
		{providerID: "chaos", host: "dns.projectdiscovery.io", method: http.MethodGet},
		{providerID: "securitytrails", host: "api.securitytrails.com", method: http.MethodGet},
	}
	for _, tc := range cases {
		t.Run(tc.providerID, func(t *testing.T) {
			provider, ok := cyberspaceProviderByID(tc.providerID)
			if !ok {
				t.Fatal("provider fixture is missing")
			}
			req, err := newCyberspaceSubdomainDiscoveryRequest(context.Background(), provider, target, key, "synthetic@example.invalid", zoomEyeGlobal)
			if err != nil {
				t.Fatal(err)
			}
			if req.URL.Host != tc.host || req.Method != tc.method {
				t.Fatalf("request host/method = %q/%q, want %q/%q", req.URL.Host, req.Method, tc.host, tc.method)
			}
			if req.Header.Get("Accept") != "application/json" {
				t.Fatal("request does not ask for JSON")
			}

			switch tc.providerID {
			case "chaos":
				if req.URL.Path != "/dns/"+target+"/subdomains" || req.Header.Get("Authorization") != key {
					t.Fatal("Chaos request is missing its target or credential")
				}
			case "shodan":
				if req.URL.Path != "/dns/domain/"+target || req.URL.Query().Get("key") != key {
					t.Fatal("Shodan request is missing its target or credential")
				}
			case "fofa":
				query, err := base64.StdEncoding.DecodeString(req.URL.Query().Get("qbase64"))
				if err != nil || string(query) != `domain="`+target+`"` || req.URL.Query().Get("key") != key || req.URL.Query().Get("email") != "synthetic@example.invalid" || req.URL.Query().Get("fields") != "domain,title,port,protocol,server" {
					t.Fatal("FOFA request is missing its target or credentials")
				}
			case "hunter_qax":
				query, err := base64.URLEncoding.DecodeString(req.URL.Query().Get("search"))
				if err != nil || string(query) != `domain="`+target+`"` || req.URL.Query().Get("api-key") != key {
					t.Fatal("Hunter request is missing its target or credential")
				}
			case "quake_360":
				if req.Header.Get("X-QuakeToken") != key {
					t.Fatal("Quake request is missing its credential")
				}
				var body struct {
					Query string `json:"query"`
					Size  int    `json:"size"`
				}
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.Query != `domain:"`+target+`"` || body.Size != cyberspaceDiscoveryPageSize {
					t.Fatal("Quake request is missing its target or result limit")
				}
			case "zoomeye":
				if req.Header.Get("API-KEY") != key {
					t.Fatal("ZoomEye request is missing its credential")
				}
				var body struct {
					Query    string `json:"qbase64"`
					PageSize int    `json:"pagesize"`
				}
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.PageSize != cyberspaceDiscoveryPageSize {
					t.Fatal("ZoomEye request is missing its result limit")
				}
				query, err := base64.StdEncoding.DecodeString(body.Query)
				if err != nil || string(query) != `domain="`+target+`"` {
					t.Fatal("ZoomEye request is missing its target")
				}
			case "virustotal":
				if req.URL.Path != "/api/v3/domains/"+target+"/subdomains" || req.URL.Query().Get("limit") != "40" || req.Header.Get("x-apikey") != key {
					t.Fatal("VirusTotal request is missing its target, limit, or credential")
				}
			case "securitytrails":
				if req.URL.Path != "/v1/domain/"+target+"/subdomains" || req.Header.Get("APIKEY") != key || req.URL.Query().Has("apikey") {
					t.Fatal("SecurityTrails request is missing its target or credential")
				}
			}
		})
	}

	provider, _ := cyberspaceProviderByID("zoomeye")
	cnRequest, err := newCyberspaceSubdomainDiscoveryRequest(context.Background(), provider, target, key, "", zoomEyeCN)
	if err != nil || cnRequest.URL.Host != "api.zoomeye.org" {
		t.Fatalf("ZoomEye China endpoint = %v, err=%v", cnRequest, err)
	}
	if _, err := newCyberspaceSubdomainDiscoveryRequest(context.Background(), cyberspaceProvider{id: "unsupported"}, target, key, "", ""); err == nil {
		t.Fatal("unsupported provider request was accepted")
	}
}

func TestParseCyberspaceSubdomainResponses(t *testing.T) {
	cases := []struct {
		providerID string
		body       string
		want       []string
	}{
		{"chaos", `{"subdomains":["www","api"]}`, []string{"www", "api"}},
		{"shodan", `{"subdomains":["www","api"]}`, []string{"www", "api"}},
		{"fofa", `{"error":false,"results":[["www.example.com"],["api.example.com"]]}`, []string{"www.example.com", "api.example.com"}},
		{"hunter_qax", `{"code":200,"data":{"arr":[{"domain":"www.example.com"}]}}`, []string{"www.example.com"}},
		{"quake_360", `{"code":0,"data":[{"service":{"http":{"host":"www.example.com"}}}]}`, []string{"www.example.com"}},
		{"zoomeye", `{"code":60000,"data":[{"domain":"www.example.com"}]}`, []string{"www.example.com"}},
		{"virustotal", `{"data":[{"id":"www.example.com"}]}`, []string{"www.example.com"}},
		{"securitytrails", `{"subdomains":["www","api"]}`, []string{"www", "api"}},
	}
	for _, tc := range cases {
		t.Run(tc.providerID, func(t *testing.T) {
			got, err := parseCyberspaceSubdomainResponse(tc.providerID, []byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parsed domains = %v, want %v", got, tc.want)
			}
		})
	}

	for _, tc := range []struct{ providerID, body string }{
		{"fofa", `{"error":true,"results":[]}`},
		{"hunter_qax", `{"code":403,"data":{"arr":[]}}`},
		{"quake_360", `{"code":1,"data":[]}`},
		{"zoomeye", `{"code":1,"data":[]}`},
		{"unknown", `{}`},
	} {
		if _, err := parseCyberspaceSubdomainResponse(tc.providerID, []byte(tc.body)); err == nil {
			t.Errorf("provider %q accepted an error or unsupported response", tc.providerID)
		}
	}
	if _, err := parseCyberspaceSubdomainResponse("chaos", []byte("{")); err == nil {
		t.Fatal("malformed provider response was accepted")
	}
}

func TestParseCyberspaceSubdomainObservations(t *testing.T) {
	observations, err := parseCyberspaceSubdomainObservations("fofa", []byte(`{"error":false,"results":[["api.example.test","Synthetic API","8443","https","nginx"],["web.example.test","","80","http",""]]}`))
	if err != nil || len(observations) != 2 {
		t.Fatalf("parsed observations=%+v err=%v", observations, err)
	}
	if len(observations[0].serviceHints) != 1 || observations[0].serviceHints[0].Title != "Synthetic API" || observations[0].serviceHints[0].Port != "8443" {
		t.Fatalf("FOFA service metadata missing: %+v", observations[0])
	}
	if observations[1].domain != "web.example.test" || len(observations[1].serviceHints) != 1 {
		t.Fatalf("FOFA partial service metadata was discarded: %+v", observations[1])
	}
	other, err := parseCyberspaceSubdomainObservations("chaos", []byte(`{"subdomains":["api"]}`))
	if err != nil || len(other) != 1 || other[0].domain != "api" || len(other[0].serviceHints) != 0 {
		t.Fatalf("domain-only provider observation=%+v err=%v", other, err)
	}
}

func TestCyberspaceSubdomainResponseLimits(t *testing.T) {
	domains := make([]string, cyberspaceDiscoveryPageSize+20)
	for i := range domains {
		domains[i] = "host"
	}
	body, err := json.Marshal(map[string][]string{"subdomains": domains})
	if err != nil {
		t.Fatal(err)
	}
	for _, providerID := range []string{"chaos", "shodan", "securitytrails"} {
		got, err := parseCyberspaceSubdomainResponse(providerID, body)
		if err != nil || len(got) != cyberspaceDiscoveryPageSize {
			t.Errorf("%s parsed %d rows, err=%v; want %d", providerID, len(got), err, cyberspaceDiscoveryPageSize)
		}
	}

	vtRows := make([]map[string]string, 50)
	for i := range vtRows {
		vtRows[i] = map[string]string{"id": "host"}
	}
	vtBody, err := json.Marshal(map[string]any{"data": vtRows})
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseCyberspaceSubdomainResponse("virustotal", vtBody)
	if err != nil || len(got) != 40 {
		t.Fatalf("VirusTotal parsed %d rows, err=%v; want 40", len(got), err)
	}
}

func TestNormalizeCyberspaceDiscoveryDomain(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		relative bool
		want     string
	}{
		{"relative label", "WWW", true, "www." + cyberspaceFixtureDomain},
		{"qualified child", "Api." + cyberspaceFixtureDomain + ".", true, "api." + cyberspaceFixtureDomain},
		{"deep child", "v2.api." + cyberspaceFixtureDomain, false, "v2.api." + cyberspaceFixtureDomain},
		{"root itself", cyberspaceFixtureDomain, true, ""},
		{"outside suffix", "evil-example.com", false, ""},
		{"different root", "other.net", false, ""},
		{"wildcard", "*." + cyberspaceFixtureDomain, true, ""},
		{"URL", "https://api." + cyberspaceFixtureDomain, true, ""},
		{"IP address", "192.0.2.10", false, ""},
		{"empty label", "", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeCyberspaceDiscoveryDomain(tc.raw, cyberspaceFixtureDomain, tc.relative); got != tc.want {
				t.Fatalf("normalized domain = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCyberspaceEdgeSignalsUseKnownSharedInfrastructureIndicators(t *testing.T) {
	if got, want := cnameEdgeSignals([]string{
		"assets.example.b-cdn.net", "origin.cdn77.org", "project.vercel-dns.com", "unrelated.example.invalid",
	}), []string{"CNAME 指向 Bunny CDN", "CNAME 指向 CDN77", "CNAME 指向 Vercel"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("CNAME edge signals = %v, want %v", got, want)
	}
	if got, want := sharedEdgeServiceSignals([]db.TaskCyberspaceServiceHint{{
		Server: "BunnyCDN", Organization: "Gcore", Title: "edgecast cache",
	}}), []string{"被动服务标识 bunnycdn", "被动服务标识 edgecast", "被动服务标识 gcore"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("passive edge signals = %v, want %v", got, want)
	}
	if got := sharedEdgeServiceSignals([]db.TaskCyberspaceServiceHint{{ASN: "AS13335"}}); len(got) != 0 {
		t.Fatalf("ASN alone must not classify a shared edge: %v", got)
	}
}

func TestDiscoverTaskAttackSurfaceIntegration(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG_DSN is not set")
	}
	parsedDSN, err := url.Parse(dsn)
	if err != nil || parsedDSN.Scheme != "postgres" || !strings.Contains(strings.ToLower(strings.Trim(parsedDSN.Path, "/")), "test") {
		t.Fatal("ARTEX_TEST_PG_DSN must point to an isolated PostgreSQL database with 'test' in its name")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open isolated integration database failed: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if _, exists, err := pg.GetSetting("cyberspace_search.fofa"); err != nil {
		t.Fatal("read isolated provider setting failed")
	} else if exists {
		t.Skip("isolated integration database already contains a FOFA setting")
	}

	created, err := pg.CreateTaskWithOptions("测试 "+cyberspaceFixtureDomain, "目标说明 other.net", db.TaskCreateOptions{
		CyberspaceProviderIDs:            []string{"fofa"},
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{cyberspaceFixtureDomain},
	})
	if err != nil {
		t.Fatal("create isolated discovery task failed")
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(created.ID); err != nil {
			t.Errorf("delete isolated discovery task: %v", err)
		}
	})
	if _, err := pg.Assets().CreateTaskInterceptRule(created.ID, "block", "exact_domain", "blocked."+cyberspaceFixtureDomain, "fixture rule", true); err != nil {
		t.Fatalf("create discovery block rule failed: %v", err)
	}

	search := newCyberspaceSearch(pg, t.TempDir())
	config, err := search.updatedConfig("fofa", cyberspaceConfig{}, cyberspaceConfigUpdate{Enabled: true, APIKey: "synthetic-api-key"})
	if err != nil {
		t.Fatal("prepare synthetic provider credential failed")
	}
	if written, err := search.write("fofa", "", config); err != nil || !written {
		t.Fatalf("save synthetic provider setting failed: written=%t", written)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, "cyberspace_search.fofa"); err != nil {
			t.Errorf("remove isolated provider setting: %v", err)
		}
	})

	requestCount := 0
	search.client.Transport = cyberspaceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		requestCount++
		if req.URL.Host != "fofa.info" {
			t.Errorf("unexpected provider host %q", req.URL.Host)
		}
		query, err := base64.StdEncoding.DecodeString(req.URL.Query().Get("qbase64"))
		if err != nil {
			t.Fatal("provider request query was not valid base64")
		}
		response := `{"error":false,"results":[]}`
		switch req.URL.Query().Get("fields") {
		case "domain,title,port,protocol,server":
			if string(query) != `domain="`+cyberspaceFixtureDomain+`"` {
				t.Error("subdomain request did not use the original task target")
			}
			response = `{"error":false,"results":[["b.example.com","Synthetic auth portal","443","https","nginx"],["c.example.com","Synthetic status page","8443","https","caddy"],["blocked.example.com","Blocked fixture","443","https","nginx"],["evil-example.com","Outside fixture","80","http","apache"],["example.com","Root fixture","443","https","nginx"]]}`
		case "domain,icp,cert.subject.org,cert.subject.cn":
			switch string(query) {
			case `domain="` + cyberspaceFixtureDomain + `"`:
				response = `{"error":false,"results":[["example.com","ICP-EXAMPLE-123","Example Organization","example.com"]]}`
			case `icp="ICP-EXAMPLE-123"`:
				response = `{"error":false,"results":[["owned.net","ICP-EXAMPLE-123","Different Organization",""],["b.example.com","ICP-EXAMPLE-123","Different Organization",""] ,["false-positive.net","ICP-OTHER","Different Organization",""]]}`
			case `cert.subject.org="Example Organization"`:
				response = `{"error":false,"results":[["owned.net","","Example Organization",""],["owned-two.net","","Example Organization",""]]}`
			default:
				t.Errorf("unexpected FOFA identity query %q", query)
			}
		default:
			t.Errorf("unexpected FOFA fields %q", req.URL.Query().Get("fields"))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(response)),
		}, nil
	})

	task := &Task{
		ID: strconv.FormatInt(created.ID, 10), Description: created.Description, Goal: created.Goal,
		Store: pg.Exploration(created.ExplorationID),
	}
	manager := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{task.ID: task}}
	server := &Server{m: manager, cyberspace: search}
	server.seedCyberspaceDiscoveryIntent(task)
	server.seedCyberspaceDiscoveryIntent(task)
	var seedIntentCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND payload->>'source'='cyberspace_search'
  AND payload->>'summary' LIKE '调用 Skill redteam-cyberspace-attack-surface%'`, created.ExplorationID).Scan(&seedIntentCount); err != nil {
		t.Fatal("read red-team Work intent failed")
	}
	if seedIntentCount != 1 {
		t.Fatalf("red-team Work intents = %d, want 1", seedIntentCount)
	}
	worker, err := pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("load Worker agent: %v", err)
	}
	workerSkills, err := pg.AgentSkillNames(worker.ID)
	if err != nil || !slices.Contains(workerSkills, "redteam-cyberspace-attack-surface") {
		t.Fatalf("Worker Skill visibility = %v, err=%v", workerSkills, err)
	}
	searchTool := server.cyberspaceAttackSurfaceTool()
	candidateListTool := server.cyberspaceAttackSurfaceCandidateListTool()
	reviewTool := server.cyberspaceAttackSurfaceReviewTool()
	for _, backendTool := range []tool.CoreTool{searchTool, candidateListTool, reviewTool} {
		toolSchema, err := json.Marshal(backendTool.InputSchema())
		if err != nil {
			t.Fatalf("marshal %s schema failed", backendTool.Name())
		}
		if err := pg.SeedTool(backendTool.Name(), backendTool.Description(), toolSchema, json.RawMessage(`["worker"]`)); err != nil {
			t.Fatalf("seed Worker-only %s tool failed", backendTool.Name())
		}
	}
	previousAugment, previousResolve := agent.ToolAugment, agent.ToolResolve
	wireAgentAugment(pg, filepath.Join("..", "skills"), func() ([]tool.CoreTool, map[string][]string) {
		return []tool.CoreTool{searchTool, candidateListTool, reviewTool}, nil
	})
	t.Cleanup(func() {
		agent.ToolAugment, agent.ToolResolve = previousAugment, previousResolve
	})
	sessionID := uuid.NewString()
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM skill_usage WHERE skill=$1 AND session_id=$2`, "redteam-cyberspace-attack-surface", sessionID); err != nil {
			t.Errorf("remove red-team Skill invocation record: %v", err)
		}
	})
	workerCtx := agent.WithRunInfo(t.Context(), agent.RunInfo{SessionID: sessionID, TaskID: created.ID})
	workerTools, _, cleanup := agent.AugmentTools(workerCtx, "worker", nil)
	defer cleanup()
	var loadedSkill bool
	backendToolsVisible := map[string]bool{}
	for _, workerTool := range workerTools {
		if workerTool.Name() == searchTool.Name() || workerTool.Name() == candidateListTool.Name() || workerTool.Name() == reviewTool.Name() {
			backendToolsVisible[workerTool.Name()] = true
		}
		if workerTool.Name() != "Skill" {
			continue
		}
		input := json.RawMessage(`{"name":"redteam-cyberspace-attack-surface"}`)
		result, err := workerTool.Call(workerCtx, input, nil)
		guidance, _ := json.Marshal(result.Extra)
		if err != nil || result.IsError || !workerTool.IsReadOnly(input) || !strings.Contains(string(guidance), searchTool.Name()) {
			t.Fatalf("Worker Skill invocation did not provide backend routing guidance: err=%v", err)
		}
		loadedSkill = true
	}
	if !loadedSkill || len(backendToolsVisible) != 3 {
		t.Fatalf("Worker tool assembly: Skill=%t backend tools=%v", loadedSkill, backendToolsVisible)
	}
	summary := server.discoverTaskAttackSurface(t.Context(), task)
	if requestCount != 4 {
		t.Fatalf("provider request count = %d, want subdomain, identity seed, ICP and certificate queries", requestCount)
	}
	if summary.CandidatesSaved != 4 || summary.PendingCandidates != 4 {
		t.Fatalf("discovery summary = %+v, want four pending candidates and no tests", summary)
	}
	candidateListResult, err := candidateListTool.Call(workerCtx, json.RawMessage(`{"limit":50}`), nil)
	if err != nil || candidateListResult.IsError {
		t.Fatalf("candidate list tool failed: err=%v result=%+v", err, candidateListResult)
	}
	repeated := server.discoverTaskAttackSurface(t.Context(), task)
	if repeated.PendingCandidates != 4 || requestCount != 8 {
		t.Fatalf("repeated discovery pending candidates=%d after %d provider requests; want four candidates", repeated.PendingCandidates, requestCount)
	}

	var scopeCount, testIntentCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM task_scope WHERE task_id=$1 AND source='cyberspace'`, created.ID).Scan(&scopeCount); err != nil {
		t.Fatal("read task scope after discovery failed")
	}
	if err := pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes node
JOIN exploration_anchors anchor ON anchor.node_id=node.id
WHERE node.exploration_id=$1 AND node.kind='intent' AND node.payload->>'source'='cyberspace_search'`, created.ExplorationID).Scan(&testIntentCount); err != nil {
		t.Fatal("read test intents after discovery failed")
	}
	if scopeCount != 0 || testIntentCount != 0 {
		t.Fatalf("passive discovery created scope=%d and asset test intents=%d; want neither", scopeCount, testIntentCount)
	}
	untested, untestedTotal, err := pg.Assets().ListUntestedAssetsWithSources(created.ID, "", 10, 0)
	if err != nil || len(untested) != 0 || untestedTotal != 0 {
		t.Fatalf("unreviewed candidates leaked into untested assets: len=%d total=%d err=%v", len(untested), untestedTotal, err)
	}

	candidates, total, err := pg.ListTaskCyberspaceCandidates(t.Context(), created.ID, db.MaxTaskCyberspaceCandidatePage, 0)
	if err != nil || total != 4 {
		t.Fatalf("list candidates = %d rows, total=%d, err=%v", len(candidates), total, err)
	}
	var bCandidate db.TaskCyberspaceCandidate
	for _, candidate := range candidates {
		if candidate.Domain == "b."+cyberspaceFixtureDomain {
			bCandidate = candidate
		}
	}
	if bCandidate.ID == "" || len(bCandidate.ServiceHints) != 1 || bCandidate.ServiceHints[0].Title != "Synthetic auth portal" || bCandidate.ServiceHints[0].Port != "443" {
		t.Fatalf("FOFA passive service hints were not retained: %+v", bCandidate)
	}
	if _, err := pg.Assets().CreateTaskInterceptRule(created.ID, "block", "exact_domain", "c."+cyberspaceFixtureDomain, "changed after discovery", true); err != nil {
		t.Fatalf("create late block rule failed: %v", err)
	}
	if _, err := pg.Assets().RegisterDiscoveredTaskDomains(created.ID, cyberspaceFixtureDomain, []db.DiscoveredTaskDomain{{
		Domain: "c." + cyberspaceFixtureDomain, OwnershipEvidence: []string{"same_root_domain"},
	}}); err == nil {
		t.Fatal("database promotion accepted a domain blocked by a task rule")
	}
	var blockedScopeCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM task_scope WHERE task_id=$1 AND domain=$2`, created.ID, "c."+cyberspaceFixtureDomain).Scan(&blockedScopeCount); err != nil {
		t.Fatal("read task scope after database gate rejection failed")
	}
	if blockedScopeCount != 0 {
		t.Fatalf("database gate rejection wrote %d blocked task scope rows", blockedScopeCount)
	}
	reviews := make([]map[string]any, 0, len(candidates))
	for _, candidate := range candidates {
		domain := candidate.Domain
		priority, schedule := "low", false
		if domain == "b."+cyberspaceFixtureDomain {
			priority, schedule = "high", true
		} else if domain == "c."+cyberspaceFixtureDomain {
			priority, schedule = "medium", true
		}
		reviews = append(reviews, map[string]any{
			"candidate_id": candidate.ID, "priority": priority,
			"assessment": "合成测试样例：保留候选证据并检查拦截规则。", "schedule": schedule,
		})
	}
	reviewInput, err := json.Marshal(map[string]any{"reviews": reviews})
	if err != nil {
		t.Fatal("marshal candidate review input failed")
	}
	reviewResult, err := reviewTool.Call(workerCtx, reviewInput, nil)
	if err != nil || reviewResult.IsError {
		t.Fatalf("review candidate tool failed: err=%v result=%+v", err, reviewResult)
	}
	if err := pg.QueryRow(`SELECT COUNT(*) FROM task_scope WHERE task_id=$1 AND source='cyberspace'`, created.ID).Scan(&scopeCount); err != nil {
		t.Fatal("read task scope after review failed")
	}
	if scopeCount != 1 {
		t.Fatalf("selected candidate scope rows = %d, want only the one not blocked after discovery", scopeCount)
	}
	if err := pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes node
JOIN exploration_anchors anchor ON anchor.node_id=node.id
JOIN assets asset ON asset.id=anchor.asset_id
WHERE node.exploration_id=$1 AND node.kind='intent' AND node.payload->>'source'='cyberspace_search'
  AND asset.domain=$2`, created.ExplorationID, "b."+cyberspaceFixtureDomain).Scan(&testIntentCount); err != nil {
		t.Fatal("read selected candidate intent failed")
	}
	if testIntentCount != 1 {
		t.Fatalf("selected candidate test intents = %d, want one", testIntentCount)
	}
	remainingCandidates, remainingCount, err := pg.ListTaskCyberspaceCandidates(t.Context(), created.ID, db.MaxTaskCyberspaceCandidatePage, 0)
	if err != nil || remainingCount != 3 {
		t.Fatalf("remaining candidate count=%d err=%v; want blocked and unselected rows to remain pending", remainingCount, err)
	}
	for _, candidate := range remainingCandidates {
		if candidate.ID == bCandidate.ID {
			t.Fatal("scheduled candidate remained in pending review list")
		}
	}
	if err := pg.MarkTaskCyberspaceCandidatesScheduled(t.Context(), created.ID, []string{bCandidate.ID}); err == nil {
		t.Fatal("already scheduled candidate was not rejected")
	}
	forgedInput, err := json.Marshal(map[string]any{"reviews": []map[string]any{{
		"candidate_id": uuid.NewString(), "priority": "high", "assessment": "无效候选不得入队。", "schedule": true,
	}}})
	if err != nil {
		t.Fatal("marshal forged candidate input failed")
	}
	forgedResult, err := reviewTool.Call(workerCtx, forgedInput, nil)
	if err != nil || !forgedResult.IsError {
		t.Fatalf("forged candidate review result = %+v, err=%v; want rejection", forgedResult, err)
	}
	overLimitReviews := make([]map[string]any, db.MaxTaskCyberspaceScheduledBatch+1)
	for i := range overLimitReviews {
		overLimitReviews[i] = map[string]any{
			"candidate_id": uuid.NewString(), "priority": "high", "assessment": "超过批次上限的合成候选。", "schedule": true,
		}
	}
	overLimitInput, err := json.Marshal(map[string]any{"reviews": overLimitReviews})
	if err != nil {
		t.Fatal("marshal over-limit candidate input failed")
	}
	overLimitResult, err := reviewTool.Call(workerCtx, overLimitInput, nil)
	if err != nil || !overLimitResult.IsError {
		t.Fatalf("over-limit candidate review result = %+v, err=%v; want rejection", overLimitResult, err)
	}
}
