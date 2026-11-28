package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

const (
	cyberspaceDiscoveryPageSize = 100
	cyberspaceDiscoveryWorkers  = 3
	cyberspaceDiscoveryTimeout  = 12 * time.Second
)

var cyberspaceSubdomainDiscoveryProviders = map[string]bool{
	"chaos":          true,
	"fofa":           true,
	"hunter_qax":     true,
	"quake_360":      true,
	"shodan":         true,
	"zoomeye":        true,
	"virustotal":     true,
	"securitytrails": true,
}

var cyberspaceRelativeSubdomainProviders = map[string]bool{
	"chaos":          true,
	"shodan":         true,
	"securitytrails": true,
}

type cyberspaceDiscoveryProviderResult struct {
	providerID    string
	observations  []cyberspaceDomainObservation
	owned         []cyberspaceOwnedDomain
	reason        string
	ownershipNote string
}

type cyberspaceDomainObservation struct {
	domain       string
	serviceHints []db.TaskCyberspaceServiceHint
}

type cyberspaceOwnedDomain struct {
	domain   string
	relation string
	evidence []string
	icp      string
}

type cyberspaceDiscoveryCandidate struct {
	sources      map[string]struct{}
	relations    map[string]struct{}
	evidence     map[string]struct{}
	serviceHints map[string]db.TaskCyberspaceServiceHint
	icp          string
}

type cyberspaceDiscoverySummary struct {
	TargetDomain      string   `json:"target_domain,omitempty"`
	Providers         []string `json:"providers"`
	CandidatesSaved   int      `json:"candidates_saved"`
	PendingCandidates int      `json:"pending_candidates"`
	Truncated         bool     `json:"truncated"`
	Warnings          []string `json:"warnings,omitempty"`
}

func cyberspaceSubdomainDiscoverySupported(providerID string) bool {
	return cyberspaceSubdomainDiscoveryProviders[providerID]
}

func cyberspaceDiscoveryCapabilities(providerID string) []string {
	var capabilities []string
	if cyberspaceSubdomainDiscoverySupported(providerID) {
		capabilities = append(capabilities, "子域名")
	}
	if providerID == "fofa" {
		capabilities = append(capabilities, "ICP备案主体", "证书持有者组织", "被动服务标题/协议/端口/服务端")
	}
	return capabilities
}

func (s *Server) discoverTaskAttackSurface(ctx context.Context, t *Task) (summary cyberspaceDiscoverySummary) {
	c := s.cyberspace
	if c == nil || c.db == nil || t == nil || ctx.Err() != nil {
		return summary
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return summary
	}
	var selectionSet bool
	var rawProviderIDs string
	err = c.db.QueryRowContext(ctx, `SELECT cyberspace_provider_ids IS NOT NULL,
COALESCE(array_to_json(cyberspace_provider_ids)::text, '[]')
FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL`, taskID).Scan(&selectionSet, &rawProviderIDs)
	if errors.Is(err, sql.ErrNoRows) {
		return summary
	}
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 读取来源选择失败: %v", t.ID, err)
		return summary
	}
	if !selectionSet {
		return summary
	}
	var selectedIDs []string
	if err := json.Unmarshal([]byte(rawProviderIDs), &selectedIDs); err != nil {
		log.Printf("[cyberspace-discovery] task %s: 来源选择格式无效", t.ID)
		return summary
	}
	providerIDs := make([]string, 0, len(selectedIDs))
	seenProviders := make(map[string]struct{}, len(selectedIDs))
	for _, providerID := range selectedIDs {
		if !cyberspaceSubdomainDiscoverySupported(providerID) {
			continue
		}
		if _, exists := seenProviders[providerID]; exists {
			continue
		}
		seenProviders[providerID] = struct{}{}
		providerIDs = append(providerIDs, providerID)
	}
	if len(providerIDs) == 0 {
		return summary
	}

	_, rawTarget, _, ok := parseTarget(t.Description)
	if !ok {
		_, rawTarget, _, ok = parseTarget(t.Goal)
	}
	if !ok || net.ParseIP(rawTarget) != nil {
		return summary
	}
	boundary := cyberspacePreviewDomain(rawTarget)
	if boundary == "" {
		return summary
	}
	summary.TargetDomain = boundary
	summary.Providers = append(summary.Providers, providerIDs...)
	assets := c.db.Assets()
	globalBlock, err := assets.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取全局拦截规则", t.ID)
		return summary
	}
	taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取任务拦截规则", t.ID)
		return summary
	}
	blockRules := append(globalBlock, taskBlock...)
	if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{boundary}, nil, nil); !decision.Allowed {
		log.Printf("[cyberspace-discovery] task %s: 目标域名未通过资产范围规则", t.ID)
		return summary
	}

	results := make(chan cyberspaceDiscoveryProviderResult, len(providerIDs))
	semaphore := make(chan struct{}, cyberspaceDiscoveryWorkers)
	var workers sync.WaitGroup
	for _, providerID := range providerIDs {
		providerID := providerID
		workers.Add(1)
		go func() {
			defer workers.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				results <- cyberspaceDiscoveryProviderResult{providerID: providerID, reason: "cancelled"}
				return
			}
			defer func() { <-semaphore }()
			observations, reason := c.fetchTaskSubdomains(ctx, t.ID, providerID, boundary)
			result := cyberspaceDiscoveryProviderResult{providerID: providerID, observations: observations, reason: reason}
			if providerID == "fofa" {
				result.owned, result.ownershipNote = c.fetchFOFAOrganizationDomains(ctx, taskID, boundary)
			}
			results <- result
		}()
	}
	go func() {
		workers.Wait()
		close(results)
	}()

	candidates := make(map[string]*cyberspaceDiscoveryCandidate)
	for result := range results {
		if result.reason != "" {
			if result.reason != "cancelled" {
				log.Printf("[cyberspace-discovery] task %s provider=%s: %s", t.ID, result.providerID, result.reason)
				summary.Warnings = append(summary.Warnings, result.providerID+": "+result.reason)
			}
		}
		if result.ownershipNote != "" {
			summary.Warnings = append(summary.Warnings, result.providerID+" 组织归属查询: "+result.ownershipNote)
		}
		for _, observation := range result.observations {
			domain := normalizeCyberspaceDiscoveryDomain(observation.domain, boundary, cyberspaceRelativeSubdomainProviders[result.providerID])
			if domain == "" {
				continue
			}
			candidate := ensureCyberspaceDiscoveryCandidate(candidates, domain)
			candidate.sources[result.providerID] = struct{}{}
			candidate.relations["subdomain"] = struct{}{}
			candidate.evidence["same_root_domain"] = struct{}{}
			for _, hint := range observation.serviceHints {
				hint.Source = result.providerID
				key := strings.Join([]string{hint.Protocol, hint.Port, hint.Title, hint.Server}, "|")
				if len(candidate.serviceHints) < 5 || candidate.serviceHints[key].Source != "" {
					candidate.serviceHints[key] = hint
				}
			}
		}
		for _, owned := range result.owned {
			domain := db.DomainKey(owned.domain)
			if domain == "" || domain == boundary {
				continue
			}
			candidate := ensureCyberspaceDiscoveryCandidate(candidates, domain)
			candidate.sources[result.providerID] = struct{}{}
			if owned.icp != "" {
				candidate.icp = owned.icp
			}
			if strings.HasSuffix(domain, "."+boundary) {
				candidate.evidence["same_root_domain"] = struct{}{}
			}
			if owned.relation != "" {
				candidate.relations[owned.relation] = struct{}{}
			}
			for _, evidence := range owned.evidence {
				candidate.evidence[evidence] = struct{}{}
			}
		}
	}
	sort.Strings(summary.Warnings)
	if ctx.Err() != nil || len(candidates) == 0 {
		return summary
	}

	domains := make([]string, 0, len(candidates))
	for domain := range candidates {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	accepted := make([]db.TaskCyberspaceCandidate, 0, min(len(domains), db.MaxDiscoveredTaskDomains))
	truncated := false
	for _, domain := range domains {
		if len(accepted) == db.MaxDiscoveredTaskDomains {
			truncated = true
			break
		}
		candidate := candidates[domain]
		if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{domain}, nil, nil); !decision.Allowed {
			continue
		}
		if !strings.HasSuffix(domain, "."+boundary) && !hasOwnershipEvidence(candidate.evidence) {
			continue
		}
		sources := make([]string, 0, len(candidate.sources))
		for providerID := range candidate.sources {
			sources = append(sources, providerID)
		}
		sort.Strings(sources)
		relations := sortedEvidence(candidate.relations)
		evidence := sortedEvidence(candidate.evidence)
		accepted = append(accepted, db.TaskCyberspaceCandidate{
			ID: uuid.NewString(), Domain: domain, ICP: candidate.icp, Sources: sources,
			Relation: strings.Join(relations, ","), OwnershipEvidence: evidence,
			ServiceHints: sortedServiceHints(candidate.serviceHints),
		})
	}
	if len(accepted) == 0 || ctx.Err() != nil {
		return summary
	}
	if err := c.db.SaveTaskCyberspaceCandidates(ctx, taskID, accepted); err != nil {
		log.Printf("[cyberspace-discovery] task %s: 保存候选失败: %v", t.ID, err)
		return summary
	}
	summary.CandidatesSaved = len(accepted)
	_, summary.PendingCandidates, err = c.db.ListTaskCyberspaceCandidates(ctx, taskID, 1, 0)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 统计候选失败: %v", t.ID, err)
	}
	summary.Truncated = truncated
	log.Printf("[cyberspace-discovery] task %s: 保存待评估候选 %d 个，达到数量上限=%t", t.ID, len(accepted), truncated)
	return summary
}

func ensureCyberspaceDiscoveryCandidate(candidates map[string]*cyberspaceDiscoveryCandidate, domain string) *cyberspaceDiscoveryCandidate {
	candidate := candidates[domain]
	if candidate == nil {
		candidate = &cyberspaceDiscoveryCandidate{
			sources: map[string]struct{}{}, relations: map[string]struct{}{}, evidence: map[string]struct{}{},
			serviceHints: map[string]db.TaskCyberspaceServiceHint{},
		}
		candidates[domain] = candidate
	}
	return candidate
}

func sortedEvidence(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func sortedServiceHints(values map[string]db.TaskCyberspaceServiceHint) []db.TaskCyberspaceServiceHint {
	out := make([]db.TaskCyberspaceServiceHint, 0, len(values))
	for _, hint := range values {
		out = append(out, hint)
	}
	sort.Slice(out, func(i, j int) bool {
		left := strings.Join([]string{out[i].Source, out[i].Protocol, out[i].Port, out[i].Title, out[i].Server}, "|")
		right := strings.Join([]string{out[j].Source, out[j].Protocol, out[j].Port, out[j].Title, out[j].Server}, "|")
		return left < right
	})
	return out
}

func hasOwnershipEvidence(evidence map[string]struct{}) bool {
	_, hasICP := evidence["icp_match"]
	_, hasCertificateOrg := evidence["certificate_subject_org_match"]
	return hasICP || hasCertificateOrg
}

func (s *Server) seedCyberspaceDiscoveryIntent(t *Task) {
	if s.cyberspace == nil || s.cyberspace.db == nil || t == nil || t.Store == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	var selectionSet bool
	var rawProviderIDs string
	if err := s.cyberspace.db.QueryRow(`SELECT cyberspace_provider_ids IS NOT NULL,
COALESCE(array_to_json(cyberspace_provider_ids)::text, '[]')
FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL`, taskID).Scan(&selectionSet, &rawProviderIDs); err != nil || !selectionSet {
		return
	}
	var providerIDs []string
	if json.Unmarshal([]byte(rawProviderIDs), &providerIDs) != nil {
		return
	}
	hasDiscoveryProvider := false
	for _, providerID := range providerIDs {
		if cyberspaceSubdomainDiscoverySupported(providerID) {
			hasDiscoveryProvider = true
			break
		}
	}
	if !hasDiscoveryProvider {
		return
	}
	_, rawTarget, _, ok := parseTarget(t.Description)
	if !ok {
		_, rawTarget, _, ok = parseTarget(t.Goal)
	}
	if !ok || net.ParseIP(rawTarget) != nil || cyberspacePreviewDomain(rawTarget) == "" {
		return
	}
	assets := s.m.Assets()
	globalBlock, err := assets.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取全局拦截规则", t.ID)
		return
	}
	taskBlock, taskAllow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 无法读取任务拦截规则", t.ID)
		return
	}
	blockRules := append(globalBlock, taskBlock...)
	if decision := db.EvaluateAssetGate(blockRules, taskAllow, []string{cyberspacePreviewDomain(rawTarget)}, nil, nil); !decision.Allowed {
		return
	}
	originID, _ := t.Store.OriginFactID()
	var intentExists bool
	if err := s.m.PG().QueryRow(`SELECT EXISTS(
SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'
  AND payload->>'source'='cyberspace_search'
  AND payload->>'summary'=$2)`, t.Store.ID(), "调用 Skill redteam-cyberspace-attack-surface，通过已选网络空间搜索引擎发现并评估靶标单位自有资产，按优先级安排后续测试").Scan(&intentExists); err != nil || intentExists {
		return
	}
	intentID, err := t.Store.AddIntent(map[string]any{
		"summary": "调用 Skill redteam-cyberspace-attack-surface，通过已选网络空间搜索引擎发现并评估靶标单位自有资产，按优先级安排后续测试",
		"source":  "cyberspace_search",
	}, 9, nil, "cyberspace_search")
	if err != nil {
		log.Printf("[cyberspace-discovery] task %s: 创建专项 Skill 意图失败: %v", t.ID, err)
		return
	}
	if originID > 0 {
		if err := t.Store.Link(originID, db.RelDerivedFrom, intentID); err != nil {
			log.Printf("[cyberspace-discovery] task %s: 专项 Skill 意图血缘登记失败", t.ID)
		}
	}
}

func (s *Server) cyberspaceAttackSurfaceTool() actool.CoreTool {
	return wrTool(
		"search_cyberspace_attack_surface",
		"按本任务已选的网络空间搜索引擎，被动发现并保存目标单位的待评估资产候选；本工具不创建资产范围或测试意图。必须先加载 Skill redteam-cyberspace-attack-surface，后续由 Skill 评估候选并使用专用工具安排优先项。仅能使用本任务原始目标作为发现起点。",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			run := agent.RunInfoFrom(ctx)
			if run.TaskID <= 0 || s.m == nil || s.cyberspace == nil {
				return actool.Errorf("仅任务 Worker 可调用网络空间资产发现"), nil
			}
			task, ok := s.m.Task(strconv.FormatInt(run.TaskID, 10))
			if !ok {
				return actool.Errorf("当前任务不存在"), nil
			}
			return jsonResult(s.discoverTaskAttackSurface(ctx, task))
		},
	)
}

func normalizeCyberspaceDiscoveryDomain(raw, boundary string, relative bool) string {
	raw = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
	if raw == "" || strings.ContainsAny(raw, "*/\\:@?#[]%") {
		return ""
	}
	if relative && raw != boundary && !strings.HasSuffix(raw, "."+boundary) {
		raw += "." + boundary
	}
	domain := cyberspacePreviewDomain(raw)
	if domain == "" || domain == boundary || !strings.HasSuffix(domain, "."+boundary) {
		return ""
	}
	return domain
}

func (c *cyberspaceSearch) fetchTaskSubdomains(parent context.Context, taskID, providerID, domain string) ([]cyberspaceDomainObservation, string) {
	provider, ok := cyberspaceProviderByID(providerID)
	if !ok || !cyberspaceSubdomainDiscoverySupported(providerID) {
		return nil, "unsupported_provider"
	}
	c.mu.Lock()
	config, _, err := c.read(providerID)
	if err != nil {
		c.mu.Unlock()
		return nil, "configuration_unavailable"
	}
	if !config.Enabled {
		c.mu.Unlock()
		return nil, "provider_disabled"
	}
	ctx, cancel := context.WithTimeout(parent, cyberspaceDiscoveryTimeout)
	if c.activeDiscoveries[providerID] == nil {
		c.activeDiscoveries[providerID] = make(map[string]context.CancelFunc)
	}
	c.activeDiscoveries[providerID][taskID] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeDiscoveries[providerID], taskID)
		if len(c.activeDiscoveries[providerID]) == 0 {
			delete(c.activeDiscoveries, providerID)
		}
		c.mu.Unlock()
	}()

	key, account, err := c.openCredentials(providerID, config)
	if err != nil {
		return nil, "credential_unavailable"
	}
	req, err := newCyberspaceSubdomainDiscoveryRequest(ctx, provider, domain, key, account, config.ZoomEyeRegion)
	if err != nil {
		return nil, "request_invalid"
	}
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, cyberspaceTransportReason(err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized:
		return nil, "invalid_credential"
	case http.StatusForbidden, http.StatusPaymentRequired:
		return nil, "access_denied"
	case http.StatusTooManyRequests:
		return nil, "rate_limited"
	case http.StatusOK:
	default:
		return nil, "request_rejected"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, cyberspaceProbeLimit+1))
	if err != nil {
		return nil, cyberspaceTransportReason(err)
	}
	if len(body) > cyberspaceProbeLimit {
		return nil, "response_too_large"
	}
	observations, err := parseCyberspaceSubdomainObservations(providerID, body)
	if err != nil {
		return nil, "invalid_response"
	}
	return observations, ""
}

const maxFOFAIdentitySearches = 6

func (c *cyberspaceSearch) fetchFOFAOrganizationDomains(parent context.Context, taskID int64, domain string) ([]cyberspaceOwnedDomain, string) {
	provider, ok := cyberspaceProviderByID("fofa")
	if !ok || c == nil {
		return nil, "unsupported_provider"
	}
	c.mu.Lock()
	config, _, err := c.read(provider.id)
	if err != nil {
		c.mu.Unlock()
		return nil, "configuration_unavailable"
	}
	if !config.Enabled {
		c.mu.Unlock()
		return nil, "provider_disabled"
	}
	ctx, cancel := context.WithTimeout(parent, cyberspaceDiscoveryTimeout)
	if c.activeDiscoveries[provider.id] == nil {
		c.activeDiscoveries[provider.id] = make(map[string]context.CancelFunc)
	}
	c.activeDiscoveries[provider.id][strconv.FormatInt(taskID, 10)] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.activeDiscoveries[provider.id], strconv.FormatInt(taskID, 10))
		if len(c.activeDiscoveries[provider.id]) == 0 {
			delete(c.activeDiscoveries, provider.id)
		}
		c.mu.Unlock()
	}()

	key, account, err := c.openCredentials(provider.id, config)
	if err != nil {
		return nil, "credential_unavailable"
	}
	seedQuery := `domain="` + fofaStringLiteral(domain) + `"`
	seedRows, reason := c.fetchFOFARows(ctx, provider, seedQuery, key, account)
	if reason != "" {
		return nil, reason
	}
	icps := map[string]string{}
	organizations := map[string]string{}
	for _, row := range seedRows {
		if len(row) < 4 {
			continue
		}
		if value := strings.TrimSpace(row[1]); validFOFAIdentityValue(value) {
			if normalized := db.NormalizeICP(value); normalized != "" {
				icps[normalized] = value
			}
		}
		if value := strings.TrimSpace(row[2]); validFOFAIdentityValue(value) {
			if normalized := normalizeCyberspaceOrganization(value); normalized != "" {
				organizations[normalized] = value
			}
		}
	}

	queries := make([]struct{ kind, value string }, 0, maxFOFAIdentitySearches)
	for _, value := range sortedMapValues(icps) {
		if len(queries) == maxFOFAIdentitySearches {
			break
		}
		queries = append(queries, struct{ kind, value string }{"icp", value})
	}
	for _, value := range sortedMapValues(organizations) {
		if len(queries) == maxFOFAIdentitySearches {
			break
		}
		queries = append(queries, struct{ kind, value string }{"certificate_subject_org", value})
	}

	owned := make([]cyberspaceOwnedDomain, 0, cyberspaceDiscoveryPageSize)
	ownedByDomain := map[string]int{}
	ownershipReason := ""
	for _, item := range queries {
		if ctx.Err() != nil {
			return owned, "cancelled"
		}
		queryValue := fofaStringLiteral(item.value)
		query := `icp="` + queryValue + `"`
		if item.kind == "certificate_subject_org" {
			query = `cert.subject.org="` + queryValue + `"`
		}
		rows, reason := c.fetchFOFARows(ctx, provider, query, key, account)
		if reason != "" {
			if ownershipReason == "" {
				ownershipReason = reason
			}
			continue
		}
		mergeFOFAIdentityRows(&owned, ownedByDomain, domain, item.kind, item.value, rows)
		if len(owned) == cyberspaceDiscoveryPageSize {
			return owned, ownershipReason
		}
	}
	return owned, ownershipReason
}

func mergeFOFAIdentityRows(owned *[]cyberspaceOwnedDomain, ownedByDomain map[string]int, boundary, kind, value string, rows [][]string) {
	for _, row := range rows {
		if len(row) < 4 {
			continue
		}
		candidateDomain := db.DomainKey(row[0])
		if candidateDomain == "" || candidateDomain == boundary {
			continue
		}
		evidence := ""
		switch kind {
		case "icp":
			if normalized := db.NormalizeICP(value); normalized != "" && db.NormalizeICP(row[1]) == normalized {
				evidence = "icp_match"
			}
		case "certificate_subject_org":
			if normalized := normalizeCyberspaceOrganization(value); normalized != "" && normalizeCyberspaceOrganization(row[2]) == normalized {
				evidence = "certificate_subject_org_match"
			}
		}
		if evidence == "" {
			continue
		}
		icpValue := ""
		if kind == "icp" {
			icpValue = value
		}
		if index, exists := ownedByDomain[candidateDomain]; exists {
			(*owned)[index].evidence = appendUniqueString((*owned)[index].evidence, evidence)
			sort.Strings((*owned)[index].evidence)
			(*owned)[index].relation = appendRelation((*owned)[index].relation, kind)
			if (*owned)[index].icp == "" {
				(*owned)[index].icp = icpValue
			}
			continue
		}
		ownedByDomain[candidateDomain] = len(*owned)
		*owned = append(*owned, cyberspaceOwnedDomain{
			domain: candidateDomain, relation: kind, evidence: []string{evidence}, icp: icpValue,
		})
		if len(*owned) == cyberspaceDiscoveryPageSize {
			return
		}
	}
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func appendRelation(values, value string) string {
	if values == "" || values == value {
		return value
	}
	for _, existing := range strings.Split(values, ",") {
		if existing == value {
			return values
		}
	}
	parts := append(strings.Split(values, ","), value)
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (c *cyberspaceSearch) fetchFOFARows(ctx context.Context, provider cyberspaceProvider, query, key, account string) ([][]string, string) {
	req, err := newCyberspaceFOFAOrganizationRequest(ctx, provider, query, key, account)
	if err != nil {
		return nil, "request_invalid"
	}
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, cyberspaceTransportReason(err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized:
		return nil, "invalid_credential"
	case http.StatusForbidden, http.StatusPaymentRequired:
		return nil, "access_denied"
	case http.StatusTooManyRequests:
		return nil, "rate_limited"
	case http.StatusOK:
	default:
		return nil, "request_rejected"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, cyberspaceProbeLimit+1))
	if err != nil {
		return nil, cyberspaceTransportReason(err)
	}
	if len(body) > cyberspaceProbeLimit {
		return nil, "response_too_large"
	}
	var data struct {
		Error   *bool      `json:"error"`
		Results [][]string `json:"results"`
	}
	if json.Unmarshal(body, &data) != nil || data.Error == nil || *data.Error {
		return nil, "invalid_response"
	}
	if len(data.Results) > cyberspaceDiscoveryPageSize {
		data.Results = data.Results[:cyberspaceDiscoveryPageSize]
	}
	return data.Results, ""
}

func newCyberspaceFOFAOrganizationRequest(ctx context.Context, provider cyberspaceProvider, query, key, account string) (*http.Request, error) {
	endpoint := cyberspaceDomainLookupBase[provider.id]
	if endpoint == "" {
		return nil, fmt.Errorf("FOFA search endpoint unavailable")
	}
	values := make(url.Values)
	values.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	values.Set("size", strconv.Itoa(cyberspaceDiscoveryPageSize))
	values.Set("fields", "domain,icp,cert.subject.org,cert.subject.cn")
	values.Set("key", key)
	if account != "" {
		values.Set("email", account)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+values.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func validFOFAIdentityValue(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\r\n\x00")
}

func fofaStringLiteral(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, `"`, `\"`)
}

func normalizeCyberspaceOrganization(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func sortedMapValues(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, values[key])
	}
	return out
}

func newCyberspaceSubdomainDiscoveryRequest(ctx context.Context, provider cyberspaceProvider, domain, key, account string, region cyberspaceZoomEyeRegion) (*http.Request, error) {
	endpoint := ""
	method := http.MethodGet
	query := make(url.Values)
	var body io.Reader
	switch provider.id {
	case "chaos":
		endpoint = "https://dns.projectdiscovery.io/dns/" + url.PathEscape(domain) + "/subdomains"
	case "shodan":
		endpoint = "https://api.shodan.io/dns/domain/" + url.PathEscape(domain)
		query.Set("key", key)
	case "fofa":
		endpoint = cyberspaceDomainLookupBase[provider.id]
		query.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(`domain="`+domain+`"`)))
		query.Set("size", strconv.Itoa(cyberspaceDiscoveryPageSize))
		query.Set("fields", "domain,title,port,protocol,server")
		query.Set("key", key)
		if account != "" {
			query.Set("email", account)
		}
	case "hunter_qax":
		endpoint = cyberspaceHunterQAX
		query.Set("api-key", key)
		query.Set("search", base64.URLEncoding.EncodeToString([]byte(`domain="`+domain+`"`)))
		query.Set("page", "1")
		query.Set("page_size", strconv.Itoa(cyberspaceDiscoveryPageSize))
		query.Set("is_web", "3")
		query.Set("fields", "domain")
	case "quake_360":
		endpoint = cyberspaceDomainLookupBase[provider.id]
		method = http.MethodPost
		payload, err := json.Marshal(struct {
			Query       string `json:"query"`
			Start       int    `json:"start"`
			Size        int    `json:"size"`
			IgnoreCache bool   `json:"ignore_cache"`
		}{Query: `domain:"` + domain + `"`, Size: cyberspaceDiscoveryPageSize})
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(payload)
	case "zoomeye":
		endpoint = cyberspaceDomainLookupBase[provider.id]
		if region == zoomEyeGlobal {
			endpoint = cyberspaceZoomEyeGlobalOrigin + "/v2/search"
		}
		payload, err := json.Marshal(struct {
			Query    string `json:"qbase64"`
			Fields   string `json:"fields"`
			Subtype  string `json:"sub_type"`
			Page     int    `json:"page"`
			PageSize int    `json:"pagesize"`
		}{base64.StdEncoding.EncodeToString([]byte(`domain="` + domain + `"`)), "domain", "web", 1, cyberspaceDiscoveryPageSize})
		if err != nil {
			return nil, err
		}
		method = http.MethodPost
		body = bytes.NewReader(payload)
	case "virustotal":
		endpoint = "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(domain) + "/subdomains"
		query.Set("limit", "40")
	case "securitytrails":
		endpoint = "https://api.securitytrails.com/v1/domain/" + url.PathEscape(domain) + "/subdomains"
	default:
		return nil, fmt.Errorf("unsupported subdomain discovery provider")
	}
	if endpoint == "" {
		return nil, fmt.Errorf("missing subdomain discovery endpoint")
	}
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch provider.id {
	case "chaos":
		req.Header.Set("Authorization", key)
		req.Header.Set("Connection", "close")
	case "hunter_qax":
		req.Header.Set("Accept", "application/json")
	case "quake_360":
		req.Header.Set("X-QuakeToken", key)
	case "zoomeye":
		req.Header.Set("API-KEY", key)
	case "virustotal":
		req.Header.Set("x-apikey", key)
	case "securitytrails":
		req.Header.Set("APIKEY", key)
	}
	return req, nil
}

func parseCyberspaceSubdomainResponse(providerID string, body []byte) ([]string, error) {
	switch providerID {
	case "chaos":
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		return limitCyberspaceSubdomains(data.Subdomains), nil
	case "shodan":
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		return limitCyberspaceSubdomains(data.Subdomains), nil
	case "fofa":
		var data struct {
			Error   *bool      `json:"error"`
			Results [][]string `json:"results"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Error == nil || *data.Error {
			return nil, errors.New("invalid FOFA response")
		}
		var domains []string
		for _, row := range data.Results {
			if len(row) > 0 {
				domains = append(domains, row[0])
				if len(domains) == cyberspaceDiscoveryPageSize {
					break
				}
			}
		}
		return domains, nil
	case "hunter_qax":
		var data struct {
			Code json.Number `json:"code"`
			Data struct {
				Rows []struct {
					Domain string `json:"domain"`
				} `json:"arr"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Code != "200" {
			return nil, errors.New("invalid Hunter response")
		}
		domains := make([]string, 0, len(data.Data.Rows))
		for _, row := range data.Data.Rows {
			domains = append(domains, row.Domain)
			if len(domains) == cyberspaceDiscoveryPageSize {
				break
			}
		}
		return domains, nil
	case "quake_360":
		var data struct {
			Code *int `json:"code"`
			Rows []struct {
				Domain  string `json:"domain"`
				Service struct {
					HTTP struct {
						Host string `json:"host"`
					} `json:"http"`
				} `json:"service"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Code == nil || *data.Code != 0 {
			return nil, errors.New("invalid Quake response")
		}
		domains := make([]string, 0, len(data.Rows))
		for _, row := range data.Rows {
			value := row.Domain
			if value == "" {
				value = row.Service.HTTP.Host
			}
			domains = append(domains, value)
			if len(domains) == cyberspaceDiscoveryPageSize {
				break
			}
		}
		return domains, nil
	case "zoomeye":
		var data struct {
			Code int `json:"code"`
			Rows []struct {
				Domain string `json:"domain"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Code != 60000 {
			return nil, errors.New("invalid ZoomEye response")
		}
		domains := make([]string, 0, len(data.Rows))
		for _, row := range data.Rows {
			domains = append(domains, row.Domain)
			if len(domains) == cyberspaceDiscoveryPageSize {
				break
			}
		}
		return domains, nil
	case "virustotal":
		var data struct {
			Rows []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		domains := make([]string, 0, len(data.Rows))
		for _, row := range data.Rows {
			domains = append(domains, row.ID)
			if len(domains) == 40 {
				break
			}
		}
		return domains, nil
	case "securitytrails":
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		return limitCyberspaceSubdomains(data.Subdomains), nil
	default:
		return nil, errors.New("unsupported subdomain discovery provider")
	}
}

func parseCyberspaceSubdomainObservations(providerID string, body []byte) ([]cyberspaceDomainObservation, error) {
	if providerID != "fofa" {
		domains, err := parseCyberspaceSubdomainResponse(providerID, body)
		if err != nil {
			return nil, err
		}
		observations := make([]cyberspaceDomainObservation, 0, len(domains))
		for _, domain := range domains {
			observations = append(observations, cyberspaceDomainObservation{domain: domain})
		}
		return observations, nil
	}
	var data struct {
		Error   *bool      `json:"error"`
		Results [][]string `json:"results"`
	}
	if err := json.Unmarshal(body, &data); err != nil || data.Error == nil || *data.Error {
		return nil, errors.New("invalid FOFA response")
	}
	observations := make([]cyberspaceDomainObservation, 0, min(len(data.Results), cyberspaceDiscoveryPageSize))
	for _, row := range data.Results {
		if len(row) == 0 || strings.TrimSpace(row[0]) == "" {
			continue
		}
		observation := cyberspaceDomainObservation{domain: row[0]}
		hint := db.TaskCyberspaceServiceHint{}
		if len(row) > 1 {
			hint.Title = cyberspaceServiceField(row[1])
		}
		if len(row) > 2 {
			hint.Port = cyberspaceServiceField(row[2])
		}
		if len(row) > 3 {
			hint.Protocol = cyberspaceServiceField(row[3])
		}
		if len(row) > 4 {
			hint.Server = cyberspaceServiceField(row[4])
		}
		if hint.Title != "" || hint.Port != "" || hint.Protocol != "" || hint.Server != "" {
			observation.serviceHints = []db.TaskCyberspaceServiceHint{hint}
		}
		observations = append(observations, observation)
		if len(observations) == cyberspaceDiscoveryPageSize {
			break
		}
	}
	return observations, nil
}

func cyberspaceServiceField(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 160 {
		value = string(runes[:160])
	}
	return value
}

func limitCyberspaceSubdomains(domains []string) []string {
	if len(domains) > cyberspaceDiscoveryPageSize {
		return domains[:cyberspaceDiscoveryPageSize]
	}
	return domains
}
