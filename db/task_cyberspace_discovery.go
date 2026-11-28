package db

import (
	"fmt"
	"strings"
)

const MaxDiscoveredTaskDomains = 500

// MaxDiscoveredTaskSubdomains is kept for callers compiled against the first
// subdomain-only discovery phase.
const MaxDiscoveredTaskSubdomains = MaxDiscoveredTaskDomains

type DiscoveredTaskSubdomain struct {
	Domain  string
	Sources []string
}

type DiscoveredTaskDomain struct {
	Domain            string
	ICP               string
	Sources           []string
	Relation          string
	OwnershipEvidence []string
}

type RegisteredTaskSubdomain struct {
	Domain  string
	AssetID int64
}

func (s *AssetStore) RegisterDiscoveredTaskSubdomains(taskID int64, boundary string, candidates []DiscoveredTaskSubdomain) ([]RegisteredTaskSubdomain, error) {
	converted := make([]DiscoveredTaskDomain, 0, len(candidates))
	for _, candidate := range candidates {
		converted = append(converted, DiscoveredTaskDomain{
			Domain: candidate.Domain, Sources: candidate.Sources,
			Relation: "subdomain", OwnershipEvidence: []string{"same_root_domain"},
		})
	}
	registered, err := s.RegisterDiscoveredTaskDomains(taskID, boundary, converted)
	if err != nil {
		return nil, err
	}
	out := make([]RegisteredTaskSubdomain, 0, len(registered))
	for _, asset := range registered {
		out = append(out, RegisteredTaskSubdomain{Domain: asset.Domain, AssetID: asset.AssetID})
	}
	return out, nil
}

type RegisteredTaskDomain struct {
	Domain  string
	AssetID int64
}

func (s *AssetStore) RegisterDiscoveredTaskDomains(taskID int64, boundary string, candidates []DiscoveredTaskDomain) ([]RegisteredTaskDomain, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id must be positive")
	}
	if len(candidates) > MaxDiscoveredTaskDomains {
		return nil, fmt.Errorf("discovered domain limit exceeded")
	}
	boundaryScope, err := ParseScopeInput(ScopeInput{Kind: "domain", Value: boundary})
	if err != nil {
		return nil, fmt.Errorf("invalid discovery boundary: %w", err)
	}
	boundary = boundaryScope.Domain

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return nil, err
	}
	var taskExists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return nil, err
	}
	if !taskExists {
		return nil, ErrTaskAssetTaskNotFound
	}

	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	seen := make(map[string]struct{}, len(candidates))
	registered := make([]RegisteredTaskDomain, 0, len(candidates))
	for _, candidate := range candidates {
		rule, err := ParseScopeInput(ScopeInput{Kind: "domain", Value: candidate.Domain})
		if err != nil {
			return nil, fmt.Errorf("invalid discovered domain: %w", err)
		}
		domain := rule.Domain
		if domain == boundary {
			continue
		}
		insideBoundary := strings.HasSuffix(domain, "."+boundary)
		if insideBoundary && !containsDiscoveryEvidence(candidate.OwnershipEvidence, "same_root_domain") {
			return nil, fmt.Errorf("in-boundary domain lacks root-domain evidence")
		}
		if !insideBoundary && !containsDiscoveredOwnershipEvidence(candidate.OwnershipEvidence) {
			return nil, fmt.Errorf("external domain lacks organization ownership evidence")
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}

		var assetID int64
		assetType := "subdomain"
		rootDomain, _ := RootDomain(domain)
		if rootDomain == "" || domain == rootDomain {
			assetType = "root_domain"
			assetID, err = scoped.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, ICP: candidate.ICP, TaskID: taskID})
		} else {
			assetID, err = scoped.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, ICP: candidate.ICP, TaskID: taskID})
		}
		if err != nil {
			return nil, err
		}
		if assetType == "subdomain" {
			if _, err := tx.Exec(`UPDATE assets
SET task_ids = ARRAY(SELECT DISTINCT unnest(task_ids || ARRAY[$2::bigint]))
	WHERE id=$1 AND type='subdomain'`, assetID, taskID); err != nil {
				return nil, err
			}
		}
		sourceSummary := "被动发现"
		if len(candidate.Sources) > 0 {
			sourceSummary += ":" + strings.Join(candidate.Sources, ",")
		}
		if candidate.Relation != "" {
			sourceSummary += "; relation=" + candidate.Relation
		}
		var hasSource bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_asset_links WHERE task_id=$1 AND asset_id=$2)`, taskID, assetID).Scan(&hasSource); err != nil {
			return nil, err
		}
		if !hasSource {
			if err := scoped.SetTaskAssetSource(taskID, assetID, "cyberspace", sourceSummary, nil); err != nil {
				return nil, err
			}
		}
		scopeKind := "subdomain"
		if assetType == "root_domain" {
			scopeKind = "root_domain"
		}
		reason := "由网络空间搜索引擎被动发现"
		if containsDiscoveryEvidence(candidate.OwnershipEvidence, "icp_match") {
			reason += "，与目标域名 ICP 主体匹配"
		} else if containsDiscoveryEvidence(candidate.OwnershipEvidence, "certificate_subject_org_match") {
			reason += "，证书持有者组织与目标域名匹配"
		} else if insideBoundary {
			reason += "，位于原始目标根域名边界内"
		}
		if _, err := scoped.upsertTaskScopeResult(TaskScope{
			TaskID: taskID,
			Kind:   scopeKind,
			Domain: domain,
			Source: "cyberspace",
			Reason: reason,
		}); err != nil {
			return nil, err
		}
		registered = append(registered, RegisteredTaskDomain{Domain: domain, AssetID: assetID})
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return registered, nil
}

func containsDiscoveryEvidence(evidence []string, want string) bool {
	for _, item := range evidence {
		if item == want {
			return true
		}
	}
	return false
}

func containsDiscoveredOwnershipEvidence(evidence []string) bool {
	return containsDiscoveryEvidence(evidence, "icp_match") ||
		containsDiscoveryEvidence(evidence, "certificate_subject_org_match")
}
