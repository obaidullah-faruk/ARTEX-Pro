package db

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"
)

const candidateEvidenceSQL = `jsonb_build_object(
  'icp', c.icp, 'sources', c.sources, 'relation', c.relation,
  'ownership_evidence', c.ownership_evidence, 'service_hints', c.service_hints)`

// Carry pre-upgrade reviews forward before another discovery can replace their evidence.
const candidateStoredReviewSQL = `COALESCE(c.last_review, CASE WHEN c.assessment <> '' THEN
  jsonb_build_object('priority', c.priority, 'assessment', c.assessment, 'evidence', ` + candidateEvidenceSQL + `)
END)`

type TaskCyberspaceCandidateEvidence struct {
	ICP               string                      `json:"icp,omitempty"`
	Sources           []string                    `json:"sources"`
	Relation          string                      `json:"relation,omitempty"`
	OwnershipEvidence []string                    `json:"ownership_evidence"`
	ServiceHints      []TaskCyberspaceServiceHint `json:"service_hints,omitempty"`
}

type TaskCyberspaceCandidateReviewSnapshot struct {
	Priority   string                          `json:"priority"`
	Assessment string                          `json:"assessment"`
	RecordedAt *time.Time                      `json:"recorded_at,omitempty"`
	Evidence   TaskCyberspaceCandidateEvidence `json:"evidence"`
}

type TaskCyberspaceCandidateView struct {
	ID            string                                 `json:"candidate_id"`
	Domain        string                                 `json:"domain"`
	CollectedAt   *time.Time                             `json:"collected_at,omitempty"`
	Evidence      TaskCyberspaceCandidateEvidence        `json:"evidence"`
	LastReview    *TaskCyberspaceCandidateReviewSnapshot `json:"last_review,omitempty"`
	ChangedFields []string                               `json:"changed_fields,omitempty"`
}

func (d *DB) TaskCyberspaceCandidateViews(ctx context.Context, taskID int64, offset int) ([]TaskCyberspaceCandidateView, bool, error) {
	rows, err := d.QueryContext(ctx, `SELECT c.id::text, c.domain, c.collected_at, `+candidateEvidenceSQL+`, `+candidateStoredReviewSQL+`
FROM task_cyberspace_candidates c
JOIN tasks t ON t.id=c.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL
WHERE c.task_id=$1 ORDER BY c.domain LIMIT $2 OFFSET $3`, taskID, MaxTaskCyberspaceCandidatePage+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := make([]TaskCyberspaceCandidateView, 0, MaxTaskCyberspaceCandidatePage)
	for rows.Next() {
		var item TaskCyberspaceCandidateView
		var evidence, review []byte
		if err := rows.Scan(&item.ID, &item.Domain, &item.CollectedAt, &evidence, &review); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(evidence, &item.Evidence); err != nil {
			return nil, false, fmt.Errorf("decode candidate evidence: %w", err)
		}
		if len(review) > 0 {
			if err := json.Unmarshal(review, &item.LastReview); err != nil {
				return nil, false, fmt.Errorf("decode candidate review snapshot: %w", err)
			}
			if item.LastReview != nil {
				item.ChangedFields = candidateEvidenceChanges(item.LastReview.Evidence, item.Evidence)
			}
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(items) > MaxTaskCyberspaceCandidatePage {
		return items[:MaxTaskCyberspaceCandidatePage], true, nil
	}
	return items, false, nil
}

func candidateEvidenceChanges(previous, current TaskCyberspaceCandidateEvidence) []string {
	var fields []string
	if !sameCandidateEvidenceSet(previous.Sources, current.Sources) {
		fields = append(fields, "sources")
	}
	if previous.ICP != current.ICP || previous.Relation != current.Relation ||
		!sameCandidateEvidenceSet(previous.OwnershipEvidence, current.OwnershipEvidence) {
		fields = append(fields, "ownership")
	}
	if !sameCandidateEvidenceSet(previous.ServiceHints, current.ServiceHints) {
		fields = append(fields, "service_hints")
	}
	return fields
}

func sameCandidateEvidenceSet[T comparable](left, right []T) bool {
	asSet := func(items []T) map[T]struct{} {
		set := make(map[T]struct{}, len(items))
		for _, item := range items {
			set[item] = struct{}{}
		}
		return set
	}
	return maps.Equal(asSet(left), asSet(right))
}
