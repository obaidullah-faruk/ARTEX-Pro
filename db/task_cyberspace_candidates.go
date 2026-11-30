package db

import (
	"context"
	"encoding/json"
	"fmt"
)

const (
	MaxTaskCyberspaceCandidatePage  = 50
	MaxTaskCyberspaceReviewBatch    = 100
	MaxTaskCyberspaceScheduledBatch = 20
)

type TaskCyberspaceCandidate struct {
	ID                string                      `json:"candidate_id"`
	Domain            string                      `json:"domain"`
	ICP               string                      `json:"icp,omitempty"`
	Sources           []string                    `json:"sources"`
	Relation          string                      `json:"relation,omitempty"`
	OwnershipEvidence []string                    `json:"ownership_evidence"`
	ServiceHints      []TaskCyberspaceServiceHint `json:"service_hints,omitempty"`
	Priority          string                      `json:"priority,omitempty"`
	Assessment        string                      `json:"assessment,omitempty"`
	Scheduled         bool                        `json:"scheduled"`
}

type TaskCyberspaceServiceHint struct {
	Source   string `json:"source"`
	Title    string `json:"title,omitempty"`
	Server   string `json:"server,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     string `json:"port,omitempty"`
}

type TaskCyberspaceCandidateReview struct {
	ID         string
	Priority   string
	Assessment string
}

func (d *DB) SaveTaskCyberspaceCandidates(ctx context.Context, taskID int64, candidates []TaskCyberspaceCandidate) error {
	if taskID <= 0 {
		return fmt.Errorf("task id must be positive")
	}
	if len(candidates) > MaxDiscoveredTaskDomains {
		return fmt.Errorf("discovered domain limit exceeded")
	}
	if len(candidates) == 0 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskExists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return err
	}
	if !taskExists {
		return ErrTaskAssetTaskNotFound
	}
	for _, candidate := range candidates {
		if candidate.ID == "" || candidate.Domain == "" {
			return fmt.Errorf("candidate id and domain are required")
		}
		serviceHintsToSave := candidate.ServiceHints
		if serviceHintsToSave == nil {
			serviceHintsToSave = []TaskCyberspaceServiceHint{}
		}
		serviceHints, err := json.Marshal(serviceHintsToSave)
		if err != nil {
			return fmt.Errorf("encode candidate service hints: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO task_cyberspace_candidates AS c
(id,task_id,domain,icp,sources,relation,ownership_evidence,service_hints,collected_at)
VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8::jsonb,now())
ON CONFLICT(task_id,domain) DO UPDATE SET
  icp=COALESCE(NULLIF(EXCLUDED.icp,''),c.icp),
  sources=ARRAY(SELECT DISTINCT value FROM unnest(c.sources || EXCLUDED.sources) AS value ORDER BY value),
  relation=CASE WHEN EXCLUDED.relation='' THEN c.relation ELSE EXCLUDED.relation END,
  ownership_evidence=ARRAY(SELECT DISTINCT value FROM unnest(c.ownership_evidence || EXCLUDED.ownership_evidence) AS value ORDER BY value),
  service_hints=CASE WHEN jsonb_array_length(EXCLUDED.service_hints)>0 THEN EXCLUDED.service_hints ELSE c.service_hints END,
  collected_at=EXCLUDED.collected_at,
  last_review=`+candidateStoredReviewSQL+`,
  priority='',assessment='',updated_at=now()`, candidate.ID, taskID, candidate.Domain, candidate.ICP, candidate.Sources, candidate.Relation, candidate.OwnershipEvidence, string(serviceHints))
		if err != nil {
			return fmt.Errorf("save cyberspace candidate %q: %w", candidate.Domain, err)
		}
	}
	return tx.Commit()
}

func (d *DB) ListTaskCyberspaceCandidates(ctx context.Context, taskID int64, limit, offset int) ([]TaskCyberspaceCandidate, int, error) {
	if taskID <= 0 {
		return nil, 0, fmt.Errorf("task id must be positive")
	}
	if limit < 1 || limit > MaxTaskCyberspaceCandidatePage {
		limit = MaxTaskCyberspaceCandidatePage
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_cyberspace_candidates WHERE task_id=$1 AND scheduled_at IS NULL`, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.QueryContext(ctx, `SELECT id::text,domain,icp,
COALESCE(array_to_json(sources)::text,'[]'),relation,
COALESCE(array_to_json(ownership_evidence)::text,'[]'),COALESCE(service_hints::text,'[]'),priority,assessment,
(scheduled_at IS NOT NULL)
FROM task_cyberspace_candidates
WHERE task_id=$1 AND scheduled_at IS NULL
ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
  cardinality(sources) DESC,domain
LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]TaskCyberspaceCandidate, 0)
	for rows.Next() {
		var item TaskCyberspaceCandidate
		var sourcesJSON, evidenceJSON, serviceHintsJSON string
		if err := rows.Scan(&item.ID, &item.Domain, &item.ICP, &sourcesJSON, &item.Relation, &evidenceJSON, &serviceHintsJSON, &item.Priority, &item.Assessment, &item.Scheduled); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal([]byte(sourcesJSON), &item.Sources); err != nil {
			return nil, 0, fmt.Errorf("decode candidate sources: %w", err)
		}
		if err := json.Unmarshal([]byte(evidenceJSON), &item.OwnershipEvidence); err != nil {
			return nil, 0, fmt.Errorf("decode candidate evidence: %w", err)
		}
		if err := json.Unmarshal([]byte(serviceHintsJSON), &item.ServiceHints); err != nil {
			return nil, 0, fmt.Errorf("decode candidate service hints: %w", err)
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (d *DB) GetTaskCyberspaceCandidate(ctx context.Context, taskID int64, candidateID string) (TaskCyberspaceCandidate, error) {
	var item TaskCyberspaceCandidate
	var sourcesJSON, evidenceJSON, serviceHintsJSON string
	err := d.QueryRowContext(ctx, `SELECT id::text,domain,icp,
COALESCE(array_to_json(sources)::text,'[]'),relation,
COALESCE(array_to_json(ownership_evidence)::text,'[]'),COALESCE(service_hints::text,'[]'),priority,assessment,
(scheduled_at IS NOT NULL)
FROM task_cyberspace_candidates
	WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL`, taskID, candidateID).Scan(
		&item.ID, &item.Domain, &item.ICP, &sourcesJSON, &item.Relation,
		&evidenceJSON, &serviceHintsJSON, &item.Priority, &item.Assessment, &item.Scheduled,
	)
	if err != nil {
		return TaskCyberspaceCandidate{}, err
	}
	if err := json.Unmarshal([]byte(sourcesJSON), &item.Sources); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate sources: %w", err)
	}
	if err := json.Unmarshal([]byte(evidenceJSON), &item.OwnershipEvidence); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate evidence: %w", err)
	}
	if err := json.Unmarshal([]byte(serviceHintsJSON), &item.ServiceHints); err != nil {
		return TaskCyberspaceCandidate{}, fmt.Errorf("decode candidate service hints: %w", err)
	}
	return item, nil
}

func (d *DB) UpdateTaskCyberspaceCandidateReviews(ctx context.Context, taskID int64, reviews []TaskCyberspaceCandidateReview) error {
	if taskID <= 0 || len(reviews) > MaxTaskCyberspaceReviewBatch {
		return fmt.Errorf("invalid candidate review batch")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, review := range reviews {
		if review.ID == "" || (review.Priority != "high" && review.Priority != "medium" && review.Priority != "low") || review.Assessment == "" || len(review.Assessment) > 2000 {
			return fmt.Errorf("invalid candidate review")
		}
		result, err := tx.ExecContext(ctx, `UPDATE task_cyberspace_candidates AS c
SET priority=$3,assessment=$4,updated_at=now(),
    last_review=jsonb_build_object('priority',$3::text,'assessment',$4::text,'recorded_at',now(),'evidence',`+candidateEvidenceSQL+`)
WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL`, taskID, review.ID, review.Priority, review.Assessment)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("candidate %s is missing, belongs to another task, or was already scheduled", review.ID)
		}
	}
	return tx.Commit()
}

func (d *DB) MarkTaskCyberspaceCandidatesScheduled(ctx context.Context, taskID int64, candidateIDs []string) error {
	if taskID <= 0 || len(candidateIDs) > MaxTaskCyberspaceScheduledBatch {
		return fmt.Errorf("invalid candidate scheduling batch")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, id := range candidateIDs {
		result, err := tx.ExecContext(ctx, `UPDATE task_cyberspace_candidates
SET scheduled_at=COALESCE(scheduled_at,now()),updated_at=now()
WHERE task_id=$1 AND id=$2::uuid AND scheduled_at IS NULL`, taskID, id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_cyberspace_candidates WHERE task_id=$1 AND id=$2::uuid)`, taskID, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("candidate %s was already scheduled", id)
			}
			return fmt.Errorf("candidate %s is missing or belongs to another task", id)
		}
	}
	return tx.Commit()
}
