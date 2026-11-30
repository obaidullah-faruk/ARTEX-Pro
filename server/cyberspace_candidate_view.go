package server

import (
	"net/http"
	"strconv"

	"github.com/wpsec/ARTEX-local/db"
)

func (s *Server) listCyberspaceCandidateViews(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var offset int64
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.ParseInt(raw, 10, 32)
		if err != nil || offset < 0 {
			writeErr(w, http.StatusBadRequest, "候选分页参数无效")
			return
		}
	}
	items, hasMore, err := s.cyberspace.db.TaskCyberspaceCandidateViews(r.Context(), task.ID, int(offset))
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取搜索候选")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "has_more": hasMore, "limit": db.MaxTaskCyberspaceCandidatePage})
}
