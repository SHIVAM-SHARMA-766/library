package intel

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

const recentRunsLimit = 20

type syncStatusResponse struct {
	SchedulerEnabled bool           `json:"scheduler_enabled"`
	Sources          []db.SyncState `json:"sources"`
	RecentRuns       []db.SyncRun   `json:"recent_runs"`
}

func (s *Service) syncStatus(w http.ResponseWriter, r *http.Request) {
	states, err := s.Store.SyncStates(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	runs, err := s.Store.RecentRuns(r.Context(), recentRunsLimit)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	if states == nil {
		states = []db.SyncState{}
	}
	if runs == nil {
		runs = []db.SyncRun{}
	}
	platform.WriteJSON(w, http.StatusOK, syncStatusResponse{SchedulerEnabled: s.sched != nil, Sources: states, RecentRuns: runs})
}

// triggerSync queues an immediate run of one source. The run itself happens
// in the scheduler; poll /sync/status for the outcome.
func (s *Service) triggerSync(w http.ResponseWriter, r *http.Request) {
	if s.sched == nil {
		platform.WriteError(w, http.StatusConflict, "sync scheduler is disabled (SYNC_ENABLED=false)")
		return
	}
	source := r.PathValue("source")
	if err := s.sched.Trigger(source); errors.Is(err, syncer.ErrUnknownSource) {
		platform.WriteError(w, http.StatusNotFound, "unknown source")
		return
	}
	platform.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "queued", "source": source})
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	d, err := s.dash.get(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, d)
}

// SourceHealth is one source's sync health for the per-section sources
// views: freshness against its schedule, recent runs and what it holds.
type SourceHealth struct {
	Source          string            `json:"source"`
	LastSuccessAt   *time.Time        `json:"last_success_at"`
	IntervalSeconds int64             `json:"interval_seconds"` // effective; 0 when not scheduled
	DefaultSeconds  int64             `json:"default_seconds"`  // built-in interval
	Paused          bool              `json:"paused"`
	ScheduleBy      string            `json:"schedule_by,omitempty"`
	ScheduleAt      *time.Time        `json:"schedule_at,omitempty"`
	Records         *int64            `json:"records"`
	Runs            []db.SyncRun      `json:"runs"` // newest first
	Plan            *syncer.Plan      `json:"plan,omitempty"`
	Insight         *db.SourceInsight `json:"insight,omitempty"`
}

// syncSources returns the health of every known source (scheduled ones and
// any with recorded state or runs).
func (s *Service) syncSources(w http.ResponseWriter, r *http.Request) {
	states, err := s.Store.SyncStates(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	runs, err := s.Store.SourceRuns(r.Context(), 20)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	records, insights := s.sourceFacts(r.Context())
	schedules := map[string]syncer.TaskSchedule{}
	if s.sched != nil {
		schedules = s.sched.Schedules()
	}
	stored, err := s.Store.SyncSchedules(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	byName := map[string]*SourceHealth{}
	get := func(name string) *SourceHealth {
		if h, ok := byName[name]; ok {
			return h
		}
		h := &SourceHealth{Source: name, Runs: []db.SyncRun{}}
		byName[name] = h
		return h
	}
	for name, sc := range schedules {
		h := get(name)
		h.IntervalSeconds, h.DefaultSeconds, h.Paused = int64(sc.Effective.Seconds()), int64(sc.Default.Seconds()), sc.Paused
	}
	for _, st := range stored {
		h := get(st.Source)
		at := st.UpdatedAt
		h.ScheduleBy, h.ScheduleAt = st.UpdatedBy, &at
		if s.sched == nil { // scheduler off: still show what is stored
			h.Paused = st.Paused
		}
	}
	for _, st := range states {
		get(st.Source).LastSuccessAt = st.LastSuccessAt
	}
	for name, rs := range runs {
		get(name).Runs = rs
	}
	out := make([]SourceHealth, 0, len(byName))
	for name, h := range byName {
		if n, ok := records[name]; ok {
			h.Records = &n
		}
		if p, ok := syncer.Plans[name]; ok {
			h.Plan = &p
		}
		if in, ok := insights[name]; ok {
			h.Insight = &in
		}
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	platform.WriteJSON(w, http.StatusOK, map[string]any{"scheduler_enabled": s.sched != nil, "sources": out})
}

// setSchedule changes a source's interval and pause state. Body:
// {"interval_seconds": 0 (built-in) or ≥ 300, "paused": bool}.
func (s *Service) setSchedule(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	var body struct {
		IntervalSeconds int  `json:"interval_seconds"`
		Paused          bool `json:"paused"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "body must be {interval_seconds, paused}")
		return
	}
	if body.IntervalSeconds != 0 && (body.IntervalSeconds < 300 || body.IntervalSeconds > 90*86400) {
		platform.WriteError(w, http.StatusBadRequest, "interval_seconds must be 0 (default) or between 300 and 7776000")
		return
	}
	if s.sched == nil {
		platform.WriteError(w, http.StatusConflict, "sync scheduler is disabled (SYNC_ENABLED=false)")
		return
	}
	if err := s.sched.SetSchedule(source, syncer.Schedule{Interval: time.Duration(body.IntervalSeconds) * time.Second, Paused: body.Paused}); errors.Is(err, syncer.ErrUnknownSource) {
		platform.WriteError(w, http.StatusNotFound, "unknown source")
		return
	}
	var iv *int
	if body.IntervalSeconds > 0 {
		iv = &body.IntervalSeconds
	}
	if err := s.Store.SaveSyncSchedule(r.Context(), source, iv, body.Paused, platform.PrincipalFrom(r.Context()).Name); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"source": source, "interval_seconds": body.IntervalSeconds, "paused": body.Paused})
}

// resetSource forgets a source's cursor and runs it now, so it re-reads
// everything from upstream (a bootstrap run).
func (s *Service) resetSource(w http.ResponseWriter, r *http.Request) {
	if s.sched == nil {
		platform.WriteError(w, http.StatusConflict, "sync scheduler is disabled (SYNC_ENABLED=false)")
		return
	}
	source := r.PathValue("source")
	if _, ok := s.sched.Schedules()[source]; !ok {
		platform.WriteError(w, http.StatusNotFound, "unknown source")
		return
	}
	if err := s.Store.ClearSyncCursor(r.Context(), source); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	_ = s.sched.Trigger(source)
	platform.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "queued", "source": source, "kind": "bootstrap"})
}
