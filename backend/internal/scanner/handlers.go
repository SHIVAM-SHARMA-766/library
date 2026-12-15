package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/jobs"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scan"
)

// scanReuse: a passive scan of a host within this window is reused.
const scanReuse = 60 * time.Second

// TaskType is the durable task queue type for endpoint scans. Other
// services may enqueue a scan by this type with a TaskPayload.
const TaskType = "scan.run"

// TaskPayload is what a scan task carries. Link is what the edition ties a
// result to (link_*.go).
type TaskPayload struct {
	Target string `json:"target"`
	Host   string `json:"host"`
	// Visitor: asked for without signing in (see scan.Report).
	Visitor bool `json:"visitor,omitempty"`
	scan.Options
	Link
}

// scanTaskResult is stored on the task as progress accrues and on completion.
type scanTaskResult struct {
	Host     string        `json:"host"`
	Progress scan.Progress `json:"progress"`
	Report   *scan.Report  `json:"report,omitempty"`
	StoredID int64         `json:"stored_id,omitempty"`
	Cached   bool          `json:"cached"`
}

// scanJobView is the shape the UI polls (unchanged from the in-memory version).
type scanJobView struct {
	ID     int64  `json:"id"`
	Target string `json:"target"`
	Host   string `json:"host"`
	scan.Options
	Status   string        `json:"status"`
	Progress scan.Progress `json:"progress"`
	Report   *scan.Report  `json:"report,omitempty"`
	StoredID int64         `json:"stored_id,omitempty"`
	Cached   bool          `json:"cached"`
	Error    string        `json:"error,omitempty"`
}

// registerScanJobs wires the scan task handler onto the queue. Called from New.
func (s *Service) registerScanJobs() {
	if s.Jobs != nil {
		s.Jobs.Register(TaskType, s.handleScanTask)
	}
}

// runScan enqueues a scan and returns its job id. Body:
// {"target","fresh"?} plus the edition's scan options (options_*.go).
func (s *Service) runScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target string `json:"target"`
		Fresh  bool   `json:"fresh"`
		scanRequest
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.Target == "" {
		platform.WriteError(w, http.StatusBadRequest, `body must be {"target": "example.com"}`)
		return
	}
	host, _, err := scan.ParseTarget(body.Target)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	opts, ok := s.options(w, r, body.scanRequest)
	if !ok {
		return
	}
	payload := TaskPayload{Target: body.Target, Host: host, Visitor: isVisitor(r), Options: opts}

	// A recent passive scan is reused without re-running: record it as an
	// already-done task so the client polls it the same way. Visitors and
	// signed-in users do not get each other's.
	if !body.Fresh && reusable(opts) {
		if id, raw, ok, lerr := s.Store.LatestScanFor(r.Context(), host, time.Now().Add(-scanReuse)); lerr == nil && ok {
			var rep scan.Report
			if json.Unmarshal(raw, &rep) == nil && rep.Visitor == payload.Visitor {
				result := scanTaskResult{Host: host, Report: &rep, StoredID: id, Cached: true}
				if jobID, eerr := s.Jobs.EnqueueDone(r.Context(), TaskType, payload, result); eerr == nil {
					platform.WriteJSON(w, http.StatusOK, map[string]any{"id": jobID})
					return
				}
			}
		}
	}

	jobID, err := s.Jobs.Enqueue(r.Context(), TaskType, payload, 1)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusAccepted, map[string]any{"id": jobID})
}

// handleScanTask runs one scan task, streaming progress onto the task row and
// storing the final report.
func (s *Service) handleScanTask(ctx context.Context, payload json.RawMessage, progress jobs.Progress) (any, error) {
	var p TaskPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}
	// Bound concurrent scans.
	select {
	case s.scanSem <- struct{}{}:
		defer func() { <-s.scanSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	res := &scanTaskResult{Host: p.Host}
	timeout := scanTimeout(p.Options)
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rep, err := s.scanner.Scan(sctx, p.Target, p.Options, func(pr scan.Progress) {
		res.Progress = pr
		progress(res)
	})
	if err != nil {
		return nil, err
	}
	rep.Visitor = p.Visitor
	saveCtx, saveCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer saveCancel()
	id, _ := s.Store.SaveScan(saveCtx, rep)
	res.Report = rep
	res.StoredID = id
	if id > 0 {
		s.afterScan(saveCtx, p, id, rep)
	}
	return res, nil
}

// scanJobStatus returns a job's current state (for polling), read from the
// durable task row so it survives restarts.
func (s *Service) scanJobStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "id must be a number")
		return
	}
	t, err := s.Jobs.Get(r.Context(), id)
	if err != nil || t.Type != TaskType {
		platform.WriteError(w, http.StatusNotFound, "scan job not found (it may have expired); start a new scan")
		return
	}
	view := scanJobView{ID: t.ID, Status: t.Status, Error: t.Error}
	var p TaskPayload
	if json.Unmarshal(t.Payload, &p) == nil {
		view.Target, view.Host, view.Options = p.Target, p.Host, p.Options
	}
	if !mayRead(w, r, p.Visitor) {
		return
	}
	if len(t.Result) > 0 {
		var res scanTaskResult
		if json.Unmarshal(t.Result, &res) == nil {
			view.Progress = res.Progress
			view.Report = res.Report
			view.StoredID = res.StoredID
			view.Cached = res.Cached
			if res.Host != "" {
				view.Host = res.Host
			}
		}
	}
	platform.WriteJSON(w, http.StatusOK, view)
}

// listScans returns the newest scans, of one host with ?host=.
func (s *Service) listScans(w http.ResponseWriter, r *http.Request) {
	out, err := s.Store.RecentScans(r.Context(), r.URL.Query().Get("host"), platform.BoundedInt(r, "limit", 25, 1, 100))
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

// listTargets returns every scanned host once, with its latest result.
func (s *Service) listTargets(w http.ResponseWriter, r *http.Request) {
	items, visitorOnly, err := s.Store.ScanTargets(r.Context(), r.URL.Query().Get("visitors") == "1")
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "visitor_only": visitorOnly})
}

func (s *Service) getScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "id must be a number")
		return
	}
	payload, _, err := s.Store.GetScan(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "scan not found")
		return
	}
	var mark struct {
		Visitor bool `json:"visitor"`
	}
	_ = json.Unmarshal(payload, &mark)
	if !mayRead(w, r, mark.Visitor) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(payload)
}

// mayRead lets visitors open only scans that visitors ran. IDs count up, so
// without this anyone could read what the signed-in users scanned.
func mayRead(w http.ResponseWriter, r *http.Request, byVisitor bool) bool {
	if byVisitor || !isVisitor(r) {
		return true
	}
	platform.WriteError(w, http.StatusUnauthorized, "sign in to open this scan")
	return false
}

// ipScan aggregates one IP address's reputation and network info from several
// public databases (DNS blocklists, Team Cymru, RDAP, ip-api). It queries
// third parties only — never the IP itself.
func (s *Service) ipScan(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		platform.WriteError(w, http.StatusBadRequest, "pass ?ip=<address>")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rep, err := s.scanner.ScanIP(ctx, ip)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	platform.WriteJSON(w, http.StatusOK, rep)
}

// scanConfig tells the UI which scanner capabilities the server enables.
func (s *Service) scanConfig(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"allow_private": s.scanner.AllowsPrivate()}
	s.extraConfig(out)
	platform.WriteJSON(w, http.StatusOK, out)
}
