package syncer

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// retryBase is the first retry delay after a failed run; it doubles on each
// consecutive failure, capped at the task's interval.
const retryBase = 5 * time.Minute

// maxTimedRuns is how many timed runs may be in progress at once. The rest
// wait for a free slot, so a restart or a busy hour cannot take the whole
// machine away from the people using the app. Manual runs do not wait.
const maxTimedRuns = 3

// ErrUnknownSource is returned by Trigger for a source with no task.
var ErrUnknownSource = errors.New("unknown source")

type Task struct {
	Name     string
	Interval time.Duration
	Fn       func(context.Context) error
}

// Scheduler runs each task every Interval, counted from its last run (a task
// with no known last run is due at once), and on demand.
type Scheduler struct {
	tasks    []Task
	triggers map[string]chan struct{} // run now
	queued   map[string]chan struct{} // run when a slot is free
	resched  map[string]chan struct{}

	slots chan struct{} // one entry per timed run in progress

	mu   sync.RWMutex
	over map[string]Schedule // operator overrides (interval, pause)
	last map[string]time.Time
}

// Schedule is an operator override of a task's timing: Interval 0 keeps the
// task's default; Paused skips timed runs (manual triggers still run).
type Schedule struct {
	Interval time.Duration
	Paused   bool
}

// TaskSchedule is a task's default and effective timing.
type TaskSchedule struct {
	Default   time.Duration
	Effective time.Duration
	Paused    bool
	LastRun   time.Time // zero when not known (see SetLastRun)
}

func NewScheduler(tasks ...Task) *Scheduler {
	s := &Scheduler{tasks: tasks, triggers: make(map[string]chan struct{}, len(tasks)), queued: make(map[string]chan struct{}, len(tasks)),
		resched: make(map[string]chan struct{}, len(tasks)), slots: make(chan struct{}, maxTimedRuns), over: map[string]Schedule{}, last: map[string]time.Time{}}
	for _, t := range tasks {
		s.triggers[t.Name] = make(chan struct{}, 1)
		s.queued[t.Name] = make(chan struct{}, 1)
		s.resched[t.Name] = make(chan struct{}, 1)
	}
	return s
}

// SetLastRun tells the scheduler when a task last ran in an earlier process,
// so a restart runs only what is due. Call it before Run; names without a
// task are ignored.
func (s *Scheduler) SetLastRun(name string, at time.Time) {
	if _, ok := s.triggers[name]; !ok {
		return
	}
	s.mu.Lock()
	s.last[name] = at
	s.mu.Unlock()
}

// SetSchedule overrides a task's interval and pause state and reschedules it
// at once. Apply stored overrides before Run, or any time after.
func (s *Scheduler) SetSchedule(name string, sc Schedule) error {
	ch, ok := s.resched[name]
	if !ok {
		return ErrUnknownSource
	}
	s.mu.Lock()
	if sc.Interval == 0 && !sc.Paused {
		delete(s.over, name)
	} else {
		s.over[name] = sc
	}
	s.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
	return nil
}

// Schedules returns every task's default and effective timing.
func (s *Scheduler) Schedules() map[string]TaskSchedule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]TaskSchedule, len(s.tasks))
	for _, t := range s.tasks {
		o := s.over[t.Name]
		eff := t.Interval
		if o.Interval > 0 {
			eff = o.Interval
		}
		out[t.Name] = TaskSchedule{Default: t.Interval, Effective: eff, Paused: o.Paused, LastRun: s.last[t.Name]}
	}
	return out
}

func (s *Scheduler) timing(t Task) (time.Duration, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := s.over[t.Name]
	if o.Interval > 0 {
		return o.Interval, o.Paused
	}
	return t.Interval, o.Paused
}

// Sources lists task names in registration order.
func (s *Scheduler) Sources() []string {
	names := make([]string, len(s.tasks))
	for i, t := range s.tasks {
		names[i] = t.Name
	}
	return names
}

// Intervals returns each scheduled source's effective run interval.
func (s *Scheduler) Intervals() map[string]time.Duration {
	out := make(map[string]time.Duration, len(s.tasks))
	for name, sc := range s.Schedules() {
		out[name] = sc.Effective
	}
	return out
}

// Trigger asks a task to run as soon as it is idle, without waiting for a
// slot. Repeated triggers while a run is pending collapse into one.
func (s *Scheduler) Trigger(name string) error { return signal(s.triggers, name) }

// Queue is Trigger for automatic follow-up work: the run waits for a slot
// like a timed run does.
func (s *Scheduler) Queue(name string) error { return signal(s.queued, name) }

func signal(chans map[string]chan struct{}, name string) error {
	ch, ok := chans[name]
	if !ok {
		return ErrUnknownSource
	}
	select {
	case ch <- struct{}{}:
	default:
	}
	return nil
}

// Run blocks until ctx is done and every task loop has returned.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range s.tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.loop(ctx, t)
		}()
	}
	wg.Wait()
}

func (s *Scheduler) loop(ctx context.Context, t Task) {
	failures := 0
	s.mu.RLock()
	lastRun := s.last[t.Name]
	s.mu.RUnlock()
	// untilDue is the wait until the next timed run; 0 when never run.
	untilDue := func() time.Duration {
		if lastRun.IsZero() {
			return 0
		}
		iv, _ := s.timing(t)
		return max(time.Until(lastRun.Add(iv)), 0)
	}
	timer := time.NewTimer(untilDue())
	defer timer.Stop()
	reset := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(max(d, 0))
	}
	for {
		asked, now := false, false // asked: runs even when paused; now: skips the slot queue
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.triggers[t.Name]:
			asked, now = true, true
			slog.Info("sync triggered", "source", t.Name)
		case <-s.queued[t.Name]:
			asked = true
		case <-s.resched[t.Name]:
			// Interval or pause changed: wait out the rest of the new interval.
			reset(untilDue())
			continue
		}

		if interval, paused := s.timing(t); paused && !asked {
			reset(interval)
			continue
		}
		if !now {
			select {
			case <-ctx.Done():
				return
			case s.slots <- struct{}{}:
			case <-s.triggers[t.Name]: // asked for while waiting
				asked, now = true, true
				slog.Info("sync triggered", "source", t.Name)
			}
		}
		// The interval or pause may have changed during the wait.
		interval, paused := s.timing(t)
		if paused && !asked {
			<-s.slots
			reset(interval)
			continue
		}
		err := t.Fn(ctx)
		if !now {
			<-s.slots
		}
		if ctx.Err() != nil {
			return
		}
		lastRun = time.Now()
		s.mu.Lock()
		s.last[t.Name] = lastRun
		s.mu.Unlock()
		delay := interval
		switch {
		case err == nil:
			failures = 0
		case errors.Is(err, ErrAlreadyRunning):
			failures = 0
			slog.Info("sync skipped: already running elsewhere", "source", t.Name)
		default:
			failures++
			delay = min(interval, retryBase<<min(failures-1, 10))
			slog.Warn("sync will retry", "source", t.Name, "failures", failures, "in", delay, "err", err)
		}
		reset(delay)
	}
}
