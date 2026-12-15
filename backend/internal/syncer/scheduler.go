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

// ErrUnknownSource is returned by Trigger for a source with no task.
var ErrUnknownSource = errors.New("unknown source")

type Task struct {
	Name     string
	Interval time.Duration
	Fn       func(context.Context) error
}

// Scheduler runs each task immediately, then every Interval, and on demand.
type Scheduler struct {
	tasks    []Task
	triggers map[string]chan struct{}
	resched  map[string]chan struct{}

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
	LastRun   time.Time // zero until it ran in this process
}

func NewScheduler(tasks ...Task) *Scheduler {
	s := &Scheduler{tasks: tasks, triggers: make(map[string]chan struct{}, len(tasks)), resched: make(map[string]chan struct{}, len(tasks)),
		over: map[string]Schedule{}, last: map[string]time.Time{}}
	for _, t := range tasks {
		s.triggers[t.Name] = make(chan struct{}, 1)
		s.resched[t.Name] = make(chan struct{}, 1)
	}
	return s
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

// Trigger asks a task to run as soon as it is idle. Repeated triggers while a
// run is pending collapse into one.
// Intervals returns each scheduled source's effective run interval.
func (s *Scheduler) Intervals() map[string]time.Duration {
	out := make(map[string]time.Duration, len(s.tasks))
	for name, sc := range s.Schedules() {
		out[name] = sc.Effective
	}
	return out
}

func (s *Scheduler) Trigger(name string) error {
	ch, ok := s.triggers[name]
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
	timer := time.NewTimer(0)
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
	var lastRun time.Time
	for {
		manual := false
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.triggers[t.Name]:
			manual = true
			slog.Info("sync triggered", "source", t.Name)
		case <-s.resched[t.Name]:
			// Interval or pause changed: wait out the rest of the new interval.
			iv, _ := s.timing(t)
			if lastRun.IsZero() {
				reset(0)
			} else {
				reset(time.Until(lastRun.Add(iv)))
			}
			continue
		}

		interval, paused := s.timing(t)
		if paused && !manual {
			reset(interval)
			continue
		}
		err := t.Fn(ctx)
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
