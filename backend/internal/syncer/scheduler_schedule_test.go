package syncer

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchedulerPauseAndOverride(t *testing.T) {
	var runs atomic.Int32
	s := NewScheduler(Task{Name: "x", Interval: time.Hour, Fn: func(context.Context) error { runs.Add(1); return nil }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	wait := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for runs.Load() < want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := runs.Load(); got < want {
			t.Fatalf("runs = %d, want >= %d", got, want)
		}
	}
	wait(1) // the immediate first run

	// A short override reschedules at once: more runs follow quickly.
	if err := s.SetSchedule("x", Schedule{Interval: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	wait(3)
	if sc := s.Schedules()["x"]; sc.Effective != 20*time.Millisecond || sc.Default != time.Hour {
		t.Fatalf("schedules = %+v", sc)
	}

	// Paused: timed runs stop, a manual trigger still runs.
	if err := s.SetSchedule("x", Schedule{Interval: 20 * time.Millisecond, Paused: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	before := runs.Load()
	time.Sleep(120 * time.Millisecond)
	if runs.Load() != before {
		t.Fatalf("paused task ran: %d -> %d", before, runs.Load())
	}
	if err := s.Trigger("x"); err != nil {
		t.Fatal(err)
	}
	wait(before + 1)

	if err := s.SetSchedule("nope", Schedule{}); err != ErrUnknownSource {
		t.Fatalf("unknown source err = %v", err)
	}
}

// After a restart only due tasks run: not the one that ran recently, even
// with a stored override, but the overdue one and the one that never ran.
func TestSchedulerRunsOnlyDueAfterRestart(t *testing.T) {
	var recent, overridden, overdue, never atomic.Int32
	count := func(n *atomic.Int32) func(context.Context) error {
		return func(context.Context) error { n.Add(1); return nil }
	}
	s := NewScheduler(
		Task{Name: "recent", Interval: time.Hour, Fn: count(&recent)},
		Task{Name: "overridden", Interval: time.Minute, Fn: count(&overridden)},
		Task{Name: "overdue", Interval: time.Hour, Fn: count(&overdue)},
		Task{Name: "never", Interval: time.Hour, Fn: count(&never)},
	)
	s.SetLastRun("recent", time.Now().Add(-10*time.Minute))
	s.SetLastRun("overridden", time.Now().Add(-10*time.Minute))
	s.SetLastRun("overdue", time.Now().Add(-2*time.Hour))
	s.SetLastRun("gone", time.Now())
	if err := s.SetSchedule("overridden", Schedule{Interval: time.Hour}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	time.Sleep(150 * time.Millisecond)
	if r, o, d, n := recent.Load(), overridden.Load(), overdue.Load(), never.Load(); r != 0 || o != 0 || d != 1 || n != 1 {
		t.Fatalf("recent=%d overridden=%d overdue=%d never=%d, want 0 0 1 1", r, o, d, n)
	}
}

// Timed and queued runs share the slots; a manual trigger does not wait, even
// for a task that is already in the queue.
func TestSchedulerLimitsTimedRuns(t *testing.T) {
	var running, total atomic.Int32
	release := make(chan struct{})
	fn := func(ctx context.Context) error {
		running.Add(1)
		total.Add(1)
		defer running.Add(-1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}
	names := []string{"a", "b", "c", "d", "e", "f"}
	var tasks []Task
	for _, n := range names {
		tasks = append(tasks, Task{Name: n, Interval: time.Hour, Fn: fn})
	}
	idle := Task{Name: "idle", Interval: time.Hour, Fn: fn}
	s := NewScheduler(append(tasks, idle)...)
	s.SetLastRun("idle", time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	settle := func(want int32, what string) {
		t.Helper()
		time.Sleep(100 * time.Millisecond)
		if got := running.Load(); got != want {
			t.Fatalf("%s: running = %d, want %d", what, got, want)
		}
	}
	settle(maxTimedRuns, "startup")
	if err := s.Queue("idle"); err != nil {
		t.Fatal(err)
	}
	settle(maxTimedRuns, "queued")
	if err := s.Trigger("idle"); err != nil {
		t.Fatal(err)
	}
	settle(maxTimedRuns+1, "manual")

	close(release)
	settle(0, "released")
	if got := total.Load(); got != int32(len(names))+1 {
		t.Fatalf("total runs = %d, want %d", got, len(names)+1)
	}
}
