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
