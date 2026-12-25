package observability

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeStore struct {
	mu       sync.Mutex
	inserted int
}

func (f *fakeStore) InsertBatch(ctx context.Context, evs []Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inserted += len(evs)
	return nil
}
func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inserted
}

func waitFor(t *testing.T, want int, get func() int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if get() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d, got %d", want, get())
}

func TestRecordNonBlockingWhenFull(t *testing.T) {
	// Build without starting the goroutine so nothing drains the channel.
	r := newRecorder(&fakeStore{}, recorderCfg{bufferSize: 2, batchSize: 10, flushInterval: time.Hour})
	r.ch <- Event{}
	r.ch <- Event{} // channel now full
	done := make(chan struct{})
	go func() { r.Record(Event{}); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Record blocked on a full buffer")
	}
	if r.Dropped() != 1 {
		t.Fatalf("expected 1 dropped, got %d", r.Dropped())
	}
}

// The flush reports drops when there are new ones, not on every tick after.
func TestDropsAreLoggedOnlyWhenTheyGrow(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	synctest.Test(t, func(t *testing.T) {
		r := newRecorder(&fakeStore{}, recorderCfg{bufferSize: 1, batchSize: 10, flushInterval: time.Second})
		r.Record(Event{})
		r.Record(Event{})
		r.start()
		time.Sleep(3500 * time.Millisecond)
		atomic.AddInt64(&r.dropped, 1)
		time.Sleep(2 * time.Second)
		err := r.Close()
		if err != nil {
			t.Fatal(err)
		}
	})
	if n := strings.Count(out.String(), "dropped"); n != 2 {
		t.Errorf("two drops were logged %d times over five ticks, want 2:\n%s", n, out.String())
	}
}

func TestFlushOnBatchSize(t *testing.T) {
	fs := &fakeStore{}
	r := newRecorder(fs, recorderCfg{bufferSize: 16, batchSize: 3, flushInterval: time.Hour})
	r.start()
	defer r.Close()
	for i := 0; i < 3; i++ {
		r.Record(Event{Path: "p"})
	}
	waitFor(t, 3, fs.count)
}

func TestCloseDrainsAndFlushes(t *testing.T) {
	fs := &fakeStore{}
	r := newRecorder(fs, recorderCfg{bufferSize: 16, batchSize: 100, flushInterval: time.Hour})
	r.start()
	r.Record(Event{Path: "a"})
	r.Record(Event{Path: "b"})
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if fs.count() != 2 {
		t.Fatalf("expected 2 flushed on close, got %d", fs.count())
	}
}

func TestNilRecorderSafe(t *testing.T) {
	var r *Recorder
	r.Record(Event{}) // must not panic
	if err := r.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
	if r.Dropped() != 0 {
		t.Fatal("nil Dropped must be 0")
	}
}

func TestDoubleCloseNoPanic(t *testing.T) {
	r := NewRecorder(&fakeStore{})
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

type failingStore struct{}

func (failingStore) InsertBatch(context.Context, []Event) error { return errors.New("down") }

func TestFailedCountsEventsInFailedBatches(t *testing.T) {
	r := newRecorder(failingStore{}, recorderCfg{bufferSize: 16, batchSize: 2, flushInterval: time.Hour})
	r.start()
	r.Record(Event{})
	r.Record(Event{})
	waitFor(t, 2, func() int { return int(r.Failed()) })
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

type panickingStore struct{}

func (panickingStore) InsertBatch(context.Context, []Event) error { panic("boom") }

func TestFailedCountsEventsInPanickedBatches(t *testing.T) {
	r := newRecorder(panickingStore{}, recorderCfg{bufferSize: 16, batchSize: 2, flushInterval: time.Hour})
	r.start()
	defer r.Close()
	r.Record(Event{})
	r.Record(Event{})
	waitFor(t, 2, func() int { return int(r.Failed()) })
	// Still running: a second batch is taken and counted too.
	r.Record(Event{})
	r.Record(Event{})
	waitFor(t, 4, func() int { return int(r.Failed()) })
}
