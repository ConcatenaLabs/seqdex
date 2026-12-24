package elements_scanner

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Many scanners asking for one key at once make one call; the cache never holds
// more than its bound; a timed entry is asked again once it is old.
func TestBoundedCache(t *testing.T) {
	c := newBoundedCache[int, int](100, 0)
	var calls int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.getOrLoad(7, func() (int, error) {
				atomic.AddInt64(&calls, 1)
				time.Sleep(50 * time.Millisecond)
				return 49, nil
			}, nil)
			if err != nil || v != 49 {
				t.Errorf("got %d, %v", v, err)
			}
		}()
	}
	wg.Wait()
	if calls != 1 {
		t.Fatalf("200 callers at once made %d calls, not 1", calls)
	}
	for i := 0; i < 1000; i++ {
		c.put(i, i)
	}
	if n := c.len(); n > 100 {
		t.Fatalf("%d entries past the bound of 100", n)
	}
	tc := newBoundedCache[string, int](4, 30*time.Millisecond)
	n := 0
	load := func() (int, error) { n++; return n, nil }
	a, _ := tc.getOrLoad("tip", load, nil)
	b, _ := tc.getOrLoad("tip", load, nil)
	time.Sleep(40 * time.Millisecond)
	d, _ := tc.getOrLoad("tip", load, nil)
	if a != 1 || b != 1 || d != 2 {
		t.Fatalf("timed entry: %d %d %d, want 1 1 2", a, b, d)
	}
	// an answer keep refuses (a header not found yet) is asked again
	k := newBoundedCache[string, *int](4, 0)
	m := 0
	for i := 0; i < 3; i++ {
		_, _ = k.getOrLoad("h", func() (*int, error) { m++; return nil, nil }, func(p *int) bool { return p != nil })
	}
	if m != 3 {
		t.Fatalf("a refused answer was kept: %d loads", m)
	}
}

func TestBoundedCacheGetOrLoadContextCancellation(t *testing.T) {
	c := newBoundedCache[string, int](8, 0)
	started := make(chan struct{})
	release := make(chan struct{})

	ctxA, cancelA := context.WithCancel(context.Background())
	errA := make(chan error, 1)
	go func() {
		_, err := c.getOrLoadContext(ctxA, "k", func() (int, error) {
			close(started)
			<-release
			return 42, nil
		}, nil)
		errA <- err
	}()
	<-started

	// Second caller joins the same in-flight load without cancelling.
	resB := make(chan int, 1)
	errB := make(chan error, 1)
	go func() {
		v, err := c.getOrLoadContext(context.Background(), "k", func() (int, error) {
			t.Error("unexpected second load")
			return 0, nil
		}, nil)
		resB <- v
		errB <- err
	}()
	time.Sleep(20 * time.Millisecond)

	cancelA()
	select {
	case err := <-errA:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled caller got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled caller did not unblock promptly")
	}

	close(release)
	select {
	case err := <-errB:
		if err != nil {
			t.Fatalf("non-cancelled caller got error %v", err)
		}
		if v := <-resB; v != 42 {
			t.Fatalf("non-cancelled caller got %d, want 42", v)
		}
	case <-time.After(time.Second):
		t.Fatal("non-cancelled caller did not finish after release")
	}
}
