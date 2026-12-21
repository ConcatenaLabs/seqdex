package oceanwallet

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func withStreamTimings(t *testing.T, healthy, pauseMin, pauseMax time.Duration) {
	t.Helper()
	oh, omin, omax := streamHealthy, streamPauseMin, streamPauseMax
	streamHealthy, streamPauseMin, streamPauseMax = healthy, pauseMin, pauseMax
	t.Cleanup(func() { streamHealthy, streamPauseMin, streamPauseMax = oh, omin, omax })
}

// droppingWallet accepts both notification streams, sends the header and ends them at once
// with Unavailable.
type droppingWallet struct {
	fakeWallet
	mu    sync.Mutex
	opens map[string][]time.Time
	n     atomic.Int64
}

func (d *droppingWallet) opened(what string) {
	d.mu.Lock()
	d.opens[what] = append(d.opens[what], time.Now())
	d.mu.Unlock()
	d.n.Add(1)
}

func (d *droppingWallet) times(what string) []time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Time(nil), d.opens[what]...)
}

func (d *droppingWallet) TransactionNotifications(
	_ *pb.TransactionNotificationsRequest, s pb.NotificationService_TransactionNotificationsServer,
) error {
	if err := s.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	d.opened("tx")
	return status.Error(codes.Unavailable, "ending at once")
}

func (d *droppingWallet) UtxosNotifications(
	_ *pb.UtxosNotificationsRequest, s pb.NotificationService_UtxosNotificationsServer,
) error {
	if err := s.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	d.opened("utxo")
	return status.Error(codes.Unavailable, "ending at once")
}

func serveDropping(t *testing.T, f *droppingWallet) (*grpc.Server, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterWalletServiceServer(srv, f)
	pb.RegisterNotificationServiceServer(srv, f)
	go srv.Serve(lis)
	return srv, lis.Addr().String()
}

// A stream that ends as soon as it is opened is reopened with a growing pause, and the client
// gives up walletWait after the first break, however many times the stream was opened.
func TestStreamEndingAtOnceBacksOffAndGivesUpAtTheDeadline(t *testing.T) {
	const wait = 1500 * time.Millisecond
	gaveUp := withWait(t, wait)
	withStreamTimings(t, time.Minute, 20*time.Millisecond, 160*time.Millisecond)

	f := &droppingWallet{opens: map[string][]time.Time{}}
	srv, addr := serveDropping(t, f)
	defer srv.Stop()

	start := time.Now()
	w, err := NewService(addr)
	require.NoError(t, err)
	defer w.Close()

	require.Eventually(t, func() bool { return gaveUp() == 2 }, 15*time.Second, 20*time.Millisecond)
	require.GreaterOrEqual(t, time.Since(start), wait-100*time.Millisecond, "not before the deadline")
	require.Less(t, time.Since(start), wait+3*time.Second)

	for _, what := range []string{"tx", "utxo"} {
		ts := f.times(what)
		// 20+40+80+160+160... over 1.5 s is about a dozen opens; a tight loop makes thousands.
		require.GreaterOrEqual(t, len(ts), 5, what)
		require.Less(t, len(ts), 25, what)
		// the pause grows, up to its cap
		require.GreaterOrEqual(t, ts[2].Sub(ts[1]), 35*time.Millisecond, what)
		require.GreaterOrEqual(t, ts[3].Sub(ts[2]), 70*time.Millisecond, what)
		require.GreaterOrEqual(t, ts[4].Sub(ts[3]), 140*time.Millisecond, what)
	}
	// nothing is opened once it has given up
	n := f.n.Load()
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, n, f.n.Load())
}

// script describes the streams a listener sees one after the other: each delivers `msgs`
// messages, stays open for `life`, then fails.
type scriptedStream struct {
	msgs int
	life time.Duration
}

type listenRun struct {
	m       *notify
	reopens []time.Time
	mu      sync.Mutex
	done    chan struct{}
}

func runListen(t *testing.T, script []scriptedStream) *listenRun {
	m := &notify{closed: make(chan struct{}), reopened: make(chan struct{}, 1)}
	r := &listenRun{m: m, done: make(chan struct{})}
	idx := 0
	sent := 0
	var openedAt time.Time
	openedAt = time.Now()
	deliver := func() error {
		if idx >= len(script) { // the script is over: stay open until closed
			<-m.closed
			return errClosed
		}
		s := script[idx]
		if sent < s.msgs {
			sent++
			return nil
		}
		if rem := s.life - time.Since(openedAt); rem > 0 {
			select {
			case <-time.After(rem):
			case <-m.closed:
				return errClosed
			}
		}
		return status.Error(codes.Unavailable, "scripted end")
	}
	reopen := func(context.Context) error {
		r.mu.Lock()
		r.reopens = append(r.reopens, time.Now())
		r.mu.Unlock()
		idx++
		sent = 0
		openedAt = time.Now()
		return nil
	}
	go func() { defer close(r.done); m.listen("tx", deliver, reopen) }()
	// registered at once: a failed assertion must not leave the listener running while the
	// timing variables are restored
	t.Cleanup(r.stop)
	return r
}

// stop closes the listener and waits for it; calling it twice is fine.
func (r *listenRun) stop() {
	r.m.closeOnce.Do(func() { close(r.m.closed) })
	<-r.done
}
func (r *listenRun) times() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.reopens...)
}

// A stream that delivers a message starts the back-off and the deadline again.
func TestAStreamThatDeliveredResetsTheBackoff(t *testing.T) {
	gaveUp := withWait(t, time.Minute)
	withStreamTimings(t, time.Minute, 50*time.Millisecond, 200*time.Millisecond)

	script := []scriptedStream{
		{}, {}, {}, {}, // end at once: pauses of 50, 100, 200, 200 ms
		{msgs: 1}, // delivers, then ends: opened again without a pause
		{}, {},    // end at once: the pause is 50 ms again, then 100
		{}, // the script ends here
	}
	r := runListen(t, script)
	require.Eventually(t, func() bool { return len(r.times()) == len(script) }, 10*time.Second, 10*time.Millisecond)
	ts := r.times()

	gap := func(i int) time.Duration { return ts[i].Sub(ts[i-1]) }
	require.GreaterOrEqual(t, gap(1), 90*time.Millisecond)
	require.GreaterOrEqual(t, gap(2), 190*time.Millisecond)
	require.GreaterOrEqual(t, gap(3), 190*time.Millisecond) // at the cap
	// stream 5 delivered: its reopening is not delayed
	require.Less(t, gap(4), 40*time.Millisecond)
	// and the next ones start from the shortest pause again
	require.GreaterOrEqual(t, gap(5), 45*time.Millisecond)
	require.Less(t, gap(5), 120*time.Millisecond)
	require.GreaterOrEqual(t, gap(6), 90*time.Millisecond)
	require.Zero(t, gaveUp())
}

// A stream that stayed open for streamHealthy is as good as one that delivered: the deadline
// counts from its end, so streams of that life never exhaust walletWait.
func TestAStreamOpenLongEnoughResetsTheDeadline(t *testing.T) {
	gaveUp := withWait(t, 300*time.Millisecond)
	withStreamTimings(t, 50*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond)

	script := make([]scriptedStream, 8)
	for i := range script {
		script[i] = scriptedStream{life: 80 * time.Millisecond}
	}
	r := runListen(t, script)
	// 8 streams of 80 ms outlast the 300 ms wait several times over
	require.Eventually(t, func() bool { return len(r.times()) == len(script) }, 10*time.Second, 10*time.Millisecond)
	require.Zero(t, gaveUp())
}

// Without a healthy stream in between, the deadline counts from the first break.
func TestTheDeadlineCountsFromTheFirstBreak(t *testing.T) {
	gaveUp := withWait(t, 400*time.Millisecond)
	withStreamTimings(t, time.Minute, 20*time.Millisecond, 100*time.Millisecond)

	script := make([]scriptedStream, 1000)
	start := time.Now()
	r := runListen(t, script)
	require.Eventually(t, func() bool { return gaveUp() == 1 }, 10*time.Second, 10*time.Millisecond)
	<-r.done
	require.GreaterOrEqual(t, time.Since(start), 380*time.Millisecond)
	require.Less(t, len(r.times()), 20)
}

// A reopening that blocks is cut off at the deadline, and none is started once it has passed.
func TestReopenHonoursTheRemainingDeadline(t *testing.T) {
	gaveUp := withWait(t, 400*time.Millisecond)
	withStreamTimings(t, time.Minute, 20*time.Millisecond, 100*time.Millisecond)

	m := &notify{closed: make(chan struct{}), reopened: make(chan struct{}, 1)}
	var mu sync.Mutex
	var starts, ends []time.Time
	reopen := func(ctx context.Context) error {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		<-ctx.Done() // the wallet never answers
		mu.Lock()
		ends = append(ends, time.Now())
		mu.Unlock()
		return ctx.Err()
	}
	deliver := func() error { return status.Error(codes.Unavailable, "gone") }
	done := make(chan struct{})
	start := time.Now()
	go func() { defer close(done); m.listen("tx", deliver, reopen) }()
	t.Cleanup(func() { m.closeOnce.Do(func() { close(m.closed) }); <-done })

	require.Eventually(t, func() bool { return gaveUp() == 1 }, 10*time.Second, 10*time.Millisecond)
	<-done
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 380*time.Millisecond)
	require.Less(t, elapsed, 400*time.Millisecond+300*time.Millisecond, "the blocked reopening outlived the deadline")
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, starts, 1, "no second attempt after the deadline")
	require.Len(t, ends, 1)
}

func TestNoAttemptAfterTheDeadline(t *testing.T) {
	calls := 0
	err := waitForWalletUntil(make(chan struct{}), time.Now().Add(-time.Second), func(context.Context) error {
		calls++
		return nil
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, calls)
}

// The deadline ends the establishment of a stream, not the stream: one opened in time keeps
// delivering after the context it was opened with has ended.
func TestEstablishedStreamOutlivesTheEstablishmentContext(t *testing.T) {
	send := make(chan struct{})
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	defer srv.Stop()
	pb.RegisterNotificationServiceServer(srv, headerThenSend{send: send})
	go srv.Serve(lis)
	conn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	mctx, mcancel := context.WithCancel(context.Background())
	defer mcancel()
	m := &notify{ctx: mctx, cancel: mcancel, client: pb.NewNotificationServiceClient(conn)}

	est, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	stream, err := m.openTxStream(est)
	require.NoError(t, err)
	cancel() // the establishment deadline passes
	time.Sleep(50 * time.Millisecond)
	close(send)
	got, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, "ok", got.GetTxid())

	// an establishment already out of time fails
	done, stop := context.WithCancel(context.Background())
	stop()
	_, err = m.openTxStream(done)
	require.Error(t, err)
}

type headerThenSend struct {
	pb.UnimplementedNotificationServiceServer
	send chan struct{}
}

func (h headerThenSend) TransactionNotifications(_ *pb.TransactionNotificationsRequest, s pb.NotificationService_TransactionNotificationsServer) error {
	if err := s.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	select {
	case <-h.send:
		return s.Send(&pb.TransactionNotificationsResponse{Txid: "ok"})
	case <-s.Context().Done():
		return s.Context().Err()
	}
}

func (h headerThenSend) UtxosNotifications(_ *pb.UtxosNotificationsRequest, s pb.NotificationService_UtxosNotificationsServer) error {
	if err := s.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	<-s.Context().Done()
	return s.Context().Err()
}
