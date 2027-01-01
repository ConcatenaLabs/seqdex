package relayp2p

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	SyncProtocol          protocol.ID = "/seqdex/negentropy/1.0.0"
	maxInboundSync                    = 16
	maxInboundSyncPerPeer             = 2
	syncWorkers                       = 4
)

// One stream reconciles one topic. Frames have a uint32 big-endian byte
// length. The initiator sends the topic, exchanges Negentropy V1 messages,
// then sends its extra records (header and payload pairs) and requests the
// missing IDs (concatenated 32-byte IDs). The responder returns those records.
// A single zero byte terminates each phase, including the final response.
// After the request terminator the initiator half-closes its write side.
const maxRecords = relaymesh.DefaultMaxRecordsPerTopic + relaymesh.DefaultMaxTombstonesPerTopic

var end = []byte{0}

func isEnd(b []byte) bool { return len(b) == 1 && b[0] == 0 }

func writeFrame(w io.Writer, b []byte) error {
	if len(b) == 0 {
		return relaymesh.ErrTruncated
	}
	if len(b) > relaymesh.MaxFrameBytes {
		return relaymesh.ErrOversized
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	n, err := w.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 {
		return nil, relaymesh.ErrTruncated
	}
	if n > relaymesh.MaxFrameBytes {
		return nil, relaymesh.ErrOversized
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func (m *Mesh) reconciler(t relaymesh.Topic) (*relaymesh.Reconciler, error) {
	if m.topics[t] == nil {
		return nil, relaymesh.ErrTopic
	}
	index, err := relaymesh.NewIndex(m.store.Keys(t, now()))
	if err != nil {
		return nil, err
	}
	return relaymesh.NewReconciler(index, relaymesh.ReconcilerConfig{})
}

// Sync reconciles in both directions. The deadline covers negotiation, all
// rounds and the record transfer, even if a peer keeps sending partial frames.
func (m *Mesh) Sync(ctx context.Context, id peer.ID, t relaymesh.Topic) error {
	if m.topics[t] == nil {
		return relaymesh.ErrTopic
	}
	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	s, err := m.host.NewStream(ctx, id, SyncProtocol)
	if err != nil {
		return err
	}
	return runStream(ctx, s, func() error { return m.initiate(s, t) })
}

func (m *Mesh) handleSync(s network.Stream) {
	id := s.Conn().RemotePeer()
	m.inboundMu.Lock()
	if m.inbound >= maxInboundSync || m.inboundByPeer[id] >= maxInboundSyncPerPeer {
		m.inboundMu.Unlock()
		s.Reset()
		return
	}
	m.inbound++
	m.inboundByPeer[id]++
	m.inboundMu.Unlock()
	defer func() {
		m.inboundMu.Lock()
		m.inbound--
		m.inboundByPeer[id]--
		if m.inboundByPeer[id] == 0 {
			delete(m.inboundByPeer, id)
		}
		m.inboundMu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(m.ctx, m.timeout)
	defer cancel()
	runStream(ctx, s, func() error { return m.respond(s) })
}

func runStream(ctx context.Context, s network.Stream, exchange func() error) error {
	deadline, _ := ctx.Deadline()
	if err := s.SetDeadline(deadline); err != nil {
		s.Reset()
		return err
	}
	stop := context.AfterFunc(ctx, func() { s.Reset() })
	err := exchange()
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		s.Reset()
		return err
	}
	return s.Close()
}

func (m *Mesh) initiate(s network.Stream, t relaymesh.Topic) error {
	r, err := m.reconciler(t)
	if err != nil {
		return err
	}
	if err := writeFrame(s, []byte(t.String())); err != nil {
		return err
	}
	msg, err := r.Init()
	if err != nil {
		return err
	}
	var have, need [][32]byte
	for {
		if err := writeFrame(s, msg); err != nil {
			return err
		}
		reply, err := readFrame(s)
		if err != nil {
			return err
		}
		next, h, n, done, err := r.Step(reply)
		if err != nil {
			return err
		}
		if len(have)+len(h) > maxRecords || len(need)+len(n) > maxRecords {
			return relaymesh.ErrOversized
		}
		have = append(have, h...)
		need = append(need, n...)
		if done {
			break
		}
		msg = next
	}
	if err := writeFrame(s, end); err != nil {
		return err
	}
	if err := m.sendRecords(s, t, have); err != nil {
		return err
	}
	wanted := make(map[[32]byte]bool, len(need))
	var batch []byte
	for _, id := range need {
		wanted[id] = true
		batch = append(batch, id[:]...)
		if len(batch) == relaymesh.MaxFrameBytes {
			if err := writeFrame(s, batch); err != nil {
				return err
			}
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := writeFrame(s, batch); err != nil {
			return err
		}
	}
	if err := writeFrame(s, end); err != nil {
		return err
	}
	// Signal that all requests are on the wire before the responder
	// closes its read side. Keep reading until its final acknowledgement.
	if err := s.CloseWrite(); err != nil {
		return err
	}
	return m.receiveRecords(s, s.Conn().RemotePeer(), t, wanted)
}

func (m *Mesh) respond(s network.Stream) error {
	name, err := readFrame(s)
	if err != nil {
		return err
	}
	t, err := relaymesh.ParseTopic(string(name))
	if err != nil {
		return err
	}
	r, err := m.reconciler(t)
	if err != nil {
		return err
	}
	for rounds := 0; ; rounds++ {
		msg, err := readFrame(s)
		if err != nil {
			return err
		}
		if isEnd(msg) {
			if rounds == 0 {
				return relaymesh.ErrSessionState
			}
			break
		}
		reply, _, _, _, err := r.Step(msg)
		if err != nil {
			return err
		}
		if err := writeFrame(s, reply); err != nil {
			return err
		}
	}
	if err := m.receiveRecords(s, s.Conn().RemotePeer(), t, nil); err != nil {
		return err
	}
	ids := make(map[[32]byte]bool)
	for {
		b, err := readFrame(s)
		if err != nil {
			return err
		}
		if isEnd(b) {
			break
		}
		if len(b)%32 != 0 {
			return relaymesh.ErrRecord
		}
		if len(ids)+len(b)/32 > maxRecords {
			return relaymesh.ErrOversized
		}
		for len(b) > 0 {
			id := [32]byte(b[:32])
			if ids[id] {
				return relaymesh.ErrRecord
			}
			ids[id] = true
			b = b[32:]
		}
	}
	var trailing [1]byte
	if n, err := s.Read(trailing[:]); n != 0 || !errors.Is(err, io.EOF) {
		return relaymesh.ErrTrailing
	}
	return m.sendRecords(s, t, slices.Collect(maps.Keys(ids)))
}

func (m *Mesh) sendRecords(w io.Writer, t relaymesh.Topic, ids [][32]byte) error {
	for _, id := range ids {
		e, ok := m.store.Get(t, id, now())
		if !ok {
			continue // expired or superseded since the snapshot
		}
		h, err := header(e)
		if err != nil {
			return err
		}
		if err := writeFrame(w, h); err != nil {
			return err
		}
		if err := writeFrame(w, e.Payload); err != nil {
			return err
		}
	}
	return writeFrame(w, end)
}

func (m *Mesh) receiveRecords(r io.Reader, from peer.ID, t relaymesh.Topic, wanted map[[32]byte]bool) error {
	for count := 0; ; count++ {
		h, err := readFrame(r)
		if err != nil {
			return err
		}
		if isEnd(h) {
			return nil
		}
		if count >= maxRecords {
			return relaymesh.ErrOversized
		}
		allowed := m.allowPeer(from)
		payload, err := readFrame(r)
		if err != nil {
			return err
		}
		e, err := decodeHeader(h, payload)
		if err != nil {
			return err
		}
		if e.Topic != t {
			return relaymesh.ErrTopic
		}
		if wanted != nil {
			id := e.SigningDigest()
			if !wanted[id] {
				return relaymesh.ErrRecord
			}
			delete(wanted, id)
		}
		if !allowed {
			continue
		}
		_, err = m.store.Put(e, now())
		// Concurrent gossip and cancellations can change either snapshot.
		if err != nil && !benign(err) {
			return err
		}
	}
}

type syncJob struct {
	id     peer.ID
	topics []relaymesh.Topic
}

type syncResult struct {
	id  peer.ID
	err error
}

type syncRetry struct {
	delay time.Duration
	next  time.Time
}

func (m *Mesh) periodicSync(interval time.Duration) {
	defer m.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	jobs := make(chan syncJob)
	// Each active peer can finish after cancellation without a waiting receiver.
	results := make(chan syncResult, syncWorkers)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer close(jobs)
	for range syncWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				var err error
				for _, topic := range job.topics {
					if err = m.Sync(m.ctx, job.id, topic); err != nil {
						break
					}
				}
				results <- syncResult{job.id, err}
			}
		}()
	}

	active := make(map[peer.ID]bool)
	retries := make(map[peer.ID]syncRetry)
	var pending []syncJob
	for {
		// Drain each snapshot in order, even when it takes several ticks.
		var dispatch chan syncJob
		var next syncJob
		if len(pending) > 0 && len(active) < syncWorkers {
			dispatch, next = jobs, pending[0]
		}
		select {
		case <-m.ctx.Done():
			return
		case dispatch <- next:
			active[next.id] = true
			pending = pending[1:]
		case result := <-results:
			delete(active, result.id)
			if result.err == nil {
				delete(retries, result.id)
				continue
			}
			// Skip at least the next normal tick, then double up to five minutes.
			base := max(time.Second, 2*min(interval, time.Minute))
			delay := min(max(base, 2*retries[result.id].delay), 5*time.Minute)
			retries[result.id] = syncRetry{delay, time.Now().Add(delay)}
		case tick := <-ticker.C:
			m.store.Prune(now())
			if len(pending) > 0 {
				continue
			}
			byPeer := make(map[peer.ID][]relaymesh.Topic)
			for t, topic := range m.topics {
				for _, id := range topic.ListPeers() {
					byPeer[id] = append(byPeer[id], t)
				}
			}
			for id := range retries {
				if _, ok := byPeer[id]; !ok {
					delete(retries, id)
				}
			}
			for id, topics := range byPeer {
				if !active[id] && !tick.Before(retries[id].next) {
					pending = append(pending, syncJob{id, topics})
				}
			}
		}
	}
}
