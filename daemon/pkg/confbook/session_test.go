package confbook

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vulpemventures/go-elements/blech32"
)

func address(t *testing.T, hrp string, version byte, key Point, length int) string {
	t.Helper()
	payload := append(key[:], make([]byte, length)...)
	data, err := blech32.ConvertBits(payload, 8, 5, true)
	check(t, err, nil)
	enc, err := blech32.EncodingTypeFromSegwitVersion(version)
	check(t, err, nil)
	a, err := blech32.Encode(hrp, append([]byte{version}, data...), enc)
	check(t, err, nil)
	return a
}

func TestBlindingKey(t *testing.T) {
	key := point(7)
	for _, program := range []struct {
		version byte
		length  int
	}{{0, 20}, {0, 32}, {1, 32}} {
		for _, prefix := range []string{"sqb", "tsqb", "bcrt"} {
			got, err := BlindingKey(address(t, prefix, program.version, key, program.length))
			check(t, err, nil)
			if got != key {
				t.Fatal("wrong blinding key")
			}
		}
		for _, prefix := range []string{"lq", "tlq", "el"} {
			_, err := BlindingKey(address(t, prefix, program.version, key, program.length))
			check(t, err, ErrOffer)
		}
	}
	a := address(t, "bcrt", 0, key, 20)
	for _, bad := range []string{"", "sqb1", "bcrt1qqqqqqqqqqqq", "tsqb1" + strings.Repeat("a", 200),
		strings.ToUpper(a[:1]) + a[1:], a[:len(a)-1] + "q", a + "1", address(t, "bc", 0, key, 20),
		address(t, "sqb", 0, Point{2}, 20), address(t, "bcrt", 0, Point{4}, 32),
		address(t, "bcrt", 1, key, 20), address(t, "tsqb", 0, key, 19)} {
		_, err := BlindingKey(bad)
		check(t, err, ErrOffer)
	}
}

func TestRegistry(t *testing.T) {
	var r Registry
	o := Offer{ID: "first", BlindingAddress: address(t, "tsqb", 0, point(2), 20)}
	now := time.Time{}
	check(t, r.Register(Offer{}), ErrOffer)
	check(t, r.Register(Offer{Supervised: true}), ErrSupervised)
	check(t, r.Register(o), nil)
	if got, ok := r.Active(o.ID); !ok || got != o {
		t.Fatal("missing offer")
	}
	r.Disconnect(o.ID, now)
	r.Disconnect(o.ID, now.Add(time.Second))
	if _, ok := r.Active(o.ID); ok {
		t.Fatal("offline maker visible")
	}
	if r.EvictStale(now.Add(90*time.Second-time.Nanosecond)) != 0 || r.EvictStale(now.Add(90*time.Second)) != 1 {
		t.Fatal("wrong disconnect cutoff")
	}
	check(t, r.Register(o), nil)
	r.Disconnect(o.ID, now)
	check(t, r.Register(o), nil)
	if r.EvictStale(now.Add(time.Hour)) != 0 {
		t.Fatal("evicted reconnected maker")
	}
}

func committed(t *testing.T, a Amount, o Opening) Coin {
	t.Helper()
	c, err := Commit(a, o)
	check(t, err, nil)
	return c
}

func nonce(k byte) []byte {
	p := point(k)
	return p[:]
}

func request(t *testing.T) (Quote, SwapRequest) {
	t.Helper()
	a, b, fc := AssetID{1}, AssetID{2}, AssetID{3}
	q := Quote{Genesis: scalar(99), FeeCredit: fc, QuoteAsset: a,
		Maker: Payment{Amount{a, 90, false}, []byte{0x51}, false},
		Taker: Payment{Amount{b, 50, false}, []byte{0x52}, true}}
	r := SwapRequest{V: 90, MakerReceive: 0, TakerReceive: 1, BurnVout: 2,
		Outputs: []Payment{q.Maker, q.Taker,
			{Amount{fc, 90, false}, []byte{0x6a}, false},
			{Amount{fc, 10, false}, []byte{0x53}, false},
			{Amount{a, 0, false}, []byte{0x6a}, true},
			{Amount{b, 2, false}, nil, false},
		}}
	for i, amt := range []Amount{{a, 60, false}, {fc, 100, false}, {a, 30, false}, {b, 52, false}} {
		in := SwapInput{Taker: amt.Asset == a}
		in.Previous.Vout = uint32(i)
		in.Amount = amt
		if amt.Asset != b {
			in.Opening = &Opening{scalar(byte(i + 1)), scalar(byte(i + 11))}
			in.Coin = committed(t, amt, *in.Opening)
		}
		r.Inputs = append(r.Inputs, in)
	}
	return q, r
}

func swap(t *testing.T) (*Session, SwapAccept, map[uint32]Opening) {
	t.Helper()
	q, r := request(t)
	s, err := NewSession(q, r)
	check(t, err, nil)
	local := make([]Opening, len(r.Outputs))
	check(t, BlindLast(q, r, local), nil)
	a, taker := accept(t, s, r, local)
	return s, a, taker
}

func accept(t *testing.T, s *Session, r SwapRequest, local []Opening) (SwapAccept, map[uint32]Opening) {
	t.Helper()
	a := SwapAccept{Version: 2}
	for _, in := range r.Inputs {
		a.Inputs = append(a.Inputs, in.Previous)
	}
	taker := make(map[uint32]Opening)
	for i, p := range r.Outputs {
		out := Output{Coin: Coin{Amount: p.Amount}, Script: p.Script, Nonce: []byte{0}}
		if len(p.Script) > 0 {
			out.Coin = committed(t, p.Amount, local[i])
			if spendable(p.Script) {
				out.Nonce = nonce(byte(i + 1))
			}
		}
		if p.Taker {
			taker[uint32(i)] = local[i]
		}
		a.Outputs = append(a.Outputs, out)
	}
	b, err := s.statement(a.Outputs[r.BurnVout].Coin)
	check(t, err, nil)
	o := local[r.BurnVout]
	proof, err := ProveBurn(b, o.S, o.R)
	check(t, err, nil)
	a.Proof, err = MarshalProof(proof)
	check(t, err, nil)
	return a, taker
}

func TestExplicitTakerInput(t *testing.T) {
	q, r := request(t)
	in := &r.Inputs[0]
	in.Coin, in.Opening = Coin{Amount: in.Amount}, nil
	_, err := NewSession(q, r)
	check(t, err, nil)
	local := make([]Opening, len(r.Outputs))
	check(t, BlindLast(q, r, local), nil)

	in.Asset = q.FeeCredit
	_, err = NewSession(q, r)
	check(t, err, ErrInputs)
	check(t, BlindLast(q, r, local), ErrInputs)
}

func TestRequestRejections(t *testing.T) {
	for name, tc := range map[string]struct {
		want   error
		change func(*Quote, *SwapRequest)
	}{
		"bounds":             {ErrOutputs, func(q *Quote, r *SwapRequest) { r.BurnVout = ^uint32(0) }},
		"zero":               {ErrQuote, func(q *Quote, r *SwapRequest) { r.V = 0 }},
		"notional":           {ErrQuote, func(q *Quote, r *SwapRequest) { r.V++; r.Outputs[2].Value++ }},
		"quote":              {ErrQuote, func(q *Quote, r *SwapRequest) { q.Maker.Value-- }},
		"script":             {ErrQuote, func(q *Quote, r *SwapRequest) { r.Outputs[1].Script = []byte{0x51} }},
		"credit":             {ErrInputs, func(q *Quote, r *SwapRequest) { r.Inputs[1].Taker = true }},
		"duplicate":          {ErrInputs, func(q *Quote, r *SwapRequest) { r.Inputs[2].Previous = r.Inputs[0].Previous }},
		"no taker":           {ErrInputs, func(q *Quote, r *SwapRequest) { r.Inputs[0].Taker = false; r.Inputs[2].Taker = false }},
		"input policy":       {ErrSupervised, func(q *Quote, r *SwapRequest) { r.Inputs[1].Supervised = true }},
		"output policy":      {ErrSupervised, func(q *Quote, r *SwapRequest) { r.Outputs[3].Supervised = true }},
		"undisclosed":        {ErrOpening, func(q *Quote, r *SwapRequest) { r.Inputs[2].Opening = nil }},
		"value":              {ErrOpening, func(q *Quote, r *SwapRequest) { r.Inputs[0].ValueCommitment = Point{} }},
		"asset":              {ErrOpening, func(q *Quote, r *SwapRequest) { r.Inputs[0].AssetGenerator = Point{} }},
		"false disclosure":   {ErrOpening, func(q *Quote, r *SwapRequest) { r.Inputs[0].Opening.R = scalar(3) }},
		"overspend":          {ErrBalance, func(q *Quote, r *SwapRequest) { r.Outputs[3].Value++ }},
		"underpay":           {ErrBalance, func(q *Quote, r *SwapRequest) { r.Outputs[3].Value-- }},
		"asset substitution": {ErrBalance, func(q *Quote, r *SwapRequest) { r.Outputs[3].Asset = q.QuoteAsset }},
		"phantom carrier":    {ErrBalance, func(q *Quote, r *SwapRequest) { r.Outputs[4].Asset = AssetID{9} }},
		"overflow": {ErrBalance, func(q *Quote, r *SwapRequest) {
			i := r.Inputs[3]
			i.Value = ^uint64(0)
			i.Previous.Vout++
			r.Inputs = append(r.Inputs, i)
		}},
		"explicit credit fee": {ErrOutputs, func(q *Quote, r *SwapRequest) { r.Outputs[5].Asset = q.FeeCredit }},
		"second burn":         {ErrOutputs, func(q *Quote, r *SwapRequest) { r.Outputs[4].Value = 1 }},
		"credit diversion":    {ErrOutputs, func(q *Quote, r *SwapRequest) { r.Outputs[3].Taker = true }},
	} {
		t.Run(name, func(t *testing.T) {
			q, r := request(t)
			tc.change(&q, &r)
			_, err := NewSession(q, r)
			check(t, err, tc.want)
		})
	}
	q, r := request(t)
	check(t, BlindLast(q, r, nil), ErrOutputs)
	r.V = 0
	check(t, BlindLast(q, r, nil), ErrQuote)
}

func TestAcceptRejections(t *testing.T) {
	s, good, _ := swap(t)
	for name, tc := range map[string]struct {
		want   error
		change func(*SwapAccept)
	}{
		"version":        {ErrUnsigned, func(a *SwapAccept) { a.Version = 1 }},
		"signed":         {ErrUnsigned, func(a *SwapAccept) { a.SignedInputs = []uint32{1} }},
		"input count":    {ErrInputs, func(a *SwapAccept) { a.Inputs = a.Inputs[:3] }},
		"prevout":        {ErrInputs, func(a *SwapAccept) { a.Inputs[0].Vout++ }},
		"output count":   {ErrOutputs, func(a *SwapAccept) { a.Outputs = a.Outputs[:5] }},
		"proof length":   {ErrProof, func(a *SwapAccept) { a.Proof = a.Proof[:129] }},
		"taker script":   {ErrOutputs, func(a *SwapAccept) { a.Outputs[1].Script[0]++ }},
		"amount":         {ErrOutputs, func(a *SwapAccept) { a.Outputs[1].Value++ }},
		"burn payload":   {ErrOutputs, func(a *SwapAccept) { a.Outputs[2].Script = []byte{0x6a, 0} }},
		"burn nonce":     {ErrOutputs, func(a *SwapAccept) { a.Outputs[2].Nonce = []byte{0, 0} }},
		"missing nonce":  {ErrOutputs, func(a *SwapAccept) { a.Outputs[2].Nonce = nil }},
		"receipt nonce":  {ErrOutputs, func(a *SwapAccept) { a.Outputs[0].Nonce = []byte{0} }},
		"explicit burn":  {ErrPoint, func(a *SwapAccept) { a.Outputs[2].AssetGenerator = Point{} }},
		"blinded fee":    {ErrOutputs, func(a *SwapAccept) { a.Outputs[5].ValueCommitment = point(5) }},
		"commitment sum": {ErrBalance, func(a *SwapAccept) { a.Outputs[1].ValueCommitment = point(6) }},
		"zero burn":      {ErrBlinder, func(a *SwapAccept) { a.Outputs[2].Coin = committed(t, a.Outputs[2].Amount, Opening{}) }},
	} {
		t.Run(name, func(t *testing.T) {
			a := good.clone()
			tc.change(&a)
			check(t, s.Accept(a), tc.want)
			if s.State() != Requested {
				t.Fatal("transitioned after rejection")
			}
		})
	}
}

func TestReusedInputGenerator(t *testing.T) {
	q, r := request(t)
	honest := make([]Opening, len(r.Outputs))
	check(t, BlindLast(q, r, honest), nil)
	// The taker sees only the commitments of the maker's input.
	view := r
	view.Inputs = append([]SwapInput(nil), r.Inputs...)
	view.Inputs[1].Opening = nil
	for _, tc := range []struct {
		out  int
		s    byte
		want error
	}{
		// The taker receipt against the explicit input of its asset.
		{1, 0, ErrBlinder},
		// The others against the blinded inputs of their assets.
		{0, 1, ErrBlinder}, {0, 3, ErrBlinder},
		{2, 2, ErrBlinder},
		{3, 2, ErrBlinder},
		{4, 1, ErrBlinder}, {4, 3, ErrBlinder},
		{0, 40, nil}, {1, 40, nil}, {2, 40, nil}, {3, 40, nil}, {4, 40, nil},
	} {
		t.Run(fmt.Sprintf("output %d blinder %d", tc.out, tc.s), func(t *testing.T) {
			// Move the value blinder so that the commitments still balance.
			v := r.Outputs[tc.out].Value
			o := Opening{S: scalar(tc.s)}
			rest, used := honest[tc.out].contribution(v), o.contribution(v)
			rest.Add(used.Negate())
			rest.PutBytes(&o.R)
			local := append([]Opening(nil), honest...)
			local[tc.out] = o

			s, err := NewSession(q, view)
			check(t, err, nil)
			a, taker := accept(t, s, r, local)
			check(t, s.Accept(a), tc.want)
			if tc.want != nil {
				if s.State() != Requested {
					t.Fatal("transitioned after rejection")
				}
				return
			}
			check(t, s.TakerSign(time.Time{}, taker, func(SwapAccept, []uint32) error { return nil }), nil)
		})
	}
}

func TestBlinderPolicy(t *testing.T) {
	maker := committed(t, Amount{Asset: AssetID{1}, Value: 42}, Opening{scalar(11), scalar(12)})
	for _, o := range []Opening{
		{scalar(11), scalar(13)}, {scalar(14), scalar(12)}, {scalar(12), scalar(14)},
		{scalar(14), scalar(14)}, {scalar(0), scalar(14)}, {scalar(13), scalar(0)},
	} {
		burn := committed(t, Amount{Asset: AssetID{2}, Value: 17}, o)
		check(t, independent(maker, burn), ErrBlinder)
	}
	_, err := Commit(Amount{}, Opening{S: order()})
	check(t, err, ErrScalar)
	_, err = Commit(Amount{}, Opening{})
	check(t, err, ErrPoint)
}

func TestTakerVerification(t *testing.T) {
	now := time.Unix(42, 0)
	s, a, opens := swap(t)
	fatal := func(SwapAccept, []uint32) error { t.Fatal("premature signing"); return nil }
	check(t, s.TakerSign(now, opens, fatal), ErrState)
	check(t, s.CountersignAndBroadcast(now), ErrState)
	check(t, s.Accept(a), nil)
	check(t, s.Accept(a), ErrState)
	check(t, s.TakerSign(now, nil, fatal), ErrOpening)
	check(t, s.TakerSign(now, map[uint32]Opening{1: {}}, fatal), ErrOpening)
	check(t, s.TakerSign(now, opens, nil), ErrState)
	signerErr := errors.New("wallet unavailable")
	check(t, s.TakerSign(now, opens, func(tx SwapAccept, idx []uint32) error {
		tx.Proof[1]++
		idx[0]++
		return signerErr
	}), signerErr)
	if s.State() != Accepted {
		t.Fatal("signed after wallet error")
	}
	a.Outputs[1].Script[0]++
	a.Proof[1]++
	a.Inputs[0].Vout++
	check(t, s.TakerSign(now, opens, func(tx SwapAccept, idx []uint32) error {
		if len(idx) != 2 || idx[0] != 0 || idx[1] != 2 || tx.Inputs[0].Vout != 0 ||
			!bytes.Equal(tx.Outputs[1].Script, []byte{0x52}) || tx.Proof[1] == a.Proof[1] {
			t.Fatal("wrong signing target")
		}
		return nil
	}), nil)
	if s.State() != TakerSigned {
		t.Fatal("missing taker signature")
	}
	check(t, s.TakerSign(now, opens, fatal), ErrState)
	check(t, s.CountersignAndBroadcast(now.Add(-time.Second)), ErrState)
	check(t, s.CountersignAndBroadcast(now.Add(30*time.Second-time.Nanosecond)), nil)
	if s.State() != Broadcast || s.Recover(now.Add(time.Minute)) {
		t.Fatal("recovered broadcast swap")
	}
}

func TestInvalidBurnNeverSigned(t *testing.T) {
	s, a, opens := swap(t)
	a.Proof[129] ^= 1
	check(t, s.Accept(a), nil)
	check(t, s.TakerSign(time.Time{}, opens, func(SwapAccept, []uint32) error {
		t.Fatal("signed invalid burn")
		return nil
	}), ErrProof)
	if s.State() != Accepted {
		t.Fatal("advanced without proof")
	}
}

func TestRecovery(t *testing.T) {
	for _, timerFirst := range []bool{false, true} {
		s, a, opens := swap(t)
		start := time.Time{}
		check(t, s.Accept(a), nil)
		check(t, s.TakerSign(start, opens, func(SwapAccept, []uint32) error { return nil }), nil)
		deadline := start.Add(30 * time.Second)
		if s.Recover(deadline.Add(-time.Nanosecond)) {
			t.Fatal("early recovery")
		}
		if timerFirst && !s.Recover(deadline) {
			t.Fatal("missed recovery")
		}
		err := s.CountersignAndBroadcast(deadline)
		if timerFirst {
			check(t, err, ErrTimeout)
		} else if !errors.Is(err, ErrTimeout) || !errors.Is(err, ErrRecoveredNow) {
			t.Fatalf("missing recovery signal on late countersign, got %v", err)
		}
		check(t, s.CountersignAndBroadcast(deadline.Add(time.Hour)), ErrTimeout)
		if s.State() != Recovered || s.Recover(deadline) {
			t.Fatal("recovery must run once")
		}
	}
}

func TestMakerOpeningsStayLocal(t *testing.T) {
	q, req := request(t)
	req.Inputs[1].Opening = nil
	_, err := NewSession(q, req)
	check(t, err, nil)
	check(t, BlindLast(q, req, make([]Opening, len(req.Outputs))), ErrOpening)
	req.Inputs[1].ValueCommitment = Point{}
	_, err = NewSession(q, req)
	check(t, err, ErrPoint)
	req.Inputs[1].AssetGenerator = Point{}
	_, err = NewSession(q, req)
	check(t, err, ErrOpening)
}
