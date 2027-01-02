package api

import (
	"bytes"
	"cmp"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
)

// The lift state file carries admission across a restart. It is written in full
// before the relay acts on a change, so a crash leaves a state that held. It has
// the private token keys, so only its owner can read it.
//
// Once the new file is in place the change stands, even if syncing its directory
// then fails: undoing it in memory would contradict what a restart reads back.
// Until a later save succeeds, a power loss may still bring back the old file.
//
// Open grants keep their signed notice and the evidence that admitted it, so the
// lock book can hold them again before the first relay view. That view must still
// carry current evidence before the lift can open. Inventory proofs and notices
// without a grant are not kept: makers and takers post them again.

const liftStateVersion = 1

var errLiftState = errors.New("lift admission state unavailable")

type liftState struct {
	Version   int                  `json:"version"`
	Genesis   [32]byte             `json:"genesis"` // zero until a view pins it
	Tokens    griefing.TokenPolicy `json:"tokens"`
	TierSats  []uint64             `json:"tier_sats"`
	Ledger    griefing.LedgerState `json:"ledger"`
	Keys      []savedTokenKey      `json:"keys"`
	Grants    []savedGrant         `json:"grants"`
	Completed []savedCompletion    `json:"completed"`
}

type savedTokenKey struct {
	Class griefing.TokenClass `json:"class"`
	PKCS1 []byte              `json:"pkcs1"`
}

type savedGrant struct {
	OfferID            string                `json:"offer_id"`
	MakerPubkey        string                `json:"maker_pubkey"`
	TakeAmount         uint64                `json:"take_amount"`
	TakerSessionPubkey []byte                `json:"taker_session_pubkey"`
	OfferHash          [32]byte              `json:"offer_hash"`
	Asset              [32]byte              `json:"asset"`
	Notice             griefing.LockNotice   `json:"notice"`
	Evidence           griefing.LockEvidence `json:"evidence"`
	Height             uint32                `json:"height"`
	Opened             bool                  `json:"opened"`
}

type savedCompletion struct {
	Lock  [32]byte `json:"lock"`
	At    int64    `json:"at"`
	Tier  uint64   `json:"tier"`
	Owner []byte   `json:"owner"`
}

// save writes the state file, if there is one. On an error, replaced reports
// whether the file already has the new state. If so the caller must keep its
// change, and a.unsaved makes the next view save again. The caller holds p.mu.
func (a *liftAdmission) save(p *perpRelay) (replaced bool, err error) {
	if a.policy.StatePath == "" {
		return false, nil
	}
	a.unsaved = true
	keys := a.keys.export()
	st := liftState{
		Version: liftStateVersion, Genesis: p.genesis, Tokens: a.policy.Tokens, TierSats: a.policy.TierSats,
		Ledger: a.ledger.Snapshot(), Keys: keys,
	}
	for _, g := range a.grants {
		st.Grants = append(st.Grants, savedGrant{
			OfferID: g.key.offerID, MakerPubkey: g.key.maker, TakeAmount: g.key.amount,
			TakerSessionPubkey: []byte(g.key.session), OfferHash: g.offerHash, Asset: g.asset,
			Notice: g.notice, Evidence: g.evidence, Height: g.height, Opened: g.opened,
		})
	}
	for lock, c := range a.completed {
		st.Completed = append(st.Completed, savedCompletion{lock, c.at, c.tier, c.owner})
	}
	data, err := json.Marshal(st)
	if err == nil {
		replaced, err = writeFileAtomic(a.policy.StatePath, data, a.syncDir)
	}
	if err != nil {
		a.log.Printf("lift state (file replaced: %t): %v", replaced, err) // the path is not for the requester
		return replaced, errLiftState
	}
	a.keys.markSaved(keys)
	a.unsaved = false
	return replaced, nil
}

// writeFileAtomic leaves the old file or the new one, never half of one, and
// returns once the new one survives a crash. Only the owner can read it. If only
// syncDir fails, replaced is true: path is the new file, but may not survive.
func writeFileAtomic(path string, data []byte, syncDir func(string) error) (replaced bool, err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	return true, syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// load restores the state file into a new admission and into p, which has no
// view yet. A missing file is a first start. Anything unreadable is an error.
// The caller holds p.mu.
func (a *liftAdmission) load(p *perpRelay, now int64) error {
	if a.policy.StatePath == "" {
		return nil
	}
	data, err := os.ReadFile(a.policy.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st liftState
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected data after the state")
	}
	if !relayJSONShape(json.NewDecoder(bytes.NewReader(data)), reflect.TypeOf(st)) {
		return errors.New("malformed state")
	}
	if st.Version != liftStateVersion {
		return fmt.Errorf("unsupported version %d", st.Version)
	}

	if a.sameTokens(&st) {
		if err := a.ledger.Restore(st.Ledger); err != nil {
			return err
		}
		for _, k := range st.Keys {
			if err := a.keys.restore(k); err != nil {
				return err
			}
		}
		for _, c := range st.Completed {
			if c.Lock == [32]byte{} || a.completed[c.Lock] != nil {
				return errors.New("invalid completion")
			}
			a.completed[c.Lock] = &completion{at: c.At, tier: c.Tier, owner: c.Owner}
		}
	} else if epoch := st.Tokens.EpochSeconds; epoch <= 0 || now/epoch <= st.Ledger.Now/epoch {
		// The old tokens, quotas and credits hold until their epoch ends.
		return errors.New("the token policy or its tiers changed within an epoch")
	}

	if st.Genesis != [32]byte{} || len(st.Grants) != 0 {
		if err := p.init(st.Genesis); err != nil {
			return err
		}
	}
	// The lock book takes heights in order.
	slices.SortFunc(st.Grants, func(x, y savedGrant) int { return cmp.Compare(x.Height, y.Height) })
	for _, s := range st.Grants {
		g := &liftGrant{
			key:       liftKey{s.OfferID, s.MakerPubkey, string(s.TakerSessionPubkey), s.TakeAmount},
			offerHash: s.OfferHash, asset: s.Asset, notice: s.Notice, evidence: s.Evidence,
			height: s.Height, opened: s.Opened,
		}
		if err := p.locks.Register(g.notice, g.evidence, g.height); err != nil {
			return fmt.Errorf("grant: %w", err)
		}
		if a.lifts[g.key] != nil {
			return errors.New("duplicate grant")
		}
		p.notices[g.notice.Bitcoin] = g.notice
		a.grants[g.notice.Digest()], a.lifts[g.key] = g, g
	}
	return nil
}

// sameTokens reports whether tokens and quotas mean the same as in st. The quotas
// themselves may change.
func (a *liftAdmission) sameTokens(st *liftState) bool {
	x, y := a.policy.Tokens, st.Tokens
	return x.Scheme == y.Scheme && x.EpochSeconds == y.EpochSeconds && x.WindowSeconds == y.WindowSeconds &&
		x.TTLSeconds == y.TTLSeconds && slices.Equal(a.policy.TierSats, st.TierSats)
}

func (k *tokenKeys) export() []savedTokenKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []savedTokenKey
	for class, entry := range k.keys {
		entry.mu.Lock()
		if entry.key != nil {
			out = append(out, savedTokenKey{class, entry.pkcs1})
		}
		entry.mu.Unlock()
	}
	return out
}

func (k *tokenKeys) markSaved(keys []savedTokenKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, s := range keys {
		if entry := k.keys[s.Class]; entry != nil {
			entry.mu.Lock()
			entry.saved = true
			entry.mu.Unlock()
		}
	}
}

func (k *tokenKeys) restore(s savedTokenKey) error {
	key, err := x509.ParsePKCS1PrivateKey(s.PKCS1)
	if err != nil {
		return err
	}
	if key.N.BitLen() != tokenKeyBits || k.keys[s.Class] != nil {
		return errors.New("invalid token key")
	}
	k.keys[s.Class] = newTokenKey(key)
	return nil
}

func newTokenKey(key *rsa.PrivateKey) *tokenKey {
	entry := &tokenKey{key: key, pkcs1: x509.MarshalPKCS1PrivateKey(key), saved: true}
	entry.once.Do(func() {}) // get must not replace it
	return entry
}
