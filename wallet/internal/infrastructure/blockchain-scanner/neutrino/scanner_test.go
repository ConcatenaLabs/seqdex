package neutrino_scanner

import (
	"encoding/hex"
	"sync"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

type recordingScannerSvc struct {
	mu       sync.Mutex
	requests []*scanner.ScanRequest
}

func (r *recordingScannerSvc) Start() (<-chan scanner.Report, error) {
	return make(chan scanner.Report), nil
}

func (r *recordingScannerSvc) Stop() {}

func (r *recordingScannerSvc) Watch(opts ...scanner.ScanRequestOption) {
	req := &scanner.ScanRequest{}
	for _, opt := range opts {
		opt(req)
	}
	r.mu.Lock()
	r.requests = append(r.requests, req)
	r.mu.Unlock()
}

func (r *recordingScannerSvc) WatchDescriptorWallet(
	_ uuid.UUID, _ string, _ []scanner.EventType, _ int,
) error {
	return nil
}

func newTestNeutrinoScanner(startHeight uint32) (*scannerService, *recordingScannerSvc, *int) {
	rec := &recordingScannerSvc{}
	warns := 0
	s := &scannerService{
		accountName:         "test-acct",
		svc:                 rec,
		blindingKeys:        make(map[string][]byte),
		startingBlockHeight: startHeight,
		chTxs:               make(chan *domain.Transaction, 10),
		chUtxos:             make(chan []*domain.Utxo, 10),
		lock:                &sync.RWMutex{},
		log:                 func(string, ...interface{}) {},
		warn:                func(error, string, ...interface{}) { warns++ },
	}
	return s, rec, &warns
}

func TestWatchAddressesSequentiaScriptAndInvalidInput(t *testing.T) {
	s, rec, warns := newTestNeutrinoScanner(42)

	seqScriptHex := "00140102030405060708090a0b0c0d0e0f1011121314"
	seqScriptBytes, err := hex.DecodeString(seqScriptHex)
	require.NoError(t, err)
	blindKey := []byte{0xaa, 0xbb, 0xcc}

	// Sequentia testnet address (tsq1...) fails Liquid-only address.ToOutputScript,
	// so watchAddresses must derive the watch item from info.Script instead.
	s.watchAddresses([]domain.AddressInfo{
		{
			Address:        "tsq1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sq8m0k3f",
			Script:         seqScriptHex,
			BlindingKey:    blindKey,
			DerivationPath: "m/84'/0'/0'/0/0",
		},
		// Duplicate script should be deduplicated.
		{
			Address:        "tsq1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sq8m0k3f",
			Script:         seqScriptHex,
			BlindingKey:    blindKey,
			DerivationPath: "m/84'/0'/0'/0/0",
		},
		// Empty and malformed scripts must be skipped without passing a nil WatchItem
		// and without poisoning s.blindingKeys.
		{
			Address:        "tsq1qqqempty",
			Script:         "",
			BlindingKey:    []byte{0x01},
			DerivationPath: "m/84'/0'/0'/0/1",
		},
		{
			Address:        "tsq1qqqbadhex",
			Script:         "zzzz",
			BlindingKey:    []byte{0x02},
			DerivationPath: "m/84'/0'/0'/0/2",
		},
	})

	require.Equal(t, 2, *warns)
	require.Len(t, rec.requests, 1)

	req := rec.requests[0]
	require.NotNil(t, req.Item)
	require.Equal(t, uint32(42), req.StartHeight)
	require.True(t, req.IsPersistent)
	require.Equal(t, scanner.UnspentUtxo, req.Item.EventType())
	require.Equal(t, seqScriptBytes, req.Item.Bytes())

	val, err := elementsutil.ValueToBytes(5000)
	require.NoError(t, err)
	asset := append([]byte{1}, make([]byte, 32)...)
	tx := transaction.NewTx(2)
	tx.AddOutput(transaction.NewTxOutput(asset, val, seqScriptBytes))
	require.True(t, req.Item.Match(tx))

	gotKey, ok := s.getBlindingKey(seqScriptHex)
	require.True(t, ok)
	require.Equal(t, blindKey, gotKey)

	_, okEmpty := s.getBlindingKey("")
	require.False(t, okEmpty)
	_, okBad := s.getBlindingKey("zzzz")
	require.False(t, okBad)
}

func TestWatchUtxosValidAndInvalidInput(t *testing.T) {
	s, rec, warns := newTestNeutrinoScanner(100)

	validTxID := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	script := []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}

	s.watchUtxos([]domain.UtxoInfo{
		{
			UtxoKey: domain.UtxoKey{TxID: "not-a-txid", VOut: 0},
			Script:  script,
		},
		{
			UtxoKey: domain.UtxoKey{TxID: "abcd", VOut: 1},
			Script:  script,
		},
		{
			UtxoKey: domain.UtxoKey{TxID: validTxID, VOut: 0},
			Script:  nil,
		},
		{
			UtxoKey: domain.UtxoKey{TxID: validTxID, VOut: 3},
			Script:  script,
		},
	})

	require.Equal(t, 3, *warns)
	require.Len(t, rec.requests, 1)
	req := rec.requests[0]
	require.NotNil(t, req.Item)
	require.Equal(t, uint32(100), req.StartHeight)
	require.False(t, req.IsPersistent)
	require.Equal(t, scanner.SpentUtxo, req.Item.EventType())
	require.Equal(t, script, req.Item.Bytes())
}
