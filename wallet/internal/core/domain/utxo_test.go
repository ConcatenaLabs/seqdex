package domain_test

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/stretchr/testify/require"
)

func TestSpendUtxo(t *testing.T) {
	t.Parallel()

	u := domain.Utxo{}
	require.False(t, u.IsSpent())

	err := u.Spend(hex.EncodeToString(make([]byte, 32)))
	require.NoError(t, err)
	require.True(t, u.IsSpent())
}

func TestConfirmSpendUtxo(t *testing.T) {
	t.Parallel()

	u := domain.Utxo{}
	require.False(t, u.IsConfirmedSpent())

	err := u.Spend(hex.EncodeToString(make([]byte, 32)))
	require.NoError(t, err)
	require.True(t, u.IsSpent())
	require.False(t, u.IsConfirmedSpent())

	err = u.ConfirmSpend(domain.UtxoStatus{
		Txid:        hex.EncodeToString(make([]byte, 32)),
		BlockHeight: 1,
		BlockTime:   time.Now().Unix(),
		BlockHash:   hex.EncodeToString(make([]byte, 32)),
	})
	require.NoError(t, err)
	require.True(t, u.IsSpent())
	require.True(t, u.IsConfirmedSpent())
}

func TestConfirmUtxo(t *testing.T) {
	t.Parallel()

	u := domain.Utxo{}
	require.False(t, u.IsConfirmed())

	u.Confirm(domain.UtxoStatus{"", 1, 0, ""})
	require.True(t, u.IsConfirmed())
}

func TestLockUnlockUtxo(t *testing.T) {
	t.Parallel()

	u := domain.Utxo{}
	require.False(t, u.IsLocked())

	u.Lock(time.Now().Unix(), 0)
	require.True(t, u.IsLocked())

	u.Unlock()
	require.False(t, u.IsLocked())
}

func TestUtxoKeyHashSerializesFullUint32VOut(t *testing.T) {
	t.Parallel()

	txBytes := make([]byte, 32)
	for i := range txBytes {
		txBytes[i] = byte(i + 1)
	}
	txid := hex.EncodeToString(txBytes)

	vouts := []uint32{
		0,
		1,
		255,
		256,
		257,
		512,
		65535,
		65536,
		65537,
		1 << 24,
		(1 << 24) | 1,
		0x00ffffff,
		math.MaxUint32,
	}

	seen := make(map[string]uint32, len(vouts))
	for _, vout := range vouts {
		key := domain.UtxoKey{TxID: txid, VOut: vout}
		got := key.Hash()
		require.Len(t, got, 40)

		var expectedPreimage [36]byte
		copy(expectedPreimage[:32], txBytes)
		binary.LittleEndian.PutUint32(expectedPreimage[32:], vout)
		want := hex.EncodeToString(btcutil.Hash160(expectedPreimage[:]))
		require.Equal(t, want, got, "vout=%d", vout)

		prev, exists := seen[got]
		require.False(t, exists, "vout %d collided with vout %d", vout, prev)
		seen[got] = vout
	}
}
