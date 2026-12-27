package scanner

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

func TestNewUnspentWatchItemFromScript(t *testing.T) {
	t.Run("rejects empty script", func(t *testing.T) {
		item, err := NewUnspentWatchItemFromScript(nil)
		require.Error(t, err)
		require.Nil(t, item)

		item, err = NewUnspentWatchItemFromScript([]byte{})
		require.Error(t, err)
		require.Nil(t, item)
	})

	t.Run("defensively copies script and matches outputs", func(t *testing.T) {
		raw, err := hex.DecodeString("00140102030405060708090a0b0c0d0e0f1011121314")
		require.NoError(t, err)
		orig := append([]byte(nil), raw...)

		item, err := NewUnspentWatchItemFromScript(raw)
		require.NoError(t, err)
		require.NotNil(t, item)

		// Mutating caller slice must not affect the watch item.
		raw[0] ^= 0xff
		require.Equal(t, orig, item.Bytes())
		require.Equal(t, UnspentUtxo, item.EventType())

		val, err := elementsutil.ValueToBytes(1000)
		require.NoError(t, err)
		asset := append([]byte{1}, make([]byte, 32)...)

		txMatch := transaction.NewTx(2)
		txMatch.AddOutput(transaction.NewTxOutput(asset, val, orig))
		require.True(t, item.Match(txMatch))

		txMiss := transaction.NewTx(2)
		txMiss.AddOutput(transaction.NewTxOutput(asset, val, []byte{0x51}))
		require.False(t, item.Match(txMiss))
	})
}
