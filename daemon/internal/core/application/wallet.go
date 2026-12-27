package application

import (
	"context"

	"github.com/aejkcs50/seqdex/daemon/internal/core/application/wallet"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/vulpemventures/go-elements/network"
)

type WalletService interface {
	Wallet() ports.Wallet
	Account() ports.Account
	Transaction() ports.Transaction
	Notification() ports.Notification
	Network() network.Network
	NativeAsset() string
	FeeExchangeRate(asset string) (uint64, bool, error)
	OwnBlindingKey(ctx context.Context, account string, script, given []byte) []byte
	SendToMany(
		account string, outs []ports.TxOutput, msatsPerByte uint64,
	) (string, error)
	CompleteSwap(
		account string, swapRequest ports.SwapRequest, msatsPerByte uint64,
		feesToAdd bool, blind bool,
	) (string, []ports.Utxo, int64, error)
	CompleteSwapWithFeeAsset(
		account string, swapRequest ports.SwapRequest, msatsPerByte uint64,
		feesToAdd bool, blind bool, preferredFeeAsset string,
	) (string, []ports.Utxo, int64, error)
	RegisterHandlerForTxEvent(handler func(ports.WalletTxNotification) bool)
	RegisterHandlerForUtxoEvent(handler func(ports.WalletUtxoNotification) bool, tradeID ...string)
	Close()
}

func NewWalletService(w ports.WalletService, nodeRPC string) (WalletService, error) {
	return wallet.NewService(w, nodeRPC)
}
