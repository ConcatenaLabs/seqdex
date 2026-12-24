package domain

import (
	"context"
)

const (
	UtxoAdded UtxoEventType = iota
	UtxoConfirmed
	UtxoLocked
	UtxoUnlocked
	UtxoSpent
	UtxoConfirmedSpend
)

var (
	utxoTypeString = map[UtxoEventType]string{
		UtxoAdded:          "UtxoAdded",
		UtxoConfirmed:      "UtxoConfirmed",
		UtxoLocked:         "UtxoLocked",
		UtxoUnlocked:       "UtxoUnlocked",
		UtxoSpent:          "UtxoSpent",
		UtxoConfirmedSpend: "UtxoConfirmedSpend",
	}
)

type UtxoEventType int

func (t UtxoEventType) String() string {
	return utxoTypeString[t]
}

// UtxoEvent holds info about an event occured within the repository.
type UtxoEvent struct {
	EventType UtxoEventType
	Utxos     []UtxoInfo
}

// UtxoRepository is the abstraction for any kind of database intended to
// persist Utxos.
type UtxoRepository interface {
	// AddUtxos adds the provided utxos to the repository by preventing
	// duplicates.
	// Generates a UtxoAdded event if successfull.
	AddUtxos(ctx context.Context, utxos []*Utxo) (int, error)
	// GetUtxosByKey returns the utxos identified by the given keys.
	GetUtxosByKey(ctx context.Context, utxoKeys []UtxoKey) ([]*Utxo, error)
	// GetAllUtxos returns the entire UTXO set, included those locked or
	// already spent.
	GetAllUtxos(ctx context.Context) ([]*Utxo, error)
	// GetSpendableUtxos returns all unlocked utxo UTXOs.
	GetSpendableUtxos(ctx context.Context) ([]*Utxo, error)
	// GetAllUtxosForAccount returns the list of all utxos for the given
	// account.
	GetAllUtxosForAccount(ctx context.Context, account string) ([]*Utxo, error)
	// GetSpendableUtxosForAccount returns the list of spendable utxos for the
	// given account. The list incldues only confirmed and unlocked utxos.
	// Can be filtered by output scripts. The account reads (this one, the
	// locked utxos and the balance) may leave out each utxo's range and
	// surjection proofs: read a utxo by its key (GetUtxosByKey) to spend it.
	GetSpendableUtxosForAccount(ctx context.Context, account string, scripts [][]byte) ([]*Utxo, error)
	// GetLockedUtxosForAccount returns the list of all currently locked utxos
	// for the given account. Can be filtered by output scripts.
	GetLockedUtxosForAccount(ctx context.Context, account string, scripts [][]byte) ([]*Utxo, error)
	// GetBalanceForAccount returns the confirmed, unconfirmed and locked
	// balances per each asset for the given account.
	GetBalanceForAccount(ctx context.Context, account string) (map[string]*Balance, error)
	// SpendUtxos updates the status of the given list of utxos to "spent" by the given txid.
	// Generates a UtxoSpent event if successfull.
	SpendUtxos(ctx context.Context, utxoKeys []UtxoKey, txid string) (int, error)
	// ConfirmSpendUtxos updates the status of the given list of utxos to "confirmed spend".
	// Generates a UtxoConfirmedSpend event if successfull.
	ConfirmSpendUtxos(ctx context.Context, utxoKeys []UtxoKey, status UtxoStatus) (int, error)
	// ConfirmUtxos updates the status of the given list of utxos to "confirmed".
	// Generates a UtxoConfirmed event if successfull.
	ConfirmUtxos(ctx context.Context, utxoKeys []UtxoKey, status UtxoStatus) (int, error)
	// LockUtxos updates the status of the given list of utxos to "locked".
	// Generates a UtxoLocked event if successfull.
	LockUtxos(ctx context.Context, utxoKeys []UtxoKey, timestamp, expiryTimestamp int64) (int, error)
	// UnlockUtxos updates the status of the given list of utxos to "unlocked".
	// Generates a UtxoUnlocked event if successfull.
	UnlockUtxos(ctx context.Context, utxoKeys []UtxoKey) (int, error)
	// DeleteUtxosForAccount deletes every utxo associated to the given account
	// from the repository.
	DeleteUtxosForAccount(ctx context.Context, accountName string) error
	// RollbackUtxosForAccount retracts orphaned confirmations and spends strictly
	// above forkHeight for accountName. When orphanedBlockHashes is non-nil, only
	// confirmations/spends whose BlockHash is empty or present in orphanedBlockHashes
	// are rolled back, preventing cross-account rollback from erasing a valid
	// replacement confirmation. Any affected UTXO whose ConfirmedStatus is rolled
	// back is deleted if its creation txid is in evictedTxIDs, or marked unconfirmed
	// otherwise. Any remaining UTXO whose SpentStatus is rolled back has its spend
	// cleared if its spending txid is empty or in evictedTxIDs, or downgraded to an
	// unconfirmed spend otherwise.
	RollbackUtxosForAccount(
		ctx context.Context, accountName string, forkHeight uint64,
		evictedTxIDs map[string]bool, orphanedBlockHashes map[string]bool,
	) error
	// GetEventChannel returns the channel of UtxoEvents.
	GetEventChannel() chan UtxoEvent
}
