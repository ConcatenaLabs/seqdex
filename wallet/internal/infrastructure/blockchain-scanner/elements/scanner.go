package elements_scanner

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	log "github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
	"github.com/vulpemventures/neutrino-elements/pkg/blockservice"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

// unspentWatchItem is a scanner.WatchItem that matches an output by its exact
// output script. It replaces scanner.NewUnspentWatchItemFromAddress, whose
// internal address.ToOutputScript hardcodes the Liquid network HRPs and so
// silently returns a nil item for Sequentia addresses (causing a nil-pointer
// panic in the scanner). We build the item directly from the wallet-derived
// output script, which is HRP-agnostic.
type unspentWatchItem struct {
	outputScript []byte
}

func (u *unspentWatchItem) Bytes() []byte { return u.outputScript }

func (u *unspentWatchItem) Match(tx *transaction.Transaction) bool {
	for _, out := range tx.Outputs {
		if bytes.Equal(u.outputScript, out.Script) {
			return true
		}
	}
	return false
}

func (u *unspentWatchItem) EventType() scanner.EventType {
	return scanner.UnspentUtxo
}

type scannerService struct {
	recoveryBarrier     chan chan bool
	recoveryAck         chan bool
	transactionAck      chan error
	accountName         string
	svc                 scanner.Service
	blindingKeys        map[string][]byte
	startingBlockHeight uint32
	// resumeFrom is where every watch starts after a restart: the account's saved height
	// less the margin (or its birth when it has none)
	resumeFrom uint32
	chTxs      chan *domain.Transaction
	chUtxos    chan []*domain.Utxo
	lock       *sync.RWMutex
	// done ends the report loop; reports waits for it to have ended, so the channels it
	// sends on are closed only once nothing can send on them.
	done    chan struct{}
	reports *sync.WaitGroup

	log  func(format string, a ...interface{})
	warn func(err error, format string, a ...interface{})
}

func newScannerSvc(
	accountName string,
	startingBlockHeight uint32,
	filtersDb repository.FilterRepository,
	headersDb repository.BlockHeaderRepository,
	blockSvc blockservice.BlockService, genesisHash *chainhash.Hash,
) *scannerService {
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("scanner: %s", format)
		log.Debugf(format, a...)
	}
	warnFn := func(err error, format string, a ...interface{}) {
		format = fmt.Sprintf("scanner: %s", format)
		log.WithError(err).Warnf(format, a...)
	}
	scannerSvc := &scannerService{
		recoveryBarrier:     make(chan chan bool),
		recoveryAck:         make(chan bool),
		transactionAck:      make(chan error),
		accountName:         accountName,
		svc:                 scanner.New(filtersDb, headersDb, blockSvc, genesisHash),
		blindingKeys:        make(map[string][]byte),
		startingBlockHeight: startingBlockHeight,
		chTxs:               make(chan *domain.Transaction, 10),
		chUtxos:             make(chan []*domain.Utxo, 10),
		lock:                &sync.RWMutex{},
		done:                make(chan struct{}),
		reports:             &sync.WaitGroup{},
		log:                 logFn,
		warn:                warnFn,
	}
	if n, ok := scannerSvc.svc.(interface{ SetName(string) }); ok {
		n.SetName(accountName)
	}
	chReports, _ := scannerSvc.svc.Start()
	scannerSvc.reports.Add(1)
	go func() {
		defer scannerSvc.reports.Done()
		scannerSvc.listenToReports(chReports)
	}()
	return scannerSvc
}

func (s *scannerService) stop() {
	close(s.done)
	s.svc.Stop()
	s.reports.Wait()
	close(s.chTxs)
	close(s.chUtxos)
}

// deliver hands the account's listener what a report found, waiting for it to take it.
// A report must never be dropped: a dropped one is a coin the wallet never learns it
// received, or a coin it keeps offering after it was spent. It gives up only when the
// scanner stops.
func (s *scannerService) deliverUtxos(utxos []*domain.Utxo) bool {
	select {
	case s.chUtxos <- utxos:
		return true
	case <-s.done:
		return false
	}
}

// A report cannot advance to spend publication until its transaction is durable.
// Failed writes retry with backoff; shutdown interrupts both waits.
func (s *scannerService) deliverTx(tx *domain.Transaction) bool {
	for {
		select {
		case s.chTxs <- tx:
		case <-s.done:
			return false
		}
		select {
		case err := <-s.transactionAck:
			if err == nil {
				return true
			}
		case <-s.done:
			return false
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-timer.C:
		case <-s.done:
			timer.Stop()
			return false
		}
	}
}

// startFor is where a watch starts: the height the account had been scanned to when the wallet
// started (less the margin), for every watch it sets. An address or coin the account held then was
// watched up to there by the last run; one it gains later has no history before the start. A
// watch set after the opening ones started from the account's birth before, and an account whose
// addresses were watched after the wallet was unlocked scanned 100,000 blocks again on every
// restart.
// adoptBirthday sets the account's birthday, and where its watches resume, on a scanner made
// without one; true when it did.
func (s *scannerService) adoptBirthday(birth, resume uint32) bool {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.startingBlockHeight != 0 {
		return false
	}
	s.startingBlockHeight, s.resumeFrom = birth, resume
	return true
}

func (s *scannerService) startFor() uint32 {
	s.lock.RLock()
	defer s.lock.RUnlock()
	if s.resumeFrom > s.startingBlockHeight {
		return s.resumeFrom
	}
	return s.startingBlockHeight
}

// watchAddresses watches addresses the account held when the wallet opened, from where the last
// run had scanned it to (startFor).
func (s *scannerService) watchAddresses(addressesInfo []domain.AddressInfo) {
	s.watchAddressesFrom(addressesInfo, s.startFor())
}

// watchAddressesFrom watches each address not watched yet from block `start`.
func (s *scannerService) watchAddressesFrom(addressesInfo []domain.AddressInfo, start uint32) {
	s.lock.Lock()
	defer s.lock.Unlock()

	for _, info := range addressesInfo {
		// Prevent duplicates
		if _, ok := s.blindingKeys[info.Script]; ok {
			continue
		}

		s.blindingKeys[info.Script] = info.BlindingKey
		script, err := hex.DecodeString(info.Script)
		if err != nil || len(script) == 0 {
			s.warn(err, "skip watching address with invalid script %q", info.Script)
			continue
		}
		s.svc.Watch(
			scanner.WithWatchItem(&unspentWatchItem{outputScript: script}),
			scanner.WithStartBlock(start),
			scanner.WithPersistentWatch(),
		)
		s.log(
			"start watching address %s for account %s",
			info.DerivationPath, s.accountName,
		)
	}
}

func (s *scannerService) watchUtxos(utxos []domain.UtxoInfo) {
	// the coins known as the wallet opens: spent before the resumed height, the last run saw it
	start := s.startFor()
	s.lock.Lock()
	defer s.lock.Unlock()

	for _, u := range utxos {
		hash, _ := elementsutil.TxIDToBytes(u.TxID)
		item, _ := scanner.NewSpentWatchItemFromInput(
			&transaction.TxInput{Hash: hash, Index: u.VOut}, u.Script,
		)
		s.svc.Watch(
			scanner.WithWatchItem(item),
			scanner.WithStartBlock(start),
		)

		s.log("start watching utxo %s for account %s", u, s.accountName)
	}
}

func (s *scannerService) listenToReports(chReports <-chan scanner.Report) {
	s.log("start listening to incoming reports from node")
	for {
		var r scanner.Report
		var ok bool
		select {
		case result := <-s.recoveryBarrier:
			// The empty batch is an application persistence barrier, never a coin event.
			if !s.deliverUtxos(nil) {
				result <- false
				return
			}
			select {
			case persisted := <-s.recoveryAck:
				result <- persisted
			case <-s.done:
				result <- false
				return
			}
			continue
		case r, ok = <-chReports:
			if !ok {
				return
			}
		case <-s.done:
			return
		}
		time.Sleep(time.Millisecond)

		if r.Transaction == nil {
			continue
		}

		tx := r.Transaction
		txid, txHex := networkTx(tx)

		s.log("received report for tx %s", txid)

		var blockHash string
		var blockHeight uint64
		if r.BlockHash != nil {
			blockHash = r.BlockHash.String()
			blockHeight = uint64(r.BlockHeight)
		}
		if !s.deliverTx(&domain.Transaction{
			TxID:  txid,
			TxHex: txHex,
			Accounts: map[string]struct{}{
				s.accountName: {},
			},
			BlockHash:   blockHash,
			BlockHeight: blockHeight,
		}) {
			return
		}

		spentUtxos := make([]*domain.Utxo, 0, len(tx.Inputs))
		for _, in := range tx.Inputs {
			spentUtxos = append(spentUtxos, &domain.Utxo{
				UtxoKey: domain.UtxoKey{
					TxID: elementsutil.TxIDFromBytes(in.Hash),
					VOut: in.Index,
				},
				SpentStatus: domain.UtxoStatus{
					Txid:        txid,
					BlockHeight: blockHeight,
					BlockHash:   blockHash,
				},
			})
		}
		if len(spentUtxos) > 0 && !s.deliverUtxos(spentUtxos) {
			return
		}

		newUtxos := make([]*domain.Utxo, 0)
		for i, out := range tx.Outputs {
			if len(out.Script) == 0 {
				continue
			}

			script := hex.EncodeToString(out.Script)
			blindingKey, ok := s.getBlindingKey(script)
			if !ok {
				continue
			}

			revealed, err := confidential.UnblindOutputWithKey(out, blindingKey)
			if err != nil {
				s.warn(err, "failed to unblind utxo with given blinding key")
				continue
			}

			var assetCommitment, valueCommitment []byte
			if out.IsConfidential() {
				valueCommitment, assetCommitment = out.Value, out.Asset
			}

			newUtxos = append(newUtxos, &domain.Utxo{
				UtxoKey: domain.UtxoKey{
					TxID: txid,
					VOut: uint32(i),
				},
				Value:           revealed.Value,
				Asset:           assetFromBytes(revealed.Asset),
				ValueCommitment: valueCommitment,
				AssetCommitment: assetCommitment,
				ValueBlinder:    revealed.ValueBlindingFactor,
				AssetBlinder:    revealed.AssetBlindingFactor,
				Script:          out.Script,
				Nonce:           out.Nonce,
				RangeProof:      out.RangeProof,
				SurjectionProof: out.SurjectionProof,
				AccountName:     s.accountName,
				ConfirmedStatus: domain.UtxoStatus{
					BlockHeight: blockHeight,
					BlockHash:   blockHash,
				},
			})
		}

		if len(newUtxos) > 0 && !s.deliverUtxos(newUtxos) {
			return
		}
	}
}

func (s *scannerService) getBlindingKey(script string) ([]byte, bool) {
	s.lock.RLock()
	defer s.lock.RUnlock()

	key, ok := s.blindingKeys[script]
	return key, ok
}

func assetFromBytes(buf []byte) string {
	return hex.EncodeToString(elementsutil.ReverseBytes(buf))
}
