package esplora

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/explorer"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
	"go.uber.org/ratelimit"
)

func (e *esplora) GetUnspents(addr string, blindingKeys [][]byte) (coins []explorer.Utxo, err error) {
	return e.getUtxos(addr, blindingKeys)
}

type utxosResult struct {
	utxos []explorer.Utxo
	err   error
}

func (e *esplora) GetUnspentsForAddresses(
	addresses []string,
	blindingKeys [][]byte,
) ([]explorer.Utxo, error) {
	if len(addresses) == 0 {
		return nil, nil
	}

	chRes := make(chan utxosResult)
	utxos := make([]explorer.Utxo, 0)
	wg := &sync.WaitGroup{}
	wg.Add(len(addresses))

	go func() {
		wg.Wait()
		close(chRes)
	}()

	limiter := ratelimit.New(len(addresses))
	for i := range addresses {
		addr := addresses[i]
		go e.getUnspentsForAddress(addr, blindingKeys, chRes, wg, limiter)
	}

	for r := range chRes {
		if r.err != nil {
			return nil, r.err
		}

		utxos = append(utxos, r.utxos...)
	}

	return utxos, nil
}

func (e *esplora) GetUnspentStatus(
	txid string, index uint32,
) (explorer.UtxoStatus, error) {
	url := fmt.Sprintf("%s/tx/%s/outspend/%d", e.apiURL, txid, index)
	status, resp, err := e.client.NewHTTPRequest("GET", url, "", nil)
	if err != nil {
		return nil, fmt.Errorf("error on retrieving unspent status: %s", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf(resp)
	}

	unspentStatus := utxoStatus{}
	if err := json.Unmarshal([]byte(resp), &unspentStatus); err != nil {
		return nil, fmt.Errorf("error on parsing unspent status: %s", err)
	}
	return unspentStatus, nil
}

func (e *esplora) getUtxos(addr string, blindingKeys [][]byte) ([]explorer.Utxo, error) {
	url := fmt.Sprintf("%s/address/%s/utxo", e.apiURL, addr)
	status, resp, err := e.client.NewHTTPRequest("GET", url, "", nil)
	if err != nil {
		return nil, fmt.Errorf("error on retrieving utxos: %s", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf(resp)
	}

	var witnessOuts []witnessUtxo
	if err := json.Unmarshal([]byte(resp), &witnessOuts); err != nil {
		return nil, fmt.Errorf("error on parsing utxos: %s", err)
	}

	// Keep response order, and assign each transaction to exactly one worker.
	groups := make(map[string][]int)
	hashes := make([]string, 0)
	for i, out := range witnessOuts {
		if _, ok := groups[out.UHash]; !ok {
			hashes = append(hashes, out.UHash)
		}
		groups[out.UHash] = append(groups[out.UHash], i)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	jobs := make(chan string)
	var wg sync.WaitGroup
	var once sync.Once
	var firstErr error
	fail := func(err error) { once.Do(func() { firstErr = err; cancel() }) }
	utxos := make([]explorer.Utxo, len(witnessOuts))
	for n := 0; n < utxoWorkerLimit && n < len(hashes); n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for hash := range jobs {
				if ctx.Err() != nil {
					return
				}
				err := e.fillUtxos(ctx, hash, groups[hash], witnessOuts, utxos, blindingKeys)
				if err != nil {
					fail(err)
					return
				}
			}
		}()
	}
dispatch:
	for _, hash := range hashes {
		select {
		case <-ctx.Done():
			break dispatch
		case jobs <- hash:
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return nil, fmt.Errorf("error on retrieving utxos: %w", firstErr)
	}

	return utxos, nil
}

func (e *esplora) getUnspentsForAddress(
	addr string,
	blindingKeys [][]byte,
	chRes chan utxosResult,
	wg *sync.WaitGroup,
	limiter ratelimit.Limiter,
) {
	defer wg.Done()

	limiter.Take()

	utxos, err := e.getUtxos(addr, blindingKeys)
	if err != nil {
		chRes <- utxosResult{err: err}
		return
	}
	chRes <- utxosResult{utxos: utxos}
}

const utxoWorkerLimit = 8

// Only selected output fields escape this function; the full transaction is
// released before the worker takes another job. Status comes from the UTXO list.
func (e *esplora) fillUtxos(ctx context.Context, hash string, indexes []int,
	outs []witnessUtxo, result []explorer.Utxo, keys [][]byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/tx/%s/hex", e.apiURL, hash), nil)
	if err != nil {
		return err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transaction %s: %s", hash, body)
	}
	trx, err := transaction.NewTxFromHex(string(body))
	if err != nil {
		return fmt.Errorf("transaction %s: %w", hash, err)
	}
	for _, i := range indexes {
		if err := ctx.Err(); err != nil {
			return err
		}
		out := outs[i]
		if uint64(out.UIndex) >= uint64(len(trx.Outputs)) {
			return fmt.Errorf("transaction %s: output %d out of range", hash, out.UIndex)
		}
		prevout := trx.Outputs[out.UIndex]
		out.UScript = append([]byte(nil), prevout.Script...)
		if out.IsConfidential() {
			out.UNonce = append([]byte(nil), prevout.Nonce...)
			out.URangeProof = append([]byte(nil), prevout.RangeProof...)
			out.USurjectionProof = append([]byte(nil), prevout.SurjectionProof...)
		}
		if len(keys) > 0 && out.IsConfidential() {
			revealed, err := unblindUtxo(out, keys)
			if err != nil {
				return err
			}
			result[i] = revealed
		} else {
			result[i] = out
		}
	}
	return nil
}

func unblindUtxo(u explorer.Utxo, blindKeys [][]byte) (explorer.Utxo, error) {
	utxo := u.(witnessUtxo)
	// ignore the following errors because this function is called only if
	// asset and value commitments are defined. However, if a bad (nil) nonce
	// is passed to the UnblindOutput function, this will not be able to reveal
	// secrets of the output.
	assetCommitment, _ := elementsutil.CommitmentToBytes(utxo.AssetCommitment())
	valueCommitment, _ := elementsutil.CommitmentToBytes(utxo.ValueCommitment())

	txOut := &transaction.TxOutput{
		Nonce:           utxo.Nonce(),
		Asset:           assetCommitment,
		Value:           valueCommitment,
		Script:          utxo.Script(),
		RangeProof:      utxo.RangeProof(),
		SurjectionProof: utxo.SurjectionProof(),
	}

	for i := range blindKeys {
		blindKey := blindKeys[i]
		unblinded, _ := confidential.UnblindOutputWithKey(txOut, blindKey)
		if unblinded != nil {
			utxo.UAsset = hex.EncodeToString(elementsutil.ReverseBytes(unblinded.Asset))
			utxo.UValue = unblinded.Value
			utxo.UValueBlinder = unblinded.ValueBlindingFactor
			utxo.UAssetBlinder = unblinded.AssetBlindingFactor
			return utxo, nil
		}
	}

	return nil, fmt.Errorf("unable to unblind utxo with provided keys")
}
