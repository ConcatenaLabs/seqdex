package oceanwallet

import (
	"context"
	"io"
	"strconv"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
)

func (s *service) GetUtxos(ctx context.Context, coins []ports.Utxo) ([]ports.Utxo, error) {
	result, _, err := s.GetRecoveryUtxos(ctx, coins)
	return result, err
}
func (s *service) GetRecoveryUtxos(ctx context.Context, coins []ports.Utxo) ([]ports.Utxo, int64, error) {
	inputs := make([]*pb.Input, 0, len(coins))
	for _, coin := range coins {
		inputs = append(inputs, &pb.Input{Txid: coin.GetTxid(), Index: coin.GetIndex()})
	}
	res, err := pb.NewRecoveryServiceClient(s.conn).GetUtxos(ctx, &pb.GetUtxosRequest{Inputs: inputs})
	if err != nil {
		return nil, 0, err
	}
	timestamp := res.GetSyncedBlockTime()
	if !res.GetWalletUnlocked() {
		timestamp = 0
	}
	return utxoList(res.GetUtxos()).toPortableList(), timestamp, nil
}
func (s *service) ListTransactions(ctx context.Context, visit func(ports.WalletTxNotification)) error {

	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	minimum := uint64(0)
	if s.replayHeight > 6 {
		minimum = s.replayHeight - 6
	}
	watermark := uint64(0)
	var notifications []ports.WalletTxNotification
	for page := uint32(0); ; page++ {
		stream, err := pb.NewRecoveryServiceClient(s.conn).ListTransactions(ctx, &pb.ListTransactionsRequest{MinBlockHeight: minimum, PageSize: 500, PageNumber: page})
		if err != nil {
			return err
		}
		headers, err := stream.Header()
		if err != nil {
			return err
		}
		paginated := len(headers.Get("ocean-recovery-pagination")) > 0
		if values := headers.Get("ocean-recovery-height"); len(values) == 1 {
			h, err := strconv.ParseUint(values[0], 10, 64)
			if err != nil {
				return err
			}
			if page == 0 || h < watermark {
				watermark = h
			}
		}
		count := 0
		for {
			n, err := stream.Recv()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			notifications = append(notifications, txNotifyInfo{n})
			if err := ctx.Err(); err != nil {
				return err
			}
			count++
		}
		// Legacy servers ignore paging and may return their entire history once.
		if !paginated || count != 500 {
			// Deliver only after the history read completes. Recovery consumers can
			// now snapshot related repositories without racing later history pages.
			for _, n := range notifications {
				visit(n)
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			s.replayHeight = watermark
			return nil
		}
	}
}

func (m *notify) GetReconnectNotifications() <-chan struct{} { return m.reopened }
func (m *notify) signalReopen() {
	select {
	case m.reopened <- struct{}{}:
	default:
	}
}
