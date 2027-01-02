package grpc_handler

import (
	"context"
	"google.golang.org/grpc/metadata"
	"strconv"
	"strings"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
)

type recovery struct {
	appSvc *application.TransactionService
}

func NewRecoveryHandler(s *application.TransactionService) pb.RecoveryServiceServer {
	return &recovery{s}
}
func (r *recovery) GetUtxos(ctx context.Context, req *pb.GetUtxosRequest) (*pb.GetUtxosResponse, error) {
	keys := make([]domain.UtxoKey, 0, len(req.GetInputs()))
	for _, in := range req.GetInputs() {
		if err := validateTxid(in.GetTxid()); err != nil {
			return nil, err
		}
		keys = append(keys, domain.UtxoKey{TxID: strings.ToLower(in.GetTxid()), VOut: in.GetIndex()})
	}
	unlocked, timestamp, err := r.appSvc.RecoveryTime(ctx, keys)
	if err != nil {
		return nil, err
	}
	coins, err := r.appSvc.GetUtxos(ctx, keys)
	if err != nil {
		return nil, err
	}
	return &pb.GetUtxosResponse{Utxos: parseUtxos(coins.Info()), WalletUnlocked: unlocked, SyncedBlockTime: timestamp}, nil
}
func (r *recovery) ListTransactions(req *pb.ListTransactionsRequest, stream pb.RecoveryService_ListTransactionsServer) error {
	height, err := r.appSvc.RecoveryHeight(stream.Context())
	if err != nil {
		return err
	}
	floor := uint64(0)
	if height > 6 {
		floor = height - 6
	}
	minimum := req.GetMinBlockHeight()
	if minimum > floor {
		minimum = floor
	}
	if err := stream.SendHeader(metadata.Pairs("ocean-recovery-pagination", "1", "ocean-recovery-height", strconv.FormatUint(height, 10))); err != nil {
		return err
	}
	size := req.GetPageSize()
	if size == 0 || size > 500 {
		size = 500
	}
	for page := req.GetPageNumber(); ; page++ {
		if err := stream.Context().Err(); err != nil {
			return err
		}
		txs, err := r.appSvc.ListTransactions(stream.Context(), domain.TransactionFilter{MinBlockHeight: minimum, PageSize: size, PageNumber: page})
		if err != nil {
			return err
		}
		for _, tx := range txs {
			if err := stream.Context().Err(); err != nil {
				return err
			}
			event := pb.TxEventType_TX_EVENT_TYPE_UNCONFIRMED
			if tx.IsConfirmed() {
				event = pb.TxEventType_TX_EVENT_TYPE_CONFIRMED
			}
			if err := stream.Send(&pb.TransactionNotificationsResponse{Txid: tx.TxID, Txhex: tx.TxHex, AccountNames: tx.GetAccounts(), EventType: event, BlockDetails: &pb.BlockDetails{Hash: tx.BlockHash, Height: tx.BlockHeight, Timestamp: tx.BlockTime}}); err != nil {
				return err
			}
		}
		if req.GetPageSize() != 0 || len(txs) < int(size) {
			return nil
		}
	}
}
