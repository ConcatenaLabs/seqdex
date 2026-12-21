package swap

import (
	"bytes"
	"fmt"

	seqdexv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqdex/v1"
	tdexv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/tdex/v1"
	"github.com/thanhpk/randstr"
	"github.com/vulpemventures/go-elements/psetv2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// AcceptOpts is the struct given to Accept method
type AcceptOpts struct {
	Message            []byte
	Transaction        string
	InputBlindingKeys  map[string][]byte
	OutputBlindingKeys map[string][]byte
	UnblindedInputs    []UnblindedInput
}

func (o AcceptOpts) validate() error {
	if isPsetV0(o.Transaction) {
		return validateSwapTxV0(
			o.Transaction, o.InputBlindingKeys, o.OutputBlindingKeys,
		)
	}
	if isPsetV2(o.Transaction) {
		if err := validateSwapAcceptTx(o.Transaction, o.UnblindedInputs); err != nil {
			return err
		}
		return validateAcceptAgainstRequest(o.Message, o.Transaction)
	}
	return fmt.Errorf("invalid swap transaction format")
}

// validateAcceptAgainstRequest is a second line behind the maker's own checks
// (wallet.Service.CompleteSwap) on the transaction it is about to hand back:
// the accepted transaction spends no outpoint twice, keeps the request's
// inputs first and in order, adds at least one input of the maker, and adds no
// signature to any input of the request. The maker signs its own coins only;
// a signature it added to a request input would be on a coin of its own that
// the taker named (#191).
func validateAcceptAgainstRequest(requestMsg []byte, acceptTx string) error {
	var req seqdexv1.SwapRequest
	if err := proto.Unmarshal(requestMsg, &req); err != nil {
		return fmt.Errorf("unmarshal swap request %w", err)
	}
	request, err := psetv2.NewPsetFromBase64(req.GetTransaction())
	if err != nil {
		return fmt.Errorf("swap request transaction is not a PSETv2: %w", err)
	}
	accepted, err := psetv2.NewPsetFromBase64(acceptTx)
	if err != nil {
		return fmt.Errorf("parse accepted transaction: %w", err)
	}
	if len(accepted.Inputs) <= len(request.Inputs) {
		return fmt.Errorf("the accepted transaction adds no input of the maker")
	}
	seen := make(map[string]int, len(accepted.Inputs))
	for i, in := range accepted.Inputs {
		key := outpointKey(in.PreviousTxid, in.PreviousTxIndex)
		if j, ok := seen[key]; ok {
			return fmt.Errorf(
				"the accepted transaction spends one outpoint twice (inputs %d and %d)", j, i,
			)
		}
		seen[key] = i
	}
	for i, in := range request.Inputs {
		got := accepted.Inputs[i]
		if outpointKey(got.PreviousTxid, got.PreviousTxIndex) !=
			outpointKey(in.PreviousTxid, in.PreviousTxIndex) {
			return fmt.Errorf("input %d of the accepted transaction is not the request's", i)
		}
		if !sameInputSignatures(in, got) {
			return fmt.Errorf(
				"the accepted transaction adds a signature to request input %d", i,
			)
		}
	}
	return nil
}

func sameInputSignatures(a, b psetv2.Input) bool {
	if a.SigHashType != b.SigHashType || len(a.PartialSigs) != len(b.PartialSigs) ||
		!bytes.Equal(a.FinalScriptSig, b.FinalScriptSig) ||
		!bytes.Equal(a.FinalScriptWitness, b.FinalScriptWitness) {
		return false
	}
	for i := range a.PartialSigs {
		if !bytes.Equal(a.PartialSigs[i].PubKey, b.PartialSigs[i].PubKey) ||
			!bytes.Equal(a.PartialSigs[i].Signature, b.PartialSigs[i].Signature) {
			return false
		}
	}
	return true
}

func (o AcceptOpts) unblindedIns() []*seqdexv1.UnblindedInput {
	if len(o.UnblindedInputs) <= 0 {
		return nil
	}
	list := make([]*seqdexv1.UnblindedInput, 0, len(o.UnblindedInputs))
	for _, in := range o.UnblindedInputs {
		list = append(list, &seqdexv1.UnblindedInput{
			Index:         in.Index,
			Asset:         in.Asset,
			Amount:        in.Amount,
			AssetBlinder:  in.AssetBlinder,
			AmountBlinder: in.AmountBlinder,
		})
	}
	return list
}

func (o AcceptOpts) forV1() bool {
	return isPsetV0(o.Transaction)
}

func (o AcceptOpts) forV2() bool {
	return isPsetV2(o.Transaction)
}

// Accept takes a AcceptOpts and returns the id of the SwapAccept entity and
// its serialized version
func Accept(opts AcceptOpts) (string, []byte, error) {
	if err := opts.validate(); err != nil {
		return "", nil, err
	}

	var message protoreflect.ProtoMessage
	randomID := randstr.Hex(8)
	switch {
	case opts.forV1():
		var msgRequest tdexv1.SwapRequest
		if err := proto.Unmarshal(opts.Message, &msgRequest); err != nil {
			return "", nil, fmt.Errorf("unmarshal swap request %w", err)
		}

		message = &tdexv1.SwapAccept{
			Id:                randomID,
			RequestId:         msgRequest.GetId(),
			Transaction:       opts.Transaction,
			InputBlindingKey:  opts.InputBlindingKeys,
			OutputBlindingKey: opts.OutputBlindingKeys,
		}
	case opts.forV2():
		fallthrough
	default:
		var msgRequest seqdexv1.SwapRequest
		if err := proto.Unmarshal(opts.Message, &msgRequest); err != nil {
			return "", nil, fmt.Errorf("unmarshal swap request %w", err)
		}

		message = &seqdexv1.SwapAccept{
			Id:              randomID,
			RequestId:       msgRequest.GetId(),
			Transaction:     opts.Transaction,
			UnblindedInputs: opts.unblindedIns(),
		}
	}

	msgAcceptSerialized, err := proto.Marshal(message)
	if err != nil {
		return "", nil, err
	}
	return randomID, msgAcceptSerialized, nil
}
