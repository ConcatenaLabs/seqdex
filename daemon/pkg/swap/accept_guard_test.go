package swap

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	seqdexv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqdex/v1"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/txscript"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/transaction"
	"google.golang.org/protobuf/proto"
)

const (
	gAssetP = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225"
	gAssetR = "f3d1ec678811398cd2ae277cbe3849c6f6dbd72c74bc542f7c4b11ff0e820958"
)

func gHash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func gScript(label string) []byte {
	return append([]byte{0x00, 0x14}, gHash(label)[:20]...)
}

type gCoin struct {
	label, asset string
	value        uint64
}

func (c gCoin) txid() string { return hex.EncodeToString(gHash("txid:" + c.label)) }

// gPset builds an explicit PSETv2 spending coins and paying outs.
func gPset(t *testing.T, coins []gCoin, outs []gCoin) *psetv2.Pset {
	t.Helper()
	ins := make([]psetv2.InputArgs, 0, len(coins))
	for _, c := range coins {
		ins = append(ins, psetv2.InputArgs{Txid: c.txid(), TxIndex: 0})
	}
	oargs := make([]psetv2.OutputArgs, 0, len(outs))
	for _, o := range outs {
		oargs = append(oargs, psetv2.OutputArgs{Asset: o.asset, Amount: o.value, Script: gScript(o.label)})
	}
	p, err := psetv2.New(ins, oargs, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := psetv2.NewUpdater(p)
	for i, c := range coins {
		asset, _ := elementsutil.AssetHashToBytes(c.asset)
		value, _ := elementsutil.ValueToBytes(c.value)
		if err := u.AddInWitnessUtxo(i, transaction.NewTxOutput(asset, value, gScript(c.label))); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func gSign(p *psetv2.Pset, i int) {
	priv, pub := btcec.PrivKeyFromBytes(gHash("key"))
	sig := ecdsa.Sign(priv, gHash("msg")).Serialize()
	p.Inputs[i].SigHashType = txscript.SigHashAll
	p.Inputs[i].PartialSigs = append(p.Inputs[i].PartialSigs, psetv2.PartialSig{
		PubKey: pub.SerializeCompressed(), Signature: append(sig, byte(txscript.SigHashAll)),
	})
}

func gB64(t *testing.T, p *psetv2.Pset) string {
	t.Helper()
	b64, err := p.ToBase64()
	if err != nil {
		t.Fatal(err)
	}
	return b64
}

var (
	gTaker      = gCoin{"taker", gAssetP, 5_000_000}
	gMaker      = gCoin{"maker", gAssetR, 1_500_000}
	gTakerOuts  = []gCoin{{"taker-recv", gAssetR, 1_000_000}, {"taker-change", gAssetP, 2_000_000}}
	gMakerOuts  = []gCoin{{"maker-recv", gAssetP, 3_000_000}, {"maker-change", gAssetR, 500_000}}
	gAllOutputs = append(append([]gCoin{}, gTakerOuts...), gMakerOuts...)
)

func gRequest(t *testing.T, tx string) []byte {
	t.Helper()
	msg, err := proto.Marshal(&seqdexv1.SwapRequest{
		Id: "req", AssetP: gAssetP, AmountP: 3_000_000, AssetR: gAssetR, AmountR: 1_000_000,
		Transaction: tx,
	})
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestAcceptChecksTheMakerSignedOnlyItsOwnInputs(t *testing.T) {
	request := gB64(t, gPset(t, []gCoin{gTaker}, gTakerOuts))

	accepted := gPset(t, []gCoin{gTaker, gMaker}, gAllOutputs)
	gSign(accepted, 1)
	if _, _, err := Accept(AcceptOpts{
		Message: gRequest(t, request), Transaction: gB64(t, accepted),
	}); err != nil {
		t.Fatalf("an accept signing only the maker's coin was refused: %v", err)
	}

	cases := []struct {
		name    string
		request string
		build   func() *psetv2.Pset
		want    string
	}{
		{"a signature on the taker's input (a coin of ours it named)", request, func() *psetv2.Pset {
			p := gPset(t, []gCoin{gTaker, gMaker}, gAllOutputs)
			gSign(p, 0)
			gSign(p, 1)
			return p
		}, "adds a signature to request input 0"},
		{"an outpoint spent twice", request, func() *psetv2.Pset {
			p := gPset(t, []gCoin{gTaker, gMaker, {"other", gAssetR, 1}}, gAllOutputs)
			p.Inputs[2].PreviousTxid = append([]byte(nil), p.Inputs[1].PreviousTxid...)
			p.Inputs[2].PreviousTxIndex = p.Inputs[1].PreviousTxIndex
			gSign(p, 1)
			return p
		}, "spends one outpoint twice"},
		{"the request's input replaced", request, func() *psetv2.Pset {
			p := gPset(t, []gCoin{{"swapped", gAssetP, 5_000_000}, gMaker}, gAllOutputs)
			gSign(p, 1)
			return p
		}, "is not the request's"},
		{"no input of the maker", request, func() *psetv2.Pset {
			return gPset(t, []gCoin{gTaker}, gAllOutputs)
		}, "adds no input of the maker"},
		{"a request that is not a PSETv2", "not-a-pset", func() *psetv2.Pset {
			p := gPset(t, []gCoin{gTaker, gMaker}, gAllOutputs)
			gSign(p, 1)
			return p
		}, "not a PSETv2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Accept(AcceptOpts{
				Message: gRequest(t, tc.request), Transaction: gB64(t, tc.build()),
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// A request input the taker had already signed (e.g. SIGHASH_ANYONECANPAY)
// keeps its signature unchanged: that is not the maker signing it.
func TestAcceptKeepsATakerSignatureItDidNotAdd(t *testing.T) {
	req := gPset(t, []gCoin{gTaker}, gTakerOuts)
	gSign(req, 0)
	accepted := gPset(t, []gCoin{gTaker, gMaker}, gAllOutputs)
	accepted.Inputs[0].SigHashType = req.Inputs[0].SigHashType
	accepted.Inputs[0].PartialSigs = req.Inputs[0].PartialSigs
	gSign(accepted, 1)
	if _, _, err := Accept(AcceptOpts{
		Message: gRequest(t, gB64(t, req)), Transaction: gB64(t, accepted),
	}); err != nil {
		t.Fatalf("refused: %v", err)
	}
}
