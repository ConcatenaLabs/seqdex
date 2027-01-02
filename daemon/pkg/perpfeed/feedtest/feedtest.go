// Package feedtest signs Format 3 oracle records with public test keys, for tests
// of what reads them. It shares no encoding with perpfeed.
package feedtest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"sort"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

// Feeds is one observation of every market.
type Feeds [perpmath.MarketCount]perpmath.Feed

// Flat gives every market one open price, without funding.
func Flat(price int64) (f Feeds) {
	for id := range f {
		f[id] = perpmath.Feed{Mark: price, TWAP: price, Funding: new(big.Int), Open: true}
	}
	return f
}

// Committee has the secrets 1 to 7. Signers are counted from 0.
type Committee struct {
	Keys  [7]*btcec.PrivateKey
	Chain [32]byte
	Epoch uint64
	Seq   [32]byte // the SEQ asset in internal byte order
}

func New() *Committee {
	c := &Committee{Chain: [32]byte{0x77}, Epoch: 7}
	for j := range c.Keys {
		c.Keys[j], _ = btcec.PrivKeyFromBytes([]byte{byte(j + 1)})
	}
	for j := range c.Seq {
		c.Seq[j] = byte(j)
	}
	return c
}

func (c *Committee) Config() perpfeed.Config {
	var shown [32]byte
	for j, b := range c.Seq {
		shown[31-j] = b
	}
	cfg := perpfeed.Config{ChainID: hex.EncodeToString(c.Chain[:]), Epoch: c.Epoch, SeqAsset: hex.EncodeToString(shown[:])}
	for _, k := range c.Keys {
		cfg.Committee = append(cfg.Committee, hex.EncodeToString(schnorr.SerializePubKey(k.PubKey())))
	}
	return cfg
}

func sign(k *btcec.PrivateKey, tag string, message []byte) []byte {
	digest := chainhash.TaggedHash([]byte(tag), message)
	sig, err := schnorr.Sign(k, digest[:])
	if err != nil {
		panic(err)
	}
	return sig.Serialize()
}

func le128(n *big.Int) []byte {
	if n.Sign() < 0 {
		n = new(big.Int).Add(n, new(big.Int).Lsh(big.NewInt(1), 128))
	}
	out := n.FillBytes(make([]byte, 16))
	for a, b := 0, 15; a < b; a, b = a+1, b-1 {
		out[a], out[b] = out[b], out[a]
	}
	return out
}

type Opening struct {
	Leaf  string   `json:"leaf"`
	Proof []string `json:"proof"`
}

// Round is a line of a signer's round log.
type Round struct {
	Format    int       `json:"format"`
	Key       string    `json:"key"`
	Time      uint32    `json:"time"`
	Message   string    `json:"message"`
	Signature string    `json:"signature"`
	Openings  []Opening `json:"openings"`
}

// Line is a record as it stands in a log, without the newline.
func Line(v interface{}) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Round signs one signer's observation of a minute.
func (c *Committee) Round(signer int, step uint32, feeds Feeds) Round {
	level := make([][32]byte, 256)
	leaves := make([][]byte, len(feeds))
	for id, f := range feeds {
		d, err := perpmath.Descriptor(id, c.Seq)
		if err != nil {
			panic(err)
		}
		b := append([]byte{0}, d[:66]...)
		b = binary.LittleEndian.AppendUint64(b, uint64(f.Mark))
		b = binary.LittleEndian.AppendUint64(b, uint64(f.TWAP))
		b = append(b, le128(f.Funding)...)
		flags := byte(0)
		if f.Open {
			flags |= 1
		}
		if f.Halted {
			flags |= 2
		}
		leaves[id] = append(b, d[66], flags)
		level[id] = sha256.Sum256(leaves[id])
	}
	levels := [][][32]byte{level}
	for len(level) > 1 {
		up := make([][32]byte, len(level)/2)
		for j := range up {
			up[j] = sha256.Sum256(append(append([]byte{1}, level[2*j][:]...), level[2*j+1][:]...))
		}
		level = up
		levels = append(levels, level)
	}
	key := schnorr.SerializePubKey(c.Keys[signer].PubKey())
	m := append([]byte{3}, key...)
	m = binary.LittleEndian.AppendUint32(m, step)
	m = append(append(m, 8), level[0][:]...)
	m = binary.LittleEndian.AppendUint64(m, uint64(step/60))
	m = append(m, chainhash.HashB(key)...) // any beacon but zero
	r := Round{Format: 3, Key: hex.EncodeToString(key), Time: step, Message: hex.EncodeToString(m),
		Signature: hex.EncodeToString(sign(c.Keys[signer], "Sequentia/oracle/perp-root", m))}
	for id, leaf := range leaves {
		o := Opening{Leaf: hex.EncodeToString(leaf)}
		for bit, l := range levels[:8] {
			o.Proof = append(o.Proof, hex.EncodeToString(l[id>>bit^1][:]))
		}
		r.Openings = append(r.Openings, o)
	}
	return r
}

// Cert is a line of a watcher's certificate log.
type Cert struct {
	Kind string `json:"kind"`
	Step uint32 `json:"step"`
	Cert string `json:"cert"`
}

// Cert signs the funding anchors of a minute, one premium to a market.
func (c *Committee) Cert(step uint32, premiums [perpmath.MarketCount]int64, signers ...int) Cert {
	h := sha256.New()
	for _, k := range c.Keys {
		h.Write(schnorr.SerializePubKey(k.PubKey()))
	}
	m := h.Sum(append([]byte(nil), c.Chain[:]...))
	m = binary.LittleEndian.AppendUint64(m, c.Epoch)
	m = binary.LittleEndian.AppendUint32(m, step)
	m = binary.LittleEndian.AppendUint16(m, uint16(len(premiums)))
	for id, p := range premiums {
		row := make([]byte, 50)
		binary.LittleEndian.PutUint16(row, uint16(id))
		binary.LittleEndian.PutUint64(row[34:], uint64(p))
		m = append(m, row...)
	}
	var votes [][]byte
	for _, j := range signers {
		votes = append(votes, append(schnorr.SerializePubKey(c.Keys[j].PubKey()), sign(c.Keys[j], "Sequentia/oracle/perp-qc", m)...))
	}
	sort.Slice(votes, func(a, b int) bool { return string(votes[a]) < string(votes[b]) })
	out := append(binary.LittleEndian.AppendUint32(nil, uint32(len(m))), m...)
	out = append(out, byte(len(votes)))
	for _, v := range votes {
		out = append(out, v...)
	}
	return Cert{"cert", step, hex.EncodeToString(out)}
}
