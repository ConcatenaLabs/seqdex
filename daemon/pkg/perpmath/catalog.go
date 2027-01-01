package perpmath

import (
	"crypto/sha256"
	"encoding/binary"
)

type Regime uint8

const (
	Crypto24 Regime = iota
	Session
	SessionRoll
)

type Market struct {
	ID               int
	Symbol, Category string
	Regime           Regime
	Decimals         uint8
	// MaxLeverage is the displayed approximation for the 667 bps tier.
	MaxLeverage, IMRBPS, MMRBPS, LiqPenaltyBPS, ClosedBPS int64
}

var catalog = [...]Market{
	{0, "BTC-USD", "Crypto", Crypto24, 8, 40, 250, 125, 50, 0},
	{1, "ETH-USD", "Crypto", Crypto24, 8, 25, 400, 200, 60, 0},
	{2, "SOL-USD", "Crypto", Crypto24, 6, 20, 500, 250, 75, 0},
	{3, "SEQ-USD", "Crypto", Crypto24, 8, 10, 1000, 500, 100, 0},
	{4, "XRP-USD", "Crypto", Crypto24, 6, 20, 500, 250, 75, 0},
	{5, "HYPE-USD", "Crypto", Crypto24, 6, 10, 1000, 500, 100, 0},
	{6, "ZEC-USD", "Crypto", Crypto24, 8, 10, 1000, 500, 100, 0},
	{7, "DOGE-USD", "Crypto", Crypto24, 4, 10, 1000, 500, 100, 0},
	{8, "NVDA-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{9, "TSLA-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{10, "MSTR-USD", "Equity", Session, 6, 15, 667, 333, 90, 500},
	{11, "AAPL-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{12, "AMZN-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{13, "GOOGL-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{14, "META-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{15, "MSFT-USD", "Equity", Session, 6, 20, 500, 250, 75, 500},
	{16, "COIN-USD", "Equity", Session, 6, 15, 667, 333, 90, 500},
	{17, "HOOD-USD", "Equity", Session, 6, 15, 667, 333, 90, 500},
	{18, "SP500-USD", "Index", Session, 6, 40, 250, 125, 50, 300},
	{19, "US100-USD", "Index", Session, 6, 40, 250, 125, 50, 300},
	{20, "XAU-USD", "Metal", Session, 6, 25, 400, 200, 60, 300},
	{21, "XAG-USD", "Metal", Session, 6, 20, 500, 250, 75, 300},
	{22, "WTI-USD", "Energy", SessionRoll, 6, 20, 500, 250, 75, 300},
	{23, "BRENT-USD", "Energy", SessionRoll, 6, 20, 500, 250, 75, 300},
	{24, "COPPER-USD", "Metal", SessionRoll, 6, 15, 667, 333, 90, 300},
}

const MarketCount = len(catalog)

func Lookup(id int) (Market, error) {
	if id < 0 || id >= MarketCount {
		return Market{}, errMarket
	}
	return catalog[id], nil
}

func (m Market) scale() int64 {
	n := int64(1)
	for d := m.Decimals; d > 0; d-- {
		n *= 10
	}
	return n
}

func taggedHash(tag string, data []byte) [32]byte {
	prefix := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(prefix[:])
	h.Write(prefix[:])
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func UnitID(name string) [32]byte {
	return taggedHash("Sequentia/oracle/unit", []byte(name))
}

// Descriptor returns the 76-byte catalog entry. SEQ uses the supplied
// Elements asset ID in internal byte order.
func Descriptor(id int, seqAsset [32]byte) ([76]byte, error) {
	var out [76]byte
	m, err := Lookup(id)
	if err != nil {
		return out, err
	}
	var base [32]byte
	switch id {
	case 0:
		base = UnitID("BTC")
	case 3:
		base = seqAsset
	default:
		prefix := "COM"
		switch m.Category {
		case "Crypto":
			prefix = "CRYPTO"
		case "Equity":
			prefix = "EQ"
		case "Index":
			prefix = "IDX"
		}
		base = UnitID(prefix + ":" + m.Symbol[:len(m.Symbol)-4] + ":v1")
	}
	quote := UnitID("USD")
	binary.LittleEndian.PutUint16(out[:], uint16(id))
	copy(out[2:34], base[:])
	copy(out[34:66], quote[:])
	out[66] = m.Decimals
	for j, v := range []int64{m.IMRBPS, m.MMRBPS, m.LiqPenaltyBPS, m.ClosedBPS} {
		binary.LittleEndian.PutUint16(out[67+2*j:], uint16(v))
	}
	out[75] = byte(m.Regime)
	return out, nil
}
