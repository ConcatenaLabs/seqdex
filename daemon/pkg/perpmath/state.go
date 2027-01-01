package perpmath

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"
)

type Position struct {
	MarketID             int
	Quantity, EntryPrice int64
	EntryFunding         *big.Int
}

func (p Position) validate() error {
	if _, err := Lookup(p.MarketID); err != nil {
		return err
	}
	if !validQuantity(p.Quantity) {
		return errQuantity
	}
	if !validPrice(p.EntryPrice) {
		return errPrice
	}
	if !validFunding(p.EntryFunding) {
		return errFunding
	}
	return nil
}

// PledgeStatic is immutable within an epoch. ClearingScript holds raw bytes.
type PledgeStatic struct {
	Registered             bool
	TokenAsset             [32]byte
	RegistrationOutpoint   [36]byte
	Satoshis               uint64
	TxID                   [32]byte
	Vout                   uint32
	TraderKey, ClearingKey [32]byte
	ClearingScript         string
	ReleaseHash            [32]byte
	FundHeight, Longstop   uint32
	MinBond                uint64
	VaultKey               [32]byte
}

type Auxiliary struct {
	Balance   uint64
	LastPrice int64
}

type VaultState struct {
	Seq                                uint64
	Time, MinHeight                    uint32
	Trader, Reserve, Fees, ReleaseBond uint64
	RealizedPnL                        int64
	Aux                                []Auxiliary
	Pledge                             PledgeStatic
	Positions                          []Position
}

// Domain binds a signed tuple to a single vault and funding epoch.
type Domain struct {
	Genesis, VaultID [32]byte
	Epoch            uint64
}

func (s VaultState) clone() VaultState {
	s.Aux = append([]Auxiliary(nil), s.Aux...)
	s.Positions = append([]Position(nil), s.Positions...)
	for j, p := range s.Positions {
		s.Positions[j].EntryFunding = new(big.Int).Set(p.EntryFunding)
	}
	return s
}

func (s VaultState) validate() error {
	if s.Time < 500_000_000 || s.MinHeight >= 500_000_000 || s.RealizedPnL < -MaxRealized || s.RealizedPnL > MaxRealized {
		return errors.New("invalid state time, height or realized PnL")
	}
	if len(s.Positions) > MaxPositions || len(s.Aux) > 2 {
		return errors.New("too many positions or collateral assets")
	}
	total := uint64(0)
	for _, n := range []uint64{s.Trader, s.Reserve, s.Fees, s.ReleaseBond} {
		if n > MaxMoney-total {
			return errors.New("settlement balance overflow")
		}
		total += n
	}
	if total == 0 {
		return errors.New("empty settlement partition")
	}
	for _, a := range s.Aux {
		if !validPrice(a.LastPrice) || a.Balance > MaxMoney-total {
			return errors.New("invalid auxiliary collateral")
		}
		total += a.Balance
	}
	p := s.Pledge
	if !p.Registered {
		if p != (PledgeStatic{}) || s.ReleaseBond != 0 {
			return errors.New("unexpected pledge data")
		}
	} else if p.Satoshis < 50_000 || len(p.ClearingScript) > 34 || p.MinBond == 0 || s.ReleaseBond < p.MinBond ||
		p.FundHeight >= 500_000_000 || p.Longstop >= 500_000_000 ||
		p.Longstop < p.FundHeight || p.Longstop-p.FundHeight < 4320 || p.Longstop-p.FundHeight > 4608 {
		return errors.New("invalid pledge")
	}
	prev := -1
	for _, p := range s.Positions {
		if err := p.validate(); err != nil {
			return err
		}
		if p.MarketID <= prev {
			return errors.New("positions must be strictly ordered")
		}
		prev = p.MarketID
	}
	return nil
}

// encoder writes fixed-width little-endian fields. Its buffer cannot
// return a write error. Signed fields use two's complement.
type encoder struct{ bytes.Buffer }

func (e *encoder) put16(n uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], n)
	e.Write(b[:])
}
func (e *encoder) put32(n uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	e.Write(b[:])
}
func (e *encoder) put64(n uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], n)
	e.Write(b[:])
}
func (e *encoder) signed128(n *big.Int) {
	if n.Sign() < 0 {
		n = add(n, new(big.Int).Lsh(i(1), 128))
	}
	e.put64(new(big.Int).And(n, u(^uint64(0))).Uint64())
	e.put64(new(big.Int).Rsh(n, 64).Uint64())
}

func (e *encoder) pledge(p PledgeStatic) {
	if p.Registered {
		e.WriteByte(1)
	} else {
		e.WriteByte(0)
	}
	e.Write(p.TokenAsset[:])
	e.Write(p.RegistrationOutpoint[:])
	e.put64(p.Satoshis)
	e.Write(p.TxID[:])
	e.put32(p.Vout)
	e.Write(p.TraderKey[:])
	e.Write(p.ClearingKey[:])
	e.WriteByte(byte(len(p.ClearingScript)))
	e.WriteString(p.ClearingScript)
	e.Write(p.ReleaseHash[:])
	e.put32(p.FundHeight)
	e.put32(p.Longstop)
	e.put64(p.MinBond)
	e.Write(p.VaultKey[:])
}

// MarshalBinary follows section 4.2 field order. Lengths unspecified
// there use one byte: one count shared by aux prices and balances,
// one script length, and one position count. An unregistered pledge
// has all fields present and zero. Reject noncanonical position order.
func (s VaultState) MarshalBinary() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	var e encoder
	e.put64(s.Seq)
	e.put32(s.Time)
	e.put32(s.MinHeight)
	e.put64(s.Trader)
	e.put64(s.Reserve)
	e.put64(s.Fees)
	e.put64(s.ReleaseBond)
	e.signed128(i(s.RealizedPnL))
	e.WriteByte(byte(len(s.Aux)))
	for _, a := range s.Aux {
		e.put64(uint64(a.LastPrice))
	}
	for _, a := range s.Aux {
		e.put64(a.Balance)
	}
	e.pledge(s.Pledge)
	e.WriteByte(byte(len(s.Positions)))
	for _, p := range s.Positions {
		e.put16(uint16(p.MarketID))
		e.put64(uint64(p.Quantity))
		e.put64(uint64(p.EntryPrice))
		e.signed128(p.EntryFunding)
	}
	return e.Bytes(), nil
}

// Commitment hashes the canonical tuple in the SeqDEX/perp-state domain.
// Use Vault.Validate to check constraints specific to the epoch.
func (s VaultState) Commitment(d Domain) ([32]byte, error) {
	data, err := s.MarshalBinary()
	if err != nil {
		return [32]byte{}, err
	}
	var e encoder
	e.Write(d.Genesis[:])
	e.Write(d.VaultID[:])
	e.put64(d.Epoch)
	e.Write(data)
	return taggedHash("SeqDEX/perp-state", e.Bytes()), nil
}
