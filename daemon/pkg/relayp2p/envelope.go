package relayp2p

import (
	"encoding/binary"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// VerifySchnorr checks a BIP-340 signature by an x-only key.
func VerifySchnorr(pubkey, digest [32]byte, signature [64]byte) bool {
	key, err := schnorr.ParsePubKey(pubkey[:])
	if err != nil {
		return false
	}
	sig, err := schnorr.ParseSignature(signature[:])
	return err == nil && sig.Verify(digest[:], key)
}

// Gossip carries a one-byte topic length, canonical topic, fixed big-endian
// fields and the remaining bytes as payload. Sync frames the payload separately
// so a full MaxFrameBytes payload can travel over either transport.
type fields struct {
	Kind                            relaymesh.EnvelopeKind
	MakerPubkey, OfferID            [32]byte
	Nonce, Timestamp, ExpiresAtUnix uint64
	Signature                       [64]byte
}

var fieldsSize = binary.Size(fields{})

func header(e *relaymesh.Envelope) ([]byte, error) {
	name := e.Topic.String()
	if len(name) == 0 || len(name) > 255 {
		return nil, relaymesh.ErrTopic
	}
	b := append([]byte{byte(len(name))}, name...)
	return binary.Append(b, binary.BigEndian, fields{
		e.Kind, e.MakerPubkey, e.OfferID, e.Nonce, e.Timestamp, e.ExpiresAtUnix, e.Signature,
	})
}

// EncodeEnvelope returns the gossip encoding. The receiving topic validator
// checks the signature, topic binding and lifetime before propagation.
func EncodeEnvelope(e *relaymesh.Envelope) ([]byte, error) {
	if e == nil || len(e.Payload) == 0 || len(e.Payload) > relaymesh.MaxFrameBytes {
		return nil, relaymesh.ErrPayload
	}
	h, err := header(e)
	if err != nil {
		return nil, err
	}
	return append(h, e.Payload...), nil
}

func decodeHeader(h []byte, payload []byte) (*relaymesh.Envelope, error) {
	if len(h) == 0 || len(h) != 1+int(h[0])+fieldsSize {
		return nil, relaymesh.ErrTruncated
	}
	if len(payload) == 0 || len(payload) > relaymesh.MaxFrameBytes {
		return nil, relaymesh.ErrPayload
	}
	offset := 1 + int(h[0])
	topic, err := relaymesh.ParseTopic(string(h[1:offset]))
	if err != nil {
		return nil, err
	}
	var f fields
	if _, err := binary.Decode(h[offset:], binary.BigEndian, &f); err != nil {
		return nil, err
	}
	return &relaymesh.Envelope{
		Topic: topic, Kind: f.Kind, MakerPubkey: f.MakerPubkey, OfferID: f.OfferID,
		Nonce: f.Nonce, Timestamp: f.Timestamp, ExpiresAtUnix: f.ExpiresAtUnix,
		Signature: f.Signature, Payload: payload,
	}, nil
}

// DecodeEnvelope parses a gossip message. Payload aliases b.
func DecodeEnvelope(b []byte) (*relaymesh.Envelope, error) {
	if len(b) == 0 || len(b) < 1+int(b[0])+fieldsSize {
		return nil, relaymesh.ErrTruncated
	}
	n := 1 + int(b[0]) + fieldsSize
	return decodeHeader(b[:n], b[n:])
}
