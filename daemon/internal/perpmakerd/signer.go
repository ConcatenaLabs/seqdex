package perpmakerd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

type signer struct {
	public [32]byte
	sign   func([32]byte) ([64]byte, error)
}

func loadSigner(path string) (signer, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return signer{}, errors.New("signer_key_path must name a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return signer{}, errors.New("cannot open signer key")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0177 != 0 || opened.Mode().Perm()&0400 == 0 {
		return signer{}, errors.New("signer key requires mode 0400 or 0600")
	}
	buf, err := io.ReadAll(io.LimitReader(f, 67))
	defer wipe(buf)
	raw := bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r"))
	var secret [32]byte
	defer wipe(secret[:])
	var key btcec.PrivateKey
	if err != nil || len(raw) != 64 {
		return signer{}, errors.New("expected a 32-byte hex signing key")
	}
	if _, err = hex.Decode(secret[:], raw); err != nil || key.Key.SetByteSlice(secret[:]) || key.Key.IsZero() {
		return signer{}, errors.New("invalid signing key")
	}
	var s signer
	copy(s.public[:], schnorr.SerializePubKey(key.PubKey()))
	s.sign = func(digest [32]byte) (out [64]byte, err error) {
		// The signing library can normalize the secret in place.
		local := key
		defer local.Zero()
		sig, err := schnorr.Sign(&local, digest[:])
		if err != nil {
			return out, errors.New("signing failed")
		}
		copy(out[:], sig.Serialize())
		return out, nil
	}
	return s, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func verify(pub, digest [32]byte, sig [64]byte) bool {
	key, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	parsed, err := schnorr.ParseSignature(sig[:])
	return err == nil && parsed.Verify(digest[:], key)
}
