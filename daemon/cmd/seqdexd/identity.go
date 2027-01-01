package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
)

func identity(path string) (crypto.PrivKey, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := createIdentity(path)
		if !errors.Is(err, os.ErrExist) {
			return key, err
		}
		// Another process published its key first.
		info, err = os.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular identity file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || opened.Mode() != 0600 {
		return nil, fmt.Errorf("%s must be a regular file with mode 0600", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return nil, err
	}
	if len(data) > 1024 {
		return nil, errors.New("oversized identity file")
	}
	key, err := crypto.UnmarshalPrivateKey(data)
	if err != nil {
		return nil, err
	}
	if key.Type() != crypto.Ed25519 {
		return nil, errors.New("expected an Ed25519 identity")
	}
	// The encoded public half must match the seed.
	raw, err := key.Raw()
	if err != nil {
		return nil, err
	}
	if !ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize]).Equal(ed25519.PrivateKey(raw)) {
		return nil, errors.New("inconsistent Ed25519 identity")
	}
	return key, nil
}

func createIdentity(path string) (crypto.PrivKey, error) {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	data, err := crypto.MarshalPrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".identity-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	// Publish only the complete file and never overwrite an existing identity.
	if err = os.Link(f.Name(), path); err != nil {
		return nil, err
	}
	return key, nil
}
