package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

const (
	// crossAdvisoryAddrLabel labels the single reusable advisory receive address
	// published on resting cross-chain offers. Per-lift HTLC keys and claim
	// addresses are still minted fresh during each trade.
	crossAdvisoryAddrLabel = "seqob-cross-advisory"

	rpcErrInvalidAddressOrKey    = -5
	rpcErrWalletInvalidLabelName = -11
	rpcErrMethodNotFound         = -32601
)

// resolveCrossAdvisoryRecvAddr returns a reusable advisory receive address for
// resting cross-chain offers, scoped to the node's chain (genesis block hash)
// and wallet name.
//
// When stateDir is non-empty and the node supports getblockhash, the address is
// cached in a dotfile inside stateDir (not a .json file, so session-resume
// scans ignore it). On a cache hit, getaddressinfo verifies the wallet is
// loaded and still owns the cached address (read-only, zero keypool growth);
// if ownership fails or the cache is cold, concurrent makers serialize via
// flock, look up an existing receive address under crossAdvisoryAddrLabel via
// getaddressesbylabel, and mint at most one labeled address via getnewaddress.
func resolveCrossAdvisoryRecvAddr(seqChain *xchain.Chain, stateDir, wallet string) (string, error) {
	var cachePath, lockPath string
	if stateDir != "" {
		var genesis string
		err := seqChain.RPC().Call(&genesis, "getblockhash", 0)
		if err == nil {
			genesis = strings.TrimSpace(genesis)
			if !isValidBlockHashHex(genesis) {
				return "", fmt.Errorf("getblockhash 0 returned invalid hash %q", genesis)
			}
			sum := sha256.Sum256([]byte(genesis + "\x00" + wallet))
			prefix := fmt.Sprintf(".advisory-recv-%x", sum[:8])
			cachePath = filepath.Join(stateDir, prefix+".addr")
			lockPath = filepath.Join(stateDir, prefix+".lock")
		} else if !xchain.IsRPCErrorCode(err, rpcErrMethodNotFound) {
			return "", fmt.Errorf("getblockhash 0: %w", err)
		}
	}

	if cachePath != "" {
		if addr, ok := readCachedAdvisoryAddr(cachePath); ok {
			owned, err := verifyAdvisoryAddrOwned(seqChain, addr)
			if err != nil {
				return "", err
			}
			if owned {
				return addr, nil
			}
		}
	}

	if lockPath != "" {
		unlock, err := lockAdvisoryAddr(lockPath)
		if err != nil {
			return "", fmt.Errorf("lock advisory receive address %s: %w", lockPath, err)
		}
		defer unlock()
		if addr, ok := readCachedAdvisoryAddr(cachePath); ok {
			owned, err := verifyAdvisoryAddrOwned(seqChain, addr)
			if err != nil {
				return "", err
			}
			if owned {
				return addr, nil
			}
		}
	}

	addr, err := fetchOrCreateCrossAdvisoryAddr(seqChain)
	if err != nil {
		return "", err
	}
	if cachePath != "" {
		if werr := writeCachedAdvisoryAddr(cachePath, addr); werr != nil {
			fmt.Fprintf(os.Stderr, "warning: cache advisory receive address %s: %v\n", cachePath, werr)
		}
	}
	return addr, nil
}

// verifyAdvisoryAddrOwned checks that the currently loaded node wallet owns
// addr (ismine == true). It returns (false, nil) when addr is not owned by the
// current wallet or is invalid for the chain (-5), so the caller invalidates
// the stale cache (or skips an unowned label entry) and refreshes under the
// lock. Wallet-unloaded (-18), wallet-disabled (-32601), and transport errors
// are propagated so the maker does not advertise offers against an unavailable
// wallet.
func verifyAdvisoryAddrOwned(seqChain *xchain.Chain, addr string) (bool, error) {
	var info struct {
		IsMine bool `json:"ismine"`
	}
	err := seqChain.RPC().Call(&info, "getaddressinfo", addr)
	if err != nil {
		if xchain.IsRPCErrorCode(err, rpcErrInvalidAddressOrKey) {
			return false, nil
		}
		return false, fmt.Errorf("getaddressinfo: %w", err)
	}
	return info.IsMine, nil
}

func fetchOrCreateCrossAdvisoryAddr(seqChain *xchain.Chain) (string, error) {
	var byLabel map[string]struct {
		Purpose string `json:"purpose"`
	}
	err := seqChain.RPC().Call(&byLabel, "getaddressesbylabel", crossAdvisoryAddrLabel)
	if err == nil {
		var addrs []string
		for a, meta := range byLabel {
			if meta.Purpose != "" && !strings.EqualFold(meta.Purpose, "receive") {
				continue
			}
			a = strings.TrimSpace(a)
			if isValidAdvisoryAddr(a) {
				addrs = append(addrs, a)
			}
		}
		sort.Strings(addrs)
		for _, a := range addrs {
			owned, verr := verifyAdvisoryAddrOwned(seqChain, a)
			if verr != nil {
				return "", verr
			}
			if owned {
				return a, nil
			}
		}
	} else if xchain.IsRPCErrorCode(err, rpcErrMethodNotFound) {
		var addr string
		if gerr := seqChain.RPC().Call(&addr, "getnewaddress"); gerr != nil {
			return "", fmt.Errorf("getnewaddress: %w", gerr)
		}
		addr = strings.TrimSpace(addr)
		if !isValidAdvisoryAddr(addr) {
			return "", fmt.Errorf("getnewaddress returned invalid address %q", addr)
		}
		return addr, nil
	} else if !xchain.IsRPCErrorCode(err, rpcErrWalletInvalidLabelName) {
		return "", fmt.Errorf("getaddressesbylabel %q: %w", crossAdvisoryAddrLabel, err)
	}

	var addr string
	if gerr := seqChain.RPC().Call(&addr, "getnewaddress", crossAdvisoryAddrLabel); gerr != nil {
		return "", fmt.Errorf("getnewaddress %q: %w", crossAdvisoryAddrLabel, gerr)
	}
	addr = strings.TrimSpace(addr)
	if !isValidAdvisoryAddr(addr) {
		return "", fmt.Errorf("getnewaddress %q returned invalid address %q", crossAdvisoryAddrLabel, addr)
	}
	return addr, nil
}

func isValidBlockHashHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isValidAdvisoryAddr(s string) bool {
	if len(s) < 14 || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlphaNum {
			return false
		}
	}
	return true
}

func readCachedAdvisoryAddr(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > 1024 {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	addr := strings.TrimSpace(string(raw))
	if !isValidAdvisoryAddr(addr) {
		return "", false
	}
	return addr, true
}

func writeCachedAdvisoryAddr(path, addr string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".advisory-recv-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(addr + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func lockAdvisoryAddr(lockPath string) (func(), error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
