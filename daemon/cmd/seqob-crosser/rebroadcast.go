package main

import (
	"net/url"
	"strconv"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/reorg"
)

func buildRebroadcastChain(esploraURL, seqRPC string) reorg.RebroadcastChain {
	if esploraURL != "" {
		return reorg.NewEsploraRebroadcastChain(esploraURL)
	}
	if seqRPC == "" {
		return nil
	}
	u, err := url.Parse(seqRPC)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	port := 8332
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return reorg.NewRPCRebroadcastChain(u.Hostname(), port, user, pass)
}
