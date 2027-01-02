// Package perpe2e holds the end-to-end tests of the perpetuals relay stack.
//
// The tests start several daemons in one process and connect them only over
// their production interfaces: seqobd HTTP servers (internal/seqob/api) fed by a
// Format 3 oracle quorum that pkg/perpfeed follows over HTTP byte ranges, relay
// peers (pkg/relayp2p) that gossip and reconcile signed envelopes over loopback
// libp2p sockets, the clearing maker daemon (internal/perpmakerd) with its quote
// engine (pkg/perpmaker), and the keyless watchtower of pkg/perprelay.
//
// Nothing here is used outside the tests.
package perpe2e
