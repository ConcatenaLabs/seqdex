# SeqDEX wallet daemon (Ocean fork)

A thin fork of the [Ocean](https://github.com/vulpemventures/ocean) wallet
daemon, adapted to Sequentia. It is the wallet the SeqDEX daemons settle
through: `tdexd` talks to it over the unchanged `ocean.v1` gRPC contract
(`api-spec/protobuf/ocean/v1`), and the SeqOB maker reuses its swap-completion
service. It is an operator/market-maker wallet, not an end-user wallet
(end-user wallets are built on
[SWK](https://github.com/ConcatenaLabs/SWK)).

Testnet software. The daemon manages its operator's own funds; it never holds
a counterparty's.

## What it does

- HD wallet (BIP39 mnemonic, SLIP-77 blinding) with named accounts, address
  derivation, coin selection, UTXO tracking.
- Builds, blinds, signs, and broadcasts PSETv2 transactions, including the
  cooperative atomic-swap completion (`CompleteSwap`) both DEX subsystems use.
  Blinding is per-call: Sequentia is transparent by default and confidential
  transactions are opt-in.
- Serves the `ocean.v1` gRPC interface on `127.0.0.1:18000` by default (wallet, account,
  transaction, notification services). Client CLI: `cmd/ocean`.

## Sequentia changes relative to upstream Ocean

The fork is deliberately thin; the blinding/PSET/coin-selection core is generic
Elements code, untouched. What changed:

- **`pkg/seqnet`**: the Sequentia `network.Network` values. Addresses are
  deliberately Bitcoin-identical (bech32 `bc`/`tb`/`bcrt`, Bitcoin base58
  bytes); only the confidential (blech32) HRP is Sequentia-specific: `sqb`
  mainnet, `tsqb` testnet. Network names: `sequentia`, `sequentia-testnet`
  (default), `sequentia-regtest`.
- **Runtime policy asset**: the policy asset (tSEQ) id is genesis-derived, so
  it is not a compile-time constant. `OCEAN_NATIVE_ASSET` is required and read
  from the node (`getsidechaininfo.pegged_asset`).
- **The `elements` blockchain scanner** reads block and header structure via
  JSON-RPC verbosity instead of raw-header deserialization, because
  go-elements cannot parse Sequentia's anchored PoS headers. Individual
  transactions still decode with go-elements (Sequentia is wire-compatible for
  transactions). The scanner polls the node tip (~2s) and needs
  `-blockfilterindex=1` on the node; a block deeper than six below the tip
  that has no filter is read in full. Each watch resumes at the first block it
  has not scanned, and each account's first unscanned height together with the
  observed hash of its predecessor block (`height-1`) are saved every minute and
  at a stop in `<datadir>/<network>/blockchain/checkpoints.json`
  (legacy height-only checkpoint files remain readable, resuming twelve blocks
  below their saved height). A save keeps
  the checkpoint of every account it holds no scanner for at that moment (a locked
  wallet holds none). After a restart the scanner verifies each saved block hash
  against the node's active chain: if the block is still on-chain, the addresses
  an account holds when the wallet opens are watched from twelve blocks below the
  saved height (never below the account's birth) and startup reconciles any
  persisted confirmations or spends at or above that resume height whose stored
  block hash is off-chain; if the saved block was orphaned while the daemon was
  stopped, the scanner walks back along parent headers (up to 100,000 blocks, or
  falling back 1,000 blocks below the lowest proven orphaned block when the node
  no longer holds older orphan headers), retracts orphaned confirmations, spends,
  and transactions above the fork point, and rescans the active branch from there.
  An address the account derives while the wallet runs is
  watched from the lower of the tip (twelve blocks back) and the height the
  account has been scanned to. Each block a pass scans must be the child of the
  block it scanned before; where they stop linking (a live reorg), the pass ends,
  the scanners' shared height answers are dropped, the fork point is found by
  asking the node (a block's confirmations say whether it is on the active chain,
  walking the orphaned branch back at most 1,000 blocks or falling back 1,000
  blocks below the lowest proven orphaned block if the node no longer knows the
  branch), orphaned coins, spends, and transactions strictly above the fork height
  are retracted (downgrading active/mempool transactions to unconfirmed, removing
  definitively evicted transactions, reinstalling persistent spend watches for
  restored coins, and updating BadgerDB UTXO records, `_acctUtxo:` keys, and
  `_acctBal:v1:` balances atomically per chunk), and the scan
  resumes from the block after the fork point. Scanners more than six blocks behind the tip read
  blocks `OCEAN_SCAN_CATCHUP_PARALLEL` at a time, block by block in turn; a
  scanner following the tip never waits. A vendored neutrino-elements scanner
  variant exists as well (`internal/infrastructure/blockchain-scanner/`).
- **A prompt stop**: on SIGTERM every notification stream is closed at once,
  calls in progress get ten seconds, the scanned heights are saved and the
  store is closed. A stop takes seconds, so a service manager's stop timeout
  of a minute leaves room.
- **Open fee market**: non-swap transfers pay the network fee in the
  transacted asset (node-fed exchange rates) rather than assuming a native fee
  asset; swap-side any-asset fees live in the daemon module's `CompleteSwap`.
- Robustness fixes: non-200 / JSON-RPC-error node responses return errors
  instead of panicking; `importaddress` with `rescan=false` in `GetUtxos`.
- **Per-key wallet state**: the wallet is stored in `<datadir>/<network>/db/wallet`
  under separate keys for wallet metadata, each account's metadata and derivation
  indices, and each derived address script. Deriving an address writes only its
  address key and its account's updated index in a synced transaction rather than
  rewriting the whole wallet. A change that modifies no stored fields (an unlock,
  a lock) writes nothing. A store holding a legacy `<datadir>/<network>/db/wallet.state`
  file or single-key wallet record migrates once at open and archives the file as
  `wallet.state.migrated`. Every five minutes the daemon also collects the badger
  value logs, file after file while each has half its bytes discarded.
- **An account's reads cost its own coins, and its balance is materialized**:
  the badger store keeps an index of each account's unspent coins and a
  per-account, per-asset balance entry, both updated in the same transaction as
  every coin write. A balance read reads only that account's asset balance
  entries regardless of how many coins the account holds; spendable-coin and
  locked-coin reads walk that account's unspent coins and nothing else, leaving
  out each coin's range and surjection proofs (which only a spend needs, reading
  its coins by key). A store written without the index is indexed once when it
  opens, in one pass over its coins, before the scanners and the gRPC server
  start; a store that has the unspent-coin index without balance entries
  computes its balances once from that index at open. A read stops when its
  caller goes away, and at most `OCEAN_STORE_READS_PARALLEL` reads run at once
  (more wait their turn, and leave when their caller does). A build without the
  unspent-coin index or materialized balances writes coins without updating
  those keys, so after one has run on a store, start this build once with
  `OCEAN_REBUILD_ACCOUNT_INDEX=true`. Pre-upgrade builds (1-byte `VOut` keys)
  must not be run against an upgraded Badger store without resetting and
  rescanning; outputs already lost to pre-fix collisions also require a rescan.
- **Memory bounded whatever the store holds**: the wallet is loaded from its
  store once and kept; each request works on a copy that costs the number of
  accounts, not the number of addresses, and every committed write updates what
  is kept. At most `OCEAN_REQUESTS_PARALLEL` requests that read a whole
  account (a balance, a list of coins or addresses, a coin selection, a spend)
  run at once; one over the bound waits while its caller is there, at most
  `OCEAN_REQUEST_WAIT_SECONDS`, and is then refused with `RESOURCE_EXHAUSTED`
  (idempotent read RPCs are retried with bounded backoff by the daemon's
  `ocean-wallet` client; mutating and coin-locking RPCs are left to callers).
  Refusals and caller-abandoned waits are logged at warning level sparsely
  (1st, 2nd, 4th, 8th, ...), and current counts appear in the periodic profiler
  statistics line. A write of the wallet (a derived address) waits the same way
  for the one before it. Coin selection ("smallest subset") finds the
  fewest coins covering the target in one pass over the account's coins
  sorted by value. Each badger database's caches are sized in
  `internal/infrastructure/storage/db/badger/repo_manager.go`.

## Configuration

Env-only, prefix `OCEAN_` (full list in `internal/config/config.go`):

| Env | Meaning | Default |
|---|---|---|
| `OCEAN_NETWORK` | `sequentia` / `sequentia-testnet` / `sequentia-regtest` | `sequentia-testnet` |
| `OCEAN_NATIVE_ASSET` | policy asset hex (**required**; from `getsidechaininfo.pegged_asset`) | - |
| `OCEAN_NODE_RPC_ADDR` | node JSON-RPC as a full URL `http://user:pass@host:port` | - |
| `OCEAN_BLOCKCHAIN_SCANNER_TYPE` | `elements` (node-RPC scanner) | `elements` |
| `OCEAN_ESPLORA_URL` | optional Esplora endpoint (unset = node-RPC-only) | - |
| `OCEAN_PORT` | gRPC listen port | `18000` |
| `OCEAN_LISTEN_HOST` | the address the gRPC API listens on. A container another container dials sets `0.0.0.0` | `127.0.0.1` |
| `OCEAN_DATADIR`, `OCEAN_DB_TYPE` | state directory, `badger`/`inmemory`/`postgres` | `~/.seqdex-wallet`, `badger` |
| `OCEAN_NO_TLS` | disable TLS (dev) | `false` |
| `OCEAN_SCAN_CATCHUP_PARALLEL` | how many accounts' scanners read blocks at once while more than six blocks behind the tip | `4` |
| `OCEAN_STORE_READS_PARALLEL` | how many reads of an account's coins or balance the badger store runs at once | `8` |
| `OCEAN_REQUESTS_PARALLEL` | how many requests that read a whole account run at once | `16` |
| `OCEAN_REQUEST_WAIT_SECONDS` | how long such a request, or a write of the wallet, waits for its turn before it is refused | `30` |
| `OCEAN_REBUILD_ACCOUNT_INDEX` | index each account's unspent coins again at this start (after a build without the index ran on the store) | `false` |
| `OCEAN_PROFILER_PORT`, `OCEAN_NO_PROFILER` | the pprof port (`/debug/pprof/`, on 127.0.0.1 only; a port another program holds is logged), or no profiler | `18001`, `false` |

The Go runtime reads two variables of its own that matter under a service
manager's limits. `go.mod` names Go 1.18, so the runtime does not size itself
to a CPU quota: set `GOMAXPROCS` to the quota's cores, or the process runs as
many threads as the machine has cores and is throttled most of each period.
Set `GOMEMLIMIT` to about three quarters of a hard memory limit such as
systemd's `MemoryMax`, so the collector works harder well before the limit.
Give the unit a hard limit only (`MemoryMax`, with `MemoryHigh` left unset):
past `MemoryHigh` the kernel throttles the process instead of killing it, and
a throttled daemon accepts connections without answering them for hours,
where a killed one is restarted in seconds.

## Build and run

```sh
go build -o ../bin/seqdex-wallet ./cmd/oceand
go build -o ../bin/ocean         ./cmd/ocean     # CLI
```

Run against a local Sequentia regtest (how to start one, and why it must be an
Elements-mode chain: [../docs/DEV.md](../docs/DEV.md)):

```sh
OCEAN_NETWORK=sequentia-regtest \
OCEAN_NATIVE_ASSET=<pegged_asset hex> \
OCEAN_NODE_RPC_ADDR=http://s:s@127.0.0.1:19996 \
OCEAN_BLOCKCHAIN_SCANNER_TYPE=elements \
OCEAN_DB_TYPE=badger OCEAN_NO_TLS=true \
OCEAN_DATADIR=./oceand-data \
./bin/seqdex-wallet
```

A badger store whose value log outgrew what the collector reclaims is copied,
with the daemon stopped, into a new directory holding only each key's latest
value, which then takes the old one's place:

```sh
go build -o ../bin/ocean-compact ./cmd/ocean-compact
../bin/ocean-compact -src <datadir>/<network>/db/wallet -dst <datadir>/<network>/db/wallet.compact
```

It fails unless every key reads back from the copy with the same value.

Then, with the CLI: `ocean config init --no-tls`, `ocean wallet create` /
`unlock`, `ocean account create`, `ocean account derive`, `ocean account
balance`. The verified smoke flow is: create, unlock, create an account, derive
an address, fund it from the node, watch the balance sync.

## Tests

```sh
OCEAN_NATIVE_ASSET=$(printf 'ab%.0s' {1..32}) OCEAN_DATADIR=$(mktemp -d) go test ./...
# the storage tests also want Postgres: `make pg`
```

The suites under `internal/core/application` and `internal/core/domain` are
upstream Ocean's, run on Sequentia's regtest parameters; they cover the
service logic with mocks, not the Sequentia paths. The packages that read the
daemon's configuration (`internal/interfaces/grpc` among them) stop at start-up
unless `OCEAN_NATIVE_ASSET` is set, hence the variables above. End-to-end coverage of this wallet comes from the
daemon module's swap flows and the regtest loops in
[../docs/DEV.md](../docs/DEV.md).

## Upstream

Upstream Ocean docs: https://github.com/vulpemventures/ocean. The `ocean.v1`
protos here are kept byte-identical to upstream so the daemon-wallet seam
stays drop-in; MIT notices are retained in [../NOTICE](../NOTICE).
