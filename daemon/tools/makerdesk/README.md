# Maker desk

What a maker earns and pays on its payment-lock swaps (an asset for on-chain bitcoin), and
simulated customers to find out before there are real ones.

| File | What it does |
|---|---|
| `ledger.py` | Reads the makers' records, their wallets and a price feed, and writes `data.json`. Moves nothing. |
| `index.html` | The page, beside `data.json` on any static web server. |
| `takers.py` | Buys and sells for bitcoin at random sizes and times. A share takes a lock and never pays. Test networks only. |

Python 3.9 or later, nothing to install. The settings are at the top of each file.

    python3 ledger.py --config desk.json
    python3 takers.py --config takers.json

## What the page counts

- **Spread earned:** the swap's price against the feed's at the moment the maker agreed to it.
- **Network fees:** what the maker's own transactions paid. Selling: the lock, moving the bitcoin
  received, and the refund when nobody pays. Buying: the bitcoin payment or its cancel, and the claim.
  An asset fee is valued at the same price as the swap.
- **Net result:** the first less the second.
- **Spread needed to cover the fees:** all the fees, those of swaps nobody paid included, over the
  volume traded. A maker that quotes less loses money.
- **BTC × hours held by swaps not paid:** how much of the asset sat locked for nothing, and for how long.
- **Market since:** how the price moved from the agreement to the end. It is shown, not counted: the
  value of what the maker holds is another matter than what a swap earned.

A price the feed did not have, or a fee not read yet, is said on the page and left out of the sums.
Splitting the maker's funds into several UTXOs (`seqob-maker` does it to serve several customers at
once) also pays small fees. They belong to no swap and are not counted.

Simulated volume says what swaps cost. It says nothing about how many customers there will be.

## Before it goes on a server

- The makers' records hold their keys. Run the ledger as the makers' user, on their machine, and
  publish only the directory in `out`. No key and no address goes into `data.json`.
- Anyone who can open the page sees what the desk earns. Errors are named there only in general
  terms: the details, which can hold paths and hosts, go to the ledger's log.
- Give `takers.py` wallets of its own, never the maker's. `day_btc` limits what its customers spend.

## Tests

`python3 test_desk.py`, and on a real network `daemon/test/paylock/desk_regtest.py`: two makers and
the customers above, then the ledger's net result against what the two wallets really gained.
