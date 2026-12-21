# Alpha prices

The publisher chooses an app ID and the matching signed catalog name. Edit the reviewed Alpha manifest in this directory. Use exact decimal MLSNA strings (up to three places). Set the scope to `app` or `pearl` and provide `once`, `year` or both. The first `free` new Pearls are covered and the next receives one `trial` in days. Existing Pearls retain access. For AiLagoon, use three named tiers with monthly allowances and month or year terms. Free is automatic. All prices are test values.

Run the compiler after verifying the package catalog. The catalog is an input and remains byte-for-byte unchanged.

```sh
node scripts/publish-prices.mjs pricing/alpha.json apps/index.json /tmp/alpha-mlsna.json
node --test src/price.test.mjs
```

Review the generated revision. Deploy the same artifact as the Shell operator's root-owned `/var/sandstorm/development/mlsna.json` and as the Bazaar public asset `/assets/alpha-mlsna.json`. Restart only the Alpha frontend to pick up a new book. Compare both artifacts before making the public link visible. Changing a published scope requires a separate plan for existing customers. Keep stable IDs. The Store only displays the published offers. The authenticated Shell calculates the quote, checks the revision again at confirmation and records the receipt.

The service fee is in basis points. The Alpha setting of 1,000 means 10% for test SOL and test cards. An MLSNA payment carries no conversion fee. A checkout pauses for explicit confirmation in CyberTeller test mode. No live Stripe session is created.
