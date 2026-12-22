# Alpha prices

The publisher chooses an app ID and the matching signed catalog name. Edit the reviewed Alpha manifest in this directory. Use exact decimal MLSNA strings (up to three places). Set the scope to `app` or `pearl` and provide `once`, `year` or both. The first `free` new Pearls are covered and the next receives one `trial` in days. Existing Pearls retain access. For AiLagoon, use three named tiers with monthly allowances and month or year terms. Free is automatic. All prices are test values.

Run the compiler after verifying the package catalog. The catalog is an input and remains byte-for-byte unchanged.

```sh
node scripts/publish-prices.mjs pricing/alpha.json apps/index.json /tmp/alpha-mlsna.json
node --test src/price.test.mjs
```

Review the generated revision. Deploy the same artifact as the Shell operator's root-owned `/var/sandstorm/development/mlsna.json` and as the Bazaar public asset `/assets/alpha-mlsna.json`. Restart only the Alpha frontend to pick up a new book. Compare both artifacts before making the public link visible. Changing a published scope requires a separate plan for existing customers. Keep stable IDs. The Store only displays the published offers. The authenticated Shell calculates the quote, checks the revision again at confirmation and records the receipt.

The service fee is in basis points. The Alpha setting of 1,000 means 10% for test SOL and test cards. An MLSNA payment carries no conversion fee. A checkout pauses for explicit confirmation in CyberTeller test mode. No live Stripe session is created.

## Vintage resources

The optional `resources` list pairs the signed Vintage app ID and name with both `browser` and `desktop`. Each has an exact decimal `perMinute` price in test MLSNA and an integer `included` allowance of minutes per account per UTC month. The compiler converts the price to milli-MLSNA. Resource rules participate in the revision alongside the ten license and AI offers. A new revision requires the owner to approve Vintage spending again. The Shell preserves any recorded spending for that month.

App installation and Pearl creation in Vintage are free. The first active Chromium hour costs 0.350 after 10 included minutes. The first development desktop hour costs 0.605 after 5 included minutes. Account-funded minutes have no second payment fee. Keep supplier terms and commission records out of the public manifest. Publish both price book copies with an updated Shell that understands the schedule.

## Alpha storefront

The Shell supplies only a light or dark theme and an optional public app ID to the public Bazaar. The private balance stays in the Shell. The Bazaar verifies the published revision for completeness and displays prices from the same book as the Shell, including free allowances, manual terms, extra-Pearl versus whole-app coverage and card or SOL totals. The Shell requotes before payment. Missing or partial prices show a retry action.

For the isolated remote-development build, use this checkout's UI source, HTML and manifest with the reviewed Alpha deployment's installation-policy.js, development-origins.js, app-icon-map.js and signed artwork. Keep those inputs isolated from governed builds. Build with VITE_DEVELOPMENT_PROFILE=melusina-remote-development-v1. The Alpha deployment links only to its own development Shell and the matching Store package. Run the tests on both output directories with BAZAAR_UI_TEST_DIR set and compare the price book and catalog hashes before replacing the entry document. Keep the prior entry document and hashed assets available for rollback.
