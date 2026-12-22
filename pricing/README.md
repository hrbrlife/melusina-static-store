# Alpha prices

The publisher chooses an app ID and the matching signed catalog name. Edit the reviewed Alpha manifest in this directory. Use exact decimal MLSNA strings (up to three places). Set the scope to `app` or `pearl` and provide `once`, `year` or both. The first `free` new Pearls are covered and the next receives one `trial` in days. Existing Pearls retain access. AiLagoon has no license charge. Before using monthly credits or paid inference, the owner must approve a spending limit for that Pearl in the Shell. Input and output prices in the hosted preview are integer millionths of a euro per million tokens, before general account discounts. The compiler rejects enabled providers until a separate reviewed connection and metering release. All prices are test values.

Run the compiler after verifying the package catalog. The catalog is an input and remains byte-for-byte unchanged.

```sh
node scripts/publish-prices.mjs pricing/alpha.json apps/index.json /tmp/alpha-mlsna.json
node --test src/price.test.mjs
```

Review the generated revision. Deploy the same artifact as the Shell operator's root-owned `/var/sandstorm/development/mlsna.json` and as the Bazaar public asset `/assets/alpha-mlsna.json`. Restart only the Alpha frontend to pick up a new book. Compare both artifacts before making the public link visible. Changing a published scope requires a separate plan for existing customers. Keep stable IDs. The Store only displays the published offers. The authenticated Shell calculates the quote, checks the revision again at confirmation and records the receipt.

The service fee is in basis points. The Alpha setting of 1,000 means 10% for test SOL and test cards. An MLSNA payment carries no conversion fee. A checkout pauses for explicit confirmation in CyberTeller test mode. No live Stripe session is created.

## Vintage resources

The optional `resources` list pairs the signed Vintage app ID and name with both `browser` and `desktop`. Each has an exact decimal `perMinute` price in test MLSNA and an integer `included` allowance of minutes per account per UTC month. The compiler converts the price to milli-MLSNA. Resource rules participate in the revision alongside licenses and account plans. A new revision requires the owner to approve Vintage spending again. The Shell preserves any recorded spending for that month.

Vintage has no separate app or Pearl license. Each new Pearl uses an account slot. The first active Chromium hour costs 0.350 after 10 included minutes. The first development desktop hour costs 0.605 after 5 included minutes. Account-funded minutes have no second payment fee. Keep supplier terms and commission records out of the public manifest. Publish both price book copies with an updated Shell that understands the schedule.

## Alpha storefront

The Shell supplies only a light or dark theme and an optional public app ID to the public Bazaar. The private balance stays in the Shell. The Bazaar verifies the published revision for completeness and displays prices from the same book as the Shell, including free allowances, manual terms, extra-Pearl versus whole-app coverage and card or SOL totals. The Shell requotes before payment. Missing or partial prices show a retry action.

For the isolated remote-development build, use this checkout's UI source, HTML and manifest with the reviewed Alpha deployment's installation-policy.js, development-origins.js, app-icon-map.js and signed artwork. Keep those inputs isolated from governed builds. Build with VITE_DEVELOPMENT_PROFILE=melusina-remote-development-v1. The Alpha deployment links only to its own development Shell and the matching Store package. Run the tests on both output directories with BAZAAR_UI_TEST_DIR set and compare the price book and catalog hashes before replacing the entry document. Keep the prior entry document and hashed assets available for rollback.

## Account plans and storage

The account section sets included active Pearl slots, decimal megabytes, and monthly and annual prices. Account prices and packs use integer milli-MLSNA. One test MLSNA represents €1 on Alpha. Discounts are in basis points. The Shell validates the same fields as the compiler and Bazaar. Pro and Ultra have unlimited slots. Use runtimeBps for hourly sessions, extra storage and the future CPU tariff. Only discountBps applies to AI inference. aiCredits is the monthly shared allowance in AI credits. Each credit covers one milli-MLSNA of synthetic inference cost. It is not a transferable balance. cpuHour is a preview per CPU hour in milli-MLSNA. It does not activate a CPU debit. Ultra includes all catalog licenses during its paid term. Third-party provider invoices are outside this offer.

Additional capacity comes in one-month packs. Owners can add more than one, with a separate confirmation for each. The storage discount also applies to the storage pack. Vintage saves and retained Pearl data count toward one shared account quota. Publishing a second per-Pearl disk tariff with an account plan is rejected. No overage charge or renewal is automatic. Plan changes invalidate Vintage spending approval when the session rate changes.

The account schedule is an Alpha candidate. Publishing the JSON alone cannot activate checkout. Test a matching Shell, checkout worker and Store together and obtain release approval before changing the active price book.

## Standalone comparison and calculator

With Store dependencies installed, build the same comparison used in the Bazaar with the compiled account tariff and Shell artwork.

```sh
scripts/build-pricing-preview.sh /tmp/alpha-mlsna.json ../shell /tmp/pearl-bay-pricing.html
```

Open the file directly in a browser. The estimate runs offline and does not create an order. Pro and Ultra allow custom handles. The Shell checks the active account plan again when saving a new handle.
