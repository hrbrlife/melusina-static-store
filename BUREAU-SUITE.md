# Bureau Suite on Alpha

Bureau Suite groups Doc, Sheets, Diagram and Paint for browsing. Its header uses the original desk artwork from the Shell. Each member keeps its own app ID, signed package, installation policy, release approval, saved Pearls and action at index zero. There is no suite executable. Robofolio groups Contacts, Cal and Secrets separately.

A top-level `suites` array in the public app index and the Shell development configuration advertises the same four members. The browser checks the member IDs against the release family in `src/bureau-suite.mjs`. Missing, ambiguous or incomplete membership leaves the normal app list intact. The UI groups the visible matches only. One matching editor keeps its regular card.

## Prepare a development build

Start with a disposable copy of the development catalog and frontend. Select and verify each release through the normal development process first. Keep the existing installation policy and profile. The projection requires the following inputs.

- The stage contains `config.json`, `apps/index.json` and the selected SPKs at `packages/<packageId>`.
- The development frontend includes the suite UI and a generated native package icon map at `src/app-icon-map.js`. Its public assets belong under `public/icons/apps`.
- Use the build Node runtime, native `spk`, Bash and XZ. Set `MELUSINA_CAPNP_NODE` to the matching Cap’n Proto binding and `MELUSINA_SANDSTORM_SOURCE` to the schema root containing `sandstorm/package.capnp`, as for `scripts/audit-spk-icon.cjs`.

```sh
node scripts/project-bureau-suite.mjs "$STAGE" "$DEVELOPMENT_UI" --write
node scripts/project-bureau-suite.mjs "$STAGE" "$DEVELOPMENT_UI"
```

The first command validates package identities, hashes, sizes, versions and install URLs before writing membership and the four 256 px app grid icons. It extracts the images from the signed manifests. The second command checks the resulting files without changing them. Discard the staging copy on failure. Build the development frontend with its existing remote development profile and run the usual deployment checks. The governed icon lock and release approvals have their own process.

## Check the result

- Search for Bureau Suite at desktop and phone widths. Expect one suite, four different images and independent details and install controls. Check the package ID and URL for every install.
- Search for Bureau Doc alone and check its ordinary card. Search for Bureau and check that any legacy matches stay outside the Bureau group.
- In the Shell, check the installed apps and desktop launcher, then reopen existing Pearls. Confirm a fresh Paint Pearl shows the size picker and a saved canvas reopens at its original dimensions.
- To disable grouping, omit the Bureau entry from both catalogs. This leaves installed applications and their data intact.

## Robofolio

Robofolio Contacts, Robofolio Cal and Robofolio Secrets keep their original app IDs and separate storage, permissions, installation and update flows. The original source repositories, release slugs and device paths remain stable. Search still accepts Bureau Contacts, Bureau Calendar, GoldKey and GoldenKey. Personal Pearl titles stay as their owners wrote them.

Run the same projection once per suite. Add the Robofolio flag to validate the three signed titles, existing app IDs and individual package icons. Each run preserves the other group's membership.

```sh
node scripts/project-bureau-suite.mjs "$STAGE" "$DEVELOPMENT_UI" --robofolio --write
node scripts/project-bureau-suite.mjs "$STAGE" "$DEVELOPMENT_UI" --robofolio
```

Search for Robofolio on desktop and phone. Confirm that each card opens its own details and Install URL. Check that the old names find the corresponding app and a single result remains a regular card. In the Shell, verify that two or more installed members share a heading in Apps and the desktop launcher.
