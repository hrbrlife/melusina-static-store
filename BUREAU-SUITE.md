# Publishing app suites on Alpha

Use the [app guide](SUITE-BOUNDARIES.md) to choose which packages to publish. The public catalog and the Shell configuration use matching `suites` arrays. The suite itself has no executable. Approve, sign and verify each SPK separately.

## Assemble the catalog

Start with an isolated development stage containing `config.json`, `apps/index.json` and `packages/<packageId>`. Use the Alpha development frontend with its native icon map at `src/app-icon-map.js` and its app assets in `public/icons/apps`. Set `MELUSINA_CAPNP_NODE` to the Cap’n Proto binding and `MELUSINA_SANDSTORM_SOURCE` to the schema root containing `sandstorm/package.capnp`. Use the build Node runtime, native `spk`, Bash and XZ.

Run these commands from the Store checkout. The projection checks package IDs, hashes, sizes, versions, URLs and signed app icons before writing. Run the read-only checks on the assembled stage. Discard a failed stage.

```sh
set -eu
for product in bureau robofolio mipropti hrbock keesbuch ailagoon coms compliance toolbox
do
  node scripts/project-bureau-suite.mjs "$STAGE" "$DEVELOPMENT_UI" --"$product" --write
done
for product in bureau robofolio mipropti hrbock keesbuch ailagoon coms compliance toolbox
do
  node scripts/project-bureau-suite.mjs "$STAGE" "$DEVELOPMENT_UI" --"$product"
done
node scripts/project-suite-install.mjs "$DEVELOPMENT_UI" --write
node scripts/project-suite-install.mjs "$DEVELOPMENT_UI"
(cd "$DEVELOPMENT_UI" && VITE_DEVELOPMENT_PROFILE=melusina-remote-development-v1 node node_modules/vite/bin/vite.js build)
BAZAAR_UI_TEST_DIR="$DEVELOPMENT_UI/dist" node --test src/*.test.mjs
```

Publish the matching public index, Shell configuration, native artwork and frontend together. Each of the nine suites supplies a header and individual app icons. A single-app release should preserve the full suite membership.

## Suite membership

| Suite | Apps in installation order |
| --- | --- |
| AiLagoon Suite | AiRouter, Jinn |
| Coms Suite | Mermail, Teleport, BotMother |
| Compliance Suite | DueProcess, NamedCoin, Creeper, OpenSanctions |
| Toolbox Suite | Habitat, MiniGit, Vintage |

AiRouter, Mermail and DueProcess display the existing signed AiLagoon, MerMail and DueProcess Compliance Console packages. NamedCoin uses the identity app. The Configurator and templates stay independent. The Store and Shell use the same signed IDs and creation actions. Each package retains its own licence and receipt name.

## License check

Build the price book with `node scripts/publish-prices.mjs pricing/alpha.json "$STAGE/apps/index.json" "$DEVELOPMENT_UI/public/assets/alpha-mlsna.json"` before Vite. Verify the same revision in the Shell and both storefronts. Keep signed package titles in the release catalog. Use the app ID to select the public name.

MiPropti, KeesBbuch and HrBock each include two free Pearls per app. Verify that a third Pearl requires a separate €5 yearly license unless covered by Ultra. A fourth Pearl needs its own license. Alpha uses test funds.

## Installation behavior

The **Install all** button requires every member to be visible and eligible. The Shell accepts a single confirmation from the exact Bazaar tab and checks the origin, suite and ordered package IDs against its own public catalog. A direct link requires review. The governed profile uses its own approval and installation controls.

A signed-in user can install one app independently. On a partial failure the user can retry the missing members. Installation changes launchers only. Each Pearl is created explicitly and shared separately.

## Verify the first launch

Start with a blank account. Confirm that Bureau Suite offers four apps, Robofolio five, MiPropti three, KeesBbuch five, HrBock five, AiLagoon two, Coms three, Compliance four and Toolbox three. Check that selecting a single app shows its own details. Open New Pearl and verify that each member exposes its normal creation choices. Teleport uses action 1 for New Teleport Room. Action 0 is reserved. Mermail and DueProcess each offer two creation choices. Vintage offers both New Browser and New Desktop. Confirm that Robofolio contains Contacts, Cal, Secrets, RoboVous and Concept. Open RoboVous to create a booking calendar and Concept to create a notebook.
