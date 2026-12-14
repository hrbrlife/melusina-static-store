# Store desired-generation first-install contract

This bundle is the deterministic **first-install** input for a store instance
that serves the frozen `melusina-desired-generation-v1` protocol. It is not the
legacy `1.0.5 -> 1.0.6` in-place updater and must never be routed through that
version-pinned adapter.

## Build

From a clean, pushed source commit:

```sh
./scripts/build-store-generation-release.sh \
  --version 1.0.7 \
  --out-dir /absolute/output/store-generation-1.0.7
```

The builder checks that `HEAD` is contained by a refreshed remote ref, performs
two detached `-mod=vendor` builds with the same `SOURCE_DATE_EPOCH`, and refuses
unless both ELFs and both archives are byte-identical. The archive contains no
tenant key, shard, certificate, RPC credential, mutable catalog, or chain
receipt.

### Bootstrap release-set component

The first-install archive is a bootstrap input. The generation endpoint
returns `503` until the Store has an active authority and a signed
`DesiredGeneration`. A release set stages the first-install component separately:

```sh
./scripts/build-store-bootstrap-component.sh \
  --version 1.0.7 \
  --out-dir /absolute/output/store-bootstrap-1.0.7
```

It delegates the deterministic two-build proof above, then unwraps the
resulting `.tar.xz` into one canonical `store-bootstrap.tar.gz`. The component
contains the bootstrap files and an internal
`STORE_BOOTSTRAP_PROVENANCE.json` binding the Store source identity, version,
generation-archive digest, builder provenance digest, and every regular member
digest. It never accepts a nested archive as sufficient evidence: the release
assembler must inspect each inner member before it can sign a manifest.

The bootstrap flavor carries the input template for `estate-store-config-render`.
The normal installer derives the actual input from the enrolled estate profile
and authorized host facts. The bootstrap builder checks that the packaged
executable provides that renderer before it emits a component. The release-set
scan checks the uncompressed members for retiring estate values.

The same build carries `bin/evidence-pack-custody` for the installer-managed
private socket. The installer binds its executable and public roster digests
through the signed runtime contract. The rollout supplies the roster.
Pending enrollment serves refusal until the roster is commissioned.

The archive includes `bin/boot-identity-prep` beside the store ELF. The
deployer uses this exact, checksummed tool during its staged prepare phase to
derive the `register_sidecar_identity` input from the archived store ELF, the
fresh TLS certificate, and the root-owned shard set. It must never hand-compose
those identity fields or build the preparer on the target.

It also includes the separately running `bin/melusina-update-controller`, its
root-owned config/registry templates, and the controller service/timer units.
The controller is built twice with the same source revision as the Store, but
it is **not** silently installed or updated by a Store generation: its first
installation still requires an authorized, Active `InstallerReleaseEntry`
bootstrap ceremony. This bundle makes that ceremony reproducible for new
tenants while preserving the controller's independent trust boundary.

## Deployer-owned inputs

The deployer, not the remote generation document, owns all host actions and
paths. Before enabling the unit it must install or create:

1. The verified archive at an immutable path such as
   `/opt/melusina-store/releases/<version>-<archive-sha256>/`, then atomically
   point `/opt/melusina-store/current` at it.
2. `/etc/melusina/store/store.config.json`, rendered from the bundled template,
   mode `0600`, root-owned. `store_id` is the destination pinned by consumers.
   `public_base_url` is the exact public origin used in every signed bundle URL.
   Its `release_squads_authority` tuple is already pinned in the bundle from
   the governed Bazaar catalog and must be copied unchanged: every app release
   uses that one authority while retaining its own SPK signing key.
3. The three root-owned mode-`0600` attest shards. They derive the operator
   signer; a private operator key is never packaged. The derived signer and
   running ELF hash must match an Active `SidecarIdentityEntry` before startup.
4. TLS files, including the certificate whose DER hash is pinned by the active
   sidecar identity.
5. Four disjoint roots named in the config. The private and migration roots
   are root-owned and mode `0700`. On a virgin target `genesis-bootstrap`
   creates the root-owned mode-`0600` `writer.lock` only after verifying the
   operator and the empty first-install snapshot. A retry uses that same
   lock. Startup and later operations require the existing lock.
6. An independent root-owned writable `catalog_repo_root` and a
   genesis-compatible `dist-publish` snapshot before startup. The workspace is
   not the immutable Store source checkout and may be empty on a virgin target:
   the first governed app promotion supplies its declared
   `developer/repo/slug` slot and atomically creates it. The installer runs
   `genesis-dist-init -config /etc/melusina/store/store.config.json` with the
   archived executable to create the namespaces and the canonical empty
   `apps/index.json`. Check the returned `indexSha256` against the initial
   HTTPS readback. The command refuses an existing directory with
   `genesis-dist-target-exists`. Virgin genesis refuses changed, extra or
   missing snapshot members with `genesis-dist-skeleton-mismatch`. The
   governed sidecar ELF serves the versioned runtime-contract schema.
7. A root-owned component-registry entry for `melusina-store-sidecar`. Its
   `runtimeEnvFile` must be exactly
   `/var/lib/melusina-store/runtime/melusina-store-sidecar.env`, matching the
   bundled unit's `EnvironmentFile=-` directive. The controller alone writes
   this marker before a governed component restart and restores it from the
   WAL before rollback; the deployer must never hand-compose a release tuple.
8. The root-owned controller binary at
   `/usr/local/lib/melusina/melusina-update-controller`, plus strict rendered
   `config.json` and `component-registry.json` under
   `/etc/melusina/update-controller/`. The controller starts with
   `autoApply: false`; its active `InstallerReleaseEntry` is verified before
   the bootstrap ceremony enables the bundled timer.
9. The bundled Store and controller systemd units, byte-for-byte, at
   `/etc/systemd/system/melusina-store-sidecar.service`,
   `/etc/systemd/system/melusina-store-listing-signer.service`,
   `/etc/systemd/system/melusina-update-controller.service`, and
   `/etc/systemd/system/melusina-update-controller.timer`.
   The listing-signer unit is installed but enabled **only** when the rendered
   config sets `listing_signer_socket`. It owns that mode-0600 socket and has
   only the Store's configured operator derivation and staged-release read
   inputs. The Store is deliberately not made `Requires=`-dependent on this
   unit: a signer outage must hold a new publication without taking the
   currently served catalog offline. When Store Link control mTLS and
   `store_authority` are configured, `LoadConfig` already refuses startup
   without this socket path; enable and prove the signer before the first
   Pearl-control pilot.

The current deployer phase that builds during deployment, omits
`public_base_url`/private roots, starts an empty store, copies the catalog, and
then manually restarts is not this contract. It must consume this prebuilt
archive and prepare all state before its single enable/start action.

## Start and acceptance

First install has two deliberately separate acceptance gates. The deployer must
not manufacture a signed generation or runtime marker merely to make the
second gate look green.

### 1. Pre-generation Store activation

Immediately after the explicit `genesis-bootstrap` and the one unit
enable/start, the deployer proves all of the following through the service
listener:

- `GET /healthz` is `200` and binds the configured `store_id` and domain;
- `GET /apps/index.json` is `200` and is the exact empty canonical index;
- `GET /schemas/melusina-app-runtime-contract-v1.schema.json` is `200` from
  the release-bound sidecar ELF, not the mutable snapshot;
- `GET /update/generation.json` is the expected fail-closed `503` with the
  generation check diagnostic, because no signed DesiredGeneration exists yet;
- `GET /release-info` is the expected fail-closed `503`, because the controller
  has not written a runtime tuple yet.

This proves a virgin Store is correctly staged and serving its governed empty
surface. It is not a launch-ready Store runtime and must never be reported as
one.

### 2. Governed signed-generation and runtime proof

Only after an authorized `POST /publish/generation` has atomically persisted
the first signed DesiredGeneration may the following stronger gate pass:

- `GET /update/generation.json` is `200`, strict JSON, and verifies under the
  locally pinned operator public key and exact `store_id`;
- after a signed `melusina-store-sidecar` component apply, `GET /release-info`
  is `200` and its controller-written component ID, generation ID, version,
  and artifact hash exactly match the applied release;
- every component `bundleUrl` has the same origin as `public_base_url`;
- every referenced artifact returns `200` through the store release gate and
  hashes to the signed `sha256` with the signed byte count.

The controller WAL alone writes and restores the runtime marker. A first boot
with no marker must fail closed at `/release-info`; neither the deployer nor a
manual restart may substitute one.

### Estate catalog selections

For an installer-enrolled Shell using v2 catalog pointers, include the
`catalog_selection` block in this estate's Store configuration. Use the same
install ID and ML-DSA-65 public decision key as the installer-signed verifier
profile. The Store's HTTPS public origin must use its on-chain Store domain.

```json
{
  "catalog_selection": {
    "install_id": "REPLACE_WITH_COMMISSIONED_INSTALL_ID",
    "store_decision_key": "ml-dsa-65:REPLACE_WITH_COMMISSIONED_PUBLIC_KEY"
  }
}
```

During first-install identity preparation, the installer runs the archived
sidecar's `store-decision-key-create` command with `-store-id` and
`-decision-key-path /etc/melusina/store/decision/decision.seed`. The seed
directory is owned by the commissioning process and has mode `0700`. The
command creates a mode-`0600` seed once and returns the public key and its
fingerprint. The matching `store-decision-key-report` command reads that
identity back for an interrupted installation or a reconstructed seed.

Deliver the seed for that enrolled key as the `store-catalog-selection-seed`
service credential. The Store accepts the canonical seed file created by
the installer and existing 32-byte raw credentials. The credential is a
private regular file owned by the service user and supplied separately from
the configuration, component archive and catalog. Startup rejects an absent
credential, a different public identity, or a Store without the chain reader,
operator identity and immutable catalog configuration.

`GET /apps/pointers/<appId>.json` then returns an estate-scoped v2 proof over the
exact index served through the active listing gate. The Store verifies the
internal operator pointer and selected release before signing. An exact delist
removes the pointer for that app, and the surviving pointers bind the filtered
index. The separately signed app-author package policy remains an input to
the Shell's native package verification.

After the first governed app publication, verify the pointer and exact index
with the enrolled Shell, confirm a foreign install ID and changed catalog
bytes are refused, and repeat after an approved upgrade and delist. Check a
native package download and installed launch under the current package policy.

## Rollback

Before changing `current`, the deployer records the prior symlink target,
config hash, catalog generation, and unit hash in its transaction WAL. If any
start or acceptance check fails, it stops the candidate, restores that complete
coherent tuple, starts the prior unit once, and re-runs the same checks. A
first-ever install has no prior tuple: failure leaves the unit disabled and the
candidate release retained for diagnosis, never reported as installed.

No manual `cp`, ad-hoc `systemctl restart`, or direct generation-file edit is a
valid deployment or rollback.
