# Customer root module example

A standalone Terraform root that installs the data plane into your cluster. Copy
this directory; nothing else from this repository is needed. Terraform installs
the updater, and the updater installs the platform from a signed release.

## Set the module source

`main.tf` has two modules, `crds` and `data_plane`. Point both at the module
archive of the release you start with, in place of their `source` and `version`:

```hcl
module "crds" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz//modules/crds?checksum=sha256:<digest>"
}

module "data_plane" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz?checksum=sha256:<digest>"

  # ... keep the inputs that are there ...
}
```

The module's
[README](../../modules/data-plane/README.md#verifying-the-module-archive) says
how to get the digest and check the archive's signature.

## Use

```bash
cp terraform.tfvars.example terraform.tfvars
# fill in terraform.tfvars

# the root of trust every release is verified against: compare its SHA-256 with
# the one published for the feed
curl -fsSL -o root.json "<updater_feed_url>/metadata/1.root.json"
shasum -a 256 root.json

# download allodium-<workspace>.auto.tfvars from the accounts portal and drop it
# into this directory unchanged

terraform init
terraform apply -target=module.crds   # once per cluster
terraform apply
```

The CRDs go first because Terraform can't plan the data plane before they exist.
The second apply ends when the updater has installed `release_version`, which
can take up to 25 minutes, or fails with the updater's reason. The module's
README says what to do then, under "What the apply waits for".

`tls.secret_name` names a Secret that you create, in the compute namespace and
in the issuer namespace. Create both namespaces together with the CRDs, so that
you can put it there before the second apply:

```bash
terraform apply -target=module.crds \
  -target=module.data_plane.kubernetes_namespace.pl_compute \
  -target=module.data_plane.kubernetes_namespace.pl_issuer
```

Two tfvars files are auto-loaded together: `terraform.tfvars` (the settings you
supply: the release and its feed, S3, Postgres, domains) and
`allodium-<workspace>.auto.tfvars` (the workspace's identity, including
`jwt_audience`, downloaded from the accounts portal).

## Upgrades

`update_policy` decides which newer releases the updater installs by itself. The
default, `patch-auto`, installs a patch three days after it first saw it and
waits for your approval for everything else. The versions in `main.tf` are the
module's, not the platform's: raise them to get a newer updater. The module's
README explains both, under "The updater".

## Cluster CRDs

`main.tf` also applies the cluster's CRDs with the module's `modules/crds`
submodule, and the data-plane module depends on it, so a newer module version
applies the new CRD schemas before anything that needs them. The CRDs are shared
by every tenant on the cluster: this layout fits one tenant per cluster. If you
run several tenants on one cluster, move `module "crds"` into a separate,
cluster-level root and apply it before any tenant's. If something else installed
the CRDs, import them first; see the module's `modules/crds/README.md`.

## Images

A release names every image by digest, so you never set an image. Allodium's
images are in public GHCR packages, and pulling them needs no credentials. To
pull them from a registry of your own, add `updater_image_registry`,
`updater_image` and `image_registry_credentials` to the `data_plane` module in
`main.tf`: see "Using a private mirror" in the module's README.
