# OCI packaging and runtime contract

Build from this repository's root on a native `linux/amd64` Docker host with
Buildx. The Dockerfile builds the locked Rust collector and writes its licence,
notices, and resolved dependency attribution into the runtime image. The
allowlist in `.dockerignore` keeps local evidence, keys, Git metadata, and build
outputs out of the build context.

```sh
docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
  --output type=oci,dest=/tmp/attestor.oci.tar \
  --file deploy/oci/Dockerfile .
sha256sum /tmp/attestor.oci.tar
```

Record the OCI manifest digest from `index.json` as well as the archive SHA-256
before handing the artifact to a deployment. The source revision, base-image
digests, and Cargo lockfile are selected inputs; package downloads during the
build mean this recipe does not promise byte-for-byte reproducibility.

## Host requirements

The image entrypoint is `/usr/local/bin/attestor-server`. The operator supplies
the listen address, writable certificate directory, quote algorithm, and
optional TLS hostname. For the current Azure SNP/vTPM/IMA profile, one explicit
argument set is:

```text
127.0.0.1:18001 /certs sha256 --tls-hostname localhost
```

The Azure SNP/vTPM/IMA profile needs read/write access to `/dev/sev-guest`
and the host's TPM device (`/dev/tpm0` and, when present, `/dev/tpmrm0`), read
access to the IMA measurement log under `/sys/kernel/security`, and a private
writable `/certs` mount. Device ownership and namespace mappings are the
operator's responsibility. The container's loopback listener is reachable
only within its network namespace; a deployment that probes it from the host
must share that namespace or provide an explicit private connection.

`HEAD /tee-report` returning 204 is a readiness probe. It does not collect or
appraise evidence. `POST /tee-report` needs a fresh caller nonce, and an
independent verifier must assess the returned report and reference values.
The collector serves HTTP; an external HTTPS frontend and the collector must
use the same certificate and key for the intended peer-binding flow. Do not
expose the HTTP listener outside the intended deployment boundary.

This directory owns the portable OCI image and runtime interface. Guest
service supervision, run identifiers, image pinning, and host-specific mounts
belong to each deployment.
