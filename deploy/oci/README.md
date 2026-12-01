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

The image does not declare an automatically published port. The sample binds
to container loopback on port 18001; Docker's `-P` and ordinary `-p` mapping
do not make that listener reachable. Use a shared network namespace or an
explicit private connection for the caller.

The Azure SNP/vTPM/IMA profile needs read/write access to the host's TPM
device (`/dev/tpm0`), read access to the IMA measurement log under
`/sys/kernel/security`, and a private writable `/certs` mount that supports
hard links within the same filesystem. Give each Attestor instance its own
private certificate mount; do not share one mount between instances.
On first start, the server stages the certificate and key under a directory
lock before publishing them.
If initialization is interrupted, the next start completes or restarts its own
staging. A partial operator-provided pair is rejected without deleting it;
a valid pair installed by the operator is preserved.
Device ownership and namespace mappings are the operator's responsibility.
The collector obtains the Azure-provided SNP/HCL report from the vTPM, so
`/dev/sev-guest` is not required for this path and may be absent.

The image cannot grant device access by itself. On the Linux CVM, use a
rootful Docker daemon, run the collector as root, and grant its required
device explicitly. The launch fails if the TPM device is absent.

On AppArmor-enabled hosts, Docker's default profile can block reads under
`/sys/kernel/security`. The example disables AppArmor for this container to
allow the IMA log read. A deployment can instead select an AppArmor profile
that permits that read; omit the option on hosts without AppArmor.

Replace `IMAGE_REFERENCE` with the digest-pinned image being deployed:

```sh
test -c /dev/tpm0
sudo test -r /dev/tpm0 && sudo test -w /dev/tpm0
sudo test -r /sys/kernel/security/ima/ascii_runtime_measurements
sudo install -d -m 0700 /var/lib/attestor/certs
docker run -d --rm --name attestor \
  --user 0:0 \
  --network host \
  --security-opt apparmor=unconfined \
  --device /dev/tpm0 \
  --mount type=bind,source=/sys/kernel/security,target=/sys/kernel/security,readonly \
  --mount type=bind,source=/var/lib/attestor/certs,target=/certs \
  IMAGE_REFERENCE 127.0.0.1:18001 /certs sha256 --tls-hostname localhost
docker inspect --format '{{.HostConfig.Privileged}} {{range .HostConfig.Devices}}{{.PathOnHost}} {{end}}' attestor
docker exec attestor sh -ec '
  test -c /dev/tpm0 && test -r /dev/tpm0 && test -w /dev/tpm0 &&
  test -r /sys/kernel/security/ima/ascii_runtime_measurements'
```

The inspect result must show `false` followed by `/dev/tpm0`, and the
container check must exit zero. Docker's `--device` grants read/write
access to that node without exposing every host device.
Those checks prove the container was given access to the device paths and IMA
log; a successful `POST /tee-report` with a fresh nonce is still required to
prove SNP and TPM collection works on that CVM. `HEAD` alone does not do so.
Deployments using another OCI runtime must supply and verify equivalent
device access and mounts; this Docker example does not configure them.

`HEAD /tee-report` returning 204 is a readiness probe. It does not collect or
appraise evidence. `POST /tee-report` needs a fresh caller nonce, and an
independent verifier must assess the returned report and reference values.
The collector serves HTTP; an external HTTPS frontend and the collector must
use the same certificate and key for the intended peer-binding flow. Do not
expose the HTTP listener outside the intended deployment boundary.

This directory owns the portable OCI image and runtime interface. Guest
service supervision, run identifiers, image pinning, and host-specific mounts
belong to each deployment.
