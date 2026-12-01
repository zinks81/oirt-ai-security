# Docker execution

Build from the project directory. A base-image download may require network access during build; runtime processing needs no network. The Docker context allowlist excludes evidence, keys, reports and documentation.

```sh
docker build -t oirt-ai-security:0.4.0 .
mkdir -p runtime
python keygen.py runtime/audit.key
```

On Linux/macOS, run as your local numeric user so the output directory and private key remain accessible. Keep input directories read-only:

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -v "$PWD/examples:/input:ro" -v "$PWD/runtime:/output" oirt-ai-security:0.4.0 /input/demo.csv --key-file /output/audit.key --policy /input/policy.json -o /output/report.json

docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -v "$PWD/runtime:/output" --entrypoint python oirt-ai-security:0.4.0 /app/dashboard.py /output/report.json -o /output/index.html
```

Open `runtime/index.html` locally. No HTTP service or published port is needed. The image defaults to numeric non-root UID/GID 65532. On Windows Docker Desktop, use PowerShell absolute mount paths and configure access for that container user; the Unix `id` substitution above does not apply. If mounted file permissions are reported as broadly readable and the audit refuses the key, use native Python on Windows or provision a restricted Linux-backed volume. Do not weaken key checks to accommodate an unsuitable share.

For production, pin the approved base-image digest, scan/rebuild the image, bound CPU/memory, and use restricted input/key/output mounts. The sample tag is not an immutable supply-chain pin. Do not bake real evidence or keys into an image. Local Docker execution was unavailable during package preparation; the Linux CI job builds and exercises both commands when the workflow runs. No container validation result is claimed before that job completes.
