# remote-codesign

Sign Windows EXE, DLL, MSI and CAB files from GitHub Actions or an existing SSH account. The runner computes the Authenticode digest, requests a signature over a hybrid age channel, obtains an RFC 3161 timestamp and embeds the result locally. The signing service builds the format-specific Authenticode structure. It never receives the input file.

Use a test environment first. Verify the finished artifacts on Windows with the intended trust policy. The Windows client requires SignTool from the Windows SDK. A successful signature does not establish the provenance of an artifact.

## GitHub Action

The same Action runs on GitHub-hosted Windows, Linux and macOS runners, on x64 and ARM64. It downloads the matching client once per job, checks the SHA-256 in [clients.json](clients.json) before each invocation and exports absolute `binary` and `hook` outputs. There is no Go installation step. Only Windows inputs are supported.

Use `@v1` for compatible releases, `@v1.0` for patch updates or `@v1.0.0` for the immutable release. For a production signing job, pin the full reviewed commit SHA. Only run trusted code in a job with OIDC access. Restrict the GitHub environment, release tags and workflow writers.

### Sign existing files

After building or downloading **unsigned** files, use the following step in a job with a protected environment. Set one environment variable in GitHub Settings → Environments → signing → Environment variables, named `WINDOWS_SIGNING_PROFILE`, containing the [public profile](#signing-profile). No long-lived signing secret is needed on the runner.

```yaml
jobs:
  sign:
    runs-on: ubuntu-24.04
    environment: signing
    permissions:
      contents: read
      id-token: write
    steps:
      # Build or download trusted unsigned artifacts here.
      - uses: rwv/remote-codesign@v1
        with:
          profile: ${{ vars.WINDOWS_SIGNING_PROFILE }}
          files: |
            dist/**/*.exe
            dist/**/*.dll
            dist/**/*.msi
```

Each line accepts a path or glob. Every pattern must match. Remove unneeded lines or use a single `dist/**/*.{exe,dll,msi,cab}` to require at least one match across the set. Files are replaced in place after each successful signature. A later failure leaves earlier outputs signed. Start a retry from the unsigned artifacts.

If several steps share the same profile, set `env: { CODESIGN_PROFILE: "${{ vars.WINDOWS_SIGNING_PROFILE }}" }` on the job and omit `profile`. An explicit input takes precedence. Choose a route with `route: backup` or leave it on `auto`. To append a second signature to an existing, timestamped, pinned PE primary, set `append: true` and select **only** that installer. The default mode refuses existing signatures.

### Verify on Windows

Bring the signed files to a Windows runner with the Windows SDK. This step uses SignTool with `/pa /all /tw` to check all signatures, including nested signatures and timestamps. It needs no profile or OIDC permission.

```yaml
- uses: rwv/remote-codesign@v1
  with:
    mode: verify
    files: |
      dist/**/*.exe
      dist/**/*.dll
      dist/**/*.msi
```

### Sign during electron-builder packaging

Use the hook to sign the app, libraries and uninstaller **before** they are packed. A post-build glob only reaches files that still exist outside the installer. Avoid running both signing paths on the same files.

```yaml
- uses: rwv/remote-codesign@v1
  with:
    mode: setup
    profile: ${{ vars.WINDOWS_SIGNING_PROFILE }}
- run: npx --no-install electron-builder --win --publish never
```

The setup step exports `REMOTE_CODESIGN_EXE` and `REMOTE_CODESIGN_HOOK` for the remaining steps. For a CLI-only installation, use `mode: setup` without a profile and pass `--profile` when signing. In the JavaScript build configuration, use the following options.

```js
win: {
  signExts: ['.dll'],
  signtoolOptions: {
    signingHashAlgorithms: ['sha256'],
    sign: process.env.REMOTE_CODESIGN_HOOK
  }
}
```

The hook invokes the same CLI for each file supplied by electron-builder. To reserve the final installer for a separate signing job, set `CODESIGN_DEFER_INSTALLER` to its exact path. To preserve reviewed vendor files, set `CODESIGN_PRESERVE_SHA256` to whitespace-separated whole-file SHA-256 hashes from a trusted source. On Windows the hook also checks trust with SignTool. Other hosts check the PE signature and timestamp without evaluating Windows trust. Verify the installed files separately, including any files the packager never passes to the hook.

### Signing profile

Supply the following JSON in a protected environment variable. Protect the integrity of the recipient, timestamp service and signer pin. Both routes must reach the same signer and state directory. The default `route: auto` retries selected transport and gateway failures with identical ciphertext. Authorization failures stop the job.

```json
{
  "service_id": "example",
  "routes": [
    {"name":"primary","url":"https://sign.example.org/v1/sign"},
    {"name":"backup","url":"https://backup.example.org/v1/sign"}
  ],
  "age_recipient": "<complete age1pq1 recipient>",
  "signer_spki_sha256": "<lowercase hex digest of the signing certificate SPKI>",
  "timestamp_url": "http://timestamp.digicert.com"
}
```

## Standalone CLI

Download the matching `remote-codesign-<os>-<arch>` client from [Releases](https://github.com/rwv/remote-codesign/releases) and check its provenance. Windows downloads have an `.exe` suffix. Use `darwin` on macOS and leave Apple's `/usr/bin/codesign` untouched. The following example uses Linux ARM64 and an existing SSH alias.

```sh
gh release download v1.0.0 -R rwv/remote-codesign -p remote-codesign-linux-arm64
gh release verify-asset v1.0.0 remote-codesign-linux-arm64 -R rwv/remote-codesign
gh attestation verify remote-codesign-linux-arm64 --repo rwv/remote-codesign --signer-workflow rwv/remote-codesign/.github/workflows/release.yml
chmod +x remote-codesign-linux-arm64
./remote-codesign-linux-arm64 --profile profile.json --ssh signing-host ./program.exe
```

The clients include GitHub release and build attestations. They do not carry a trusted Windows publisher signature or Apple notarization.

## Server and source builds

Build the hardware service on Linux with the Go version in [.go-version](.go-version), CGO, PC/SC headers and pkg-config. The PIV build expects a previously enrolled YubiKey in slot 9a. It has no provisioning or PIN-changing operations.

```sh
go build -o bin/codesign ./cmd/codesign
go build -tags piv -o bin/codesignd ./cmd/codesignd
go test ./...
```

Place an age hybrid identity and the PIV PIN in files named `age-identity` and `piv-pin` under `CREDENTIALS_DIRECTORY`. Prefer TPM-backed systemd credentials. The identity can be generated with `codesignd -new-identity` into a protected pipe. Its stdout is secret and its stderr contains the public recipient. Never log stdout. Configure a private directory for persistent state and use [the example policy](examples/config.toml).

Start `codesignd -config /etc/remote-codesign/config.toml` behind a TLS proxy. Expose only POST /v1/sign. Limit request size and rate at ingress. Protect the admin socket in a private runtime directory. For manual signing, install the CLI on both hosts and use an SSH alias whose remote account may access the socket.

```sh
codesign --profile profile.json --ssh signing-host ./program.exe
```

## Security boundaries

- Each file uses a fresh request ID and reply recipient. GitHub OIDC binds the exact manifest bytes to the audience. The server checks issuer, lifetime, RSA signing key, repository and owner IDs, workflow ref, hosted runner, environment, event and tag or branch. Direct workflows only. Token start times allow up to 15 seconds of clock skew. Expiration is strict. Cached GitHub public keys expire within one hour. No bearer tokens are saved.
- Hybrid age protects the request and response. Intermediaries can still observe metadata. The service cannot inspect file contents. Anyone able to execute code in an authorized job can request signatures within its policy.
- Use a single daemon and durable local storage. Encrypted results are retained for transport retries. A pending request with no result requires operator review. A signing failure suspends new operations until operator intervention. Check device status before restarting.
- The signing host, its administrators and the local socket are trusted. The `lab` build generates disposable software keys, only listens on loopback and cannot use hardware. The default build without tags cannot sign.
- Windows verifies all output signatures and timestamps with SignTool. Other platforms perform structural and cryptographic checks only. Validate Windows trust separately before publishing.

## Releases

Prepare the client lock from a clean tree with `python3 scripts/build.py --update-lock vX.Y.Z`. Review and commit the changed lock. Dispatch the Release workflow from main with the matching version. By default it runs the native and Windows compatibility tests without publishing. When publishing is enabled, CI attests the tested artifacts, compares every draft asset digest to the approved files, publishes the immutable version and verifies its attestation before advancing the major and minor Git tags. Do not create GitHub releases for these moving tags.

MIT licensed. See [LICENSE](LICENSE).
