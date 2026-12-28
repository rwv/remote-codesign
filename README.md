# remote-codesign

Sign Windows EXE, DLL, MSI and CAB files from GitHub Actions or an existing SSH account. The runner computes the Authenticode digest, requests a signature over a hybrid age channel, obtains an RFC 3161 timestamp and embeds the result locally. The signing service builds the format-specific Authenticode structure. It never receives the input file.

**Experimental.** Use a test environment first. Verify the finished artifacts on Windows with the intended trust policy. The Windows client requires SignTool from the Windows SDK. A successful signature does not establish the provenance of an artifact.

## GitHub Action

Pin this repository to a reviewed full commit SHA. A job with OIDC access must run only trusted code. Restrict the environment, release tags and workflow writers. The sample assumes a previous step downloaded the artifact from the same run. Each pattern must match at least one file.

```yaml
jobs:
  sign:
    runs-on: windows-2022
    environment: signing
    permissions:
      contents: read
      id-token: write
    steps:
      # Download the unsigned application here.
      - uses: rwv/remote-codesign@<reviewed-commit-sha>
        with:
          profile: ${{ vars.WINDOWS_SIGNING_PROFILE }}
          files: |
            dist/**/*.exe
            dist/**/*.dll
```

The composite Action builds a single Go CLI from its pinned checkout. Supply a public JSON profile through a protected environment variable. Protect the integrity of this profile, especially the age recipient, timestamp service and signer pin.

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

Both routes must reach the same signer and state directory. The default `route: auto` retries selected transport and gateway failures with identical ciphertext. Set `route` to a configured name to select one endpoint. Authorization failures stop the job. For a second PE signature, set `append: true` and provide `primary_spki_sha256` for the existing timestamped signer. Default mode refuses already signed files.

## electron-builder

Use `mode: setup` in place of `files` before running a trusted packager. It exports `REMOTE_CODESIGN_EXE` and `REMOTE_CODESIGN_HOOK` for the rest of the job. In the JavaScript build configuration, use the following options.

```js
win: {
  signExts: ['.dll'],
  signtoolOptions: {
    signingHashAlgorithms: ['sha256'],
    sign: process.env.REMOTE_CODESIGN_HOOK
  }
}
```

The hook calls the same CLI for each file supplied by electron-builder. To reserve the final installer for a separate signing job, set `CODESIGN_DEFER_INSTALLER` to its exact path. To preserve reviewed vendor files on Windows, set `CODESIGN_PRESERVE_SHA256` to whitespace-separated whole-file SHA-256 hashes. The hook runs `codesign --verify` (Windows SDK SignTool) before allowing a pinned file through. This checks Windows trust and timestamps without requesting another signature. Verify the installed file inventory separately. The hook cannot cover files the packager never passes to it.

## Server and CLI

Build the hardware service on Linux with Go 1.26.2 or later, CGO, PC/SC headers and pkg-config. The PIV build expects a previously enrolled YubiKey in slot 9a. It has no provisioning or PIN-changing operations.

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

- Each file uses a fresh request ID and reply recipient. GitHub OIDC binds the exact manifest bytes to the audience. The server checks issuer, lifetime, RSA signing key, repository and owner IDs, workflow ref, hosted runner, environment, event and tag or branch. Direct workflows only. Cached GitHub public keys expire within one hour. No bearer tokens are saved.
- Hybrid age protects the request and response. Intermediaries can still observe metadata. The service cannot inspect file contents. Anyone able to execute code in an authorized job can request signatures within its policy.
- Use a single daemon and durable local storage. Encrypted results are retained for transport retries. A pending request with no result requires operator review. A signing failure suspends new operations until operator intervention. Check device status before restarting.
- The signing host, its administrators and the local socket are trusted. The `lab` build generates disposable software keys, only listens on loopback and cannot use hardware. The default build without tags cannot sign.
- Windows verifies all output signatures and timestamps with SignTool. Other platforms perform structural and cryptographic checks only. Validate Windows trust separately before publishing.

MIT licensed. See [LICENSE](LICENSE).
