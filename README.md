# blindmirror

`blindmirror` synchronises a directory between one server and any number of
clients. It is written in Clojure (JVM, no third-party libraries) and packaged
with a Nix flake.

The server is **zero-knowledge with respect to file contents and paths**: it
only stores password-wrapped key material, one opaque encrypted manifest and
opaque encrypted file blobs. All encryption and decryption happens on clients.

## Security model

- A random 256-bit **vault key** encrypts every blob and the manifest with
  AES-256-GCM, fresh 96-bit nonces and purpose-bound associated data
  (`blindmirror:blob:v1:<blob-id>`, `blindmirror:manifest:v1:<version>`,
  `blindmirror:key-envelope:v1`).
- The vault key is wrapped with a key derived from the vault password using
  PBKDF2-HMAC-SHA256 (default 600,000 iterations, 64-byte output split into a
  32-byte wrapping key and a 32-byte API authentication key). The server stores
  only the wrapped key, KDF parameters, and `SHA-256(auth-key)` as the API
  verifier. It never receives the password or the unwrapped vault key.
- Clients authenticate the HTTP API with `X-Vault-Auth:
  base64(auth-key)`. The first `PUT /api/v1/envelope` creates the vault
  without authentication; it can only succeed once. Later writes require the
  current auth key.
- File names, directory structure, sizes in the manifest, file contents and
  metadata never appear in plaintext on the server. The manifest itself is
  encrypted before upload.
- What the server (or someone watching its storage/network) can still observe:
  ciphertext sizes, blob count/IDs, manifest versions, access timings, and the
  password verifier in `envelope.edn` (which permits offline password guessing
  at the cost of PBKDF2). Choose a strong vault password.

**Use HTTPS in production.** `X-Vault-Auth` is a bearer credential over the
wire, and plain HTTP exposes ciphertext and metadata to interception or
tampering. Run the server on loopback or a private network and put a TLS
reverse proxy (or equivalent) in front of it. The server speaks plain HTTP
only.

The server is not trusted to preserve history: each client remembers the last
manifest version it synced and refuses an older version, but a fresh client
cannot detect a server that only ever shows it a forged/rolled-back history.
Keep backups of the server `dataDir` if you need availability guarantees.

## Build and run with Nix

```sh
nix build
./result/bin/blindmirror help

# or
nix run . -- help

# development shell (JDK 21 + Clojure CLI)
nix develop
nix develop -c clojure -M:test
```

The package fetches the Clojure 1.12.8, `spec.alpha` and `core.specs.alpha`
jars with fixed hashes, AOT-compiles the namespaces, and runs the test suite as
part of the Nix build check.

If you already have the Clojure CLI, the project also has `deps.edn`:

```sh
clojure -M:run -- help
clojure -M:test
```

## Quick start

Terminal 1 — start the server:

```sh
blindmirror server --data-dir /var/lib/blindmirror --host 127.0.0.1 --port 8787
```

Terminal 2 — create the vault and sync two directories:

```sh
# Create the vault. Prefer a password file, env var, or interactive prompt.
export BLINDMIRROR_PASSWORD='a long unique vault passphrase'
blindmirror init --server http://127.0.0.1:8787

mkdir -p ~/sync-a ~/sync-b
printf 'hello\n' > ~/sync-a/hello.txt

blindmirror sync --server http://127.0.0.1:8787 --dir ~/sync-a
blindmirror sync --server http://127.0.0.1:8787 --dir ~/sync-b
cat ~/sync-b/hello.txt
```

From then on, edits on either side are merged with three-way sync. Watch mode
syncs every N seconds:

```sh
blindmirror sync --server https://vault.example.org --dir ~/sync-a --interval 30
```

Passwords can be supplied, in priority order, with an option
(`--password`), a secret file (`--password-file`, trailing newline removed),
an environment variable, or an interactive prompt. Command-line passwords can
be visible in the process list, so files, environment variables or prompts are
preferred. Relevant environment variables are `BLINDMIRROR_PASSWORD` and
`BLINDMIRROR_NEW_PASSWORD`. Set `BLINDMIRROR_DEBUG=1` for verbose errors and to
print no-change sync results in watch mode.

## CLI reference

```text
blindmirror server
    --data-dir DIR            server storage directory (required)
    [--host HOST]             bind address (default 127.0.0.1)
    [--port PORT]             TCP port (default 8787, 0 = auto)
    [--max-blob-mb N]         per-blob upload limit (default 512)
    [--max-manifest-mb N]     manifest upload limit (default 64)
    [--log-level LEVEL]       debug | info (default) | warn | error

blindmirror init
    --server URL              server base URL (required)
    Password: --password PW | --password-file FILE | BLINDMIRROR_PASSWORD | prompt
    [--kdf-iterations N]      PBKDF2 iterations (default 600000, 10000..10000000)

blindmirror sync
    --server URL              server base URL (required)
    --dir DIR                 local directory (required)
    Password: --password PW | --password-file FILE | BLINDMIRROR_PASSWORD | prompt
    [--conflict POLICY]       keep-both (default) | local | remote
    [--interval SECONDS]      keep syncing every N seconds
    [--max-attempts N]        retries for concurrent updates (default 20)

blindmirror change-password
    --server URL              server base URL (required)
    Old password: --old-password PW | --old-password-file FILE | --password |
                  BLINDMIRROR_PASSWORD | prompt
    New password: --new-password PW | --new-password-file FILE |
                  BLINDMIRROR_NEW_PASSWORD | prompt
    [--kdf-iterations N]      PBKDF2 iterations for the new envelope

blindmirror version
blindmirror help
```

`init` only works once per vault. If two clients race to initialise, one wins
and the other is told the vault is already initialised.

## Logging

The server logs at `info` by default: startup and shutdown, successful writes
and downloads, and errors. Routine no-change checks—health checks,
`/api/v1/info`, and unchanged manifest polls answered with `304`—are logged
only at `debug`. Use `--log-level warn` or `--log-level error` for quieter
operation, or `--log-level debug` to include every request.

Watch mode prints only sync runs that changed something. Set
`BLINDMIRROR_DEBUG=1` to print no-change runs as well.

## Sync behaviour

Each sync stores its base snapshot and device ID in
`<dir>/.blindmirror/state.edn`. That directory is reserved and never synced;
other hidden files are synced. Symbolic links are skipped. Paths must be
portable relative paths without `..`, `.`/`..` segments, backslashes or NUL;
file names that cannot be represented safely are rejected with an error.

Every path is compared three ways (base snapshot, local tree, remote
manifest):

- only local changed: upload a new blob or a deletion tombstone;
- only remote changed: download and materialise the change (or delete);
- both changed to the same content: converge without a conflict;
- both changed differently: resolve according to `--conflict`:
  - `keep-both` (default): remote wins the original path; local content is
    kept in a sibling copy named
    `<stem> (conflict from <device8> <UTC yyyymmdd-HHmmss>).<ext>`. Both
    clients will propagate the copy, so no data is lost.
  - `local`: local content wins the original path.
  - `remote`: remote content wins the original path.
- delete/modify conflicts: with `keep-both`, a modified local file whose
  remote path was deleted is saved as a conflict copy and the original stays
  deleted; a remote modification of a locally deleted path wins and is
  restored (no data loss). With `local`, local wins; with `remote`, remote
  wins.

Deletions are permanent tombstones in the manifest. Re-creating a path after
it was deleted on both sides is treated as a fresh local addition. Empty
parent directories created by remote paths are pruned locally when files are
deleted.

Manifest commits use optimistic concurrency: clients send `If-Match` with the
version they based their plan on and retry on `409` by re-pulling and
re-planning (up to `--max-attempts`). Materialised remote changes are recorded
in the local base before committing so retries do not lose or duplicate work.
Multiple clients syncing concurrently converge without losing uploads.

Watch mode connects and unlocks the vault once, then reuses that connection.
The local tree is still scanned and hashed every interval, but an unchanged
manifest is checked with `If-None-Match` and transfers no body. A background
long-poll also waits for commits from other clients and triggers a sync
immediately; while the server supports long-polling and the local tree is
unchanged, interval ticks do not contact the server at all. Authentication
failures (for example after a password change) stop watch mode rather than
retrying with the old credentials.

Changing the vault password re-wraps the same vault key under the new
password, so existing ciphertext remains readable. The old password stops
working immediately; update all clients, and note that a client still using
the old password will fail with an authentication error.

Server storage layout under `--data-dir`:

```text
envelope.edn       wrapped vault key, KDF parameters, auth verifier
manifest.vsm       "VSM1" + version + AES-GCM ciphertext
blobs/<id>.bin     AES-GCM encrypted file blobs
tmp/               temporary upload files
```

Back up the server directory to back up the vault; without the vault password
the data is not recoverable.

## HTTP API

All endpoints speak `application/edn` unless noted. Authenticated endpoints
expect `X-Vault-Auth: base64(auth-key)`.

- `GET /healthz` — `{:ok true}`.
- `GET /api/v1/info` — public name/version/initialised flag.
- `GET /api/v1/envelope` — public envelope, or `404` before `init`.
- `PUT /api/v1/envelope` — create (`201`, unauthenticated) or replace (`200`,
  requires auth) the validated envelope.
- `GET /api/v1/manifest` — encrypted manifest bytes, `ETag`, and
  `X-Vault-Version` header (auth); version `0` with empty body before
  initialisation. With `If-None-Match` matching the current version, returns
  `304` with no body. Adding `?wait=SECONDS` (1–30) holds such a matching
  request until the manifest changes or the timeout expires; a commit wakes it
  with `200` and the new manifest, while a timeout returns `304`. Password
  changes wake waiting requests so they re-check authentication and fail with
  `401` if their key is no longer valid.
- `PUT /api/v1/manifest` — replace with `If-Match: <version>` (auth); returns
  `409` with `{:error "version-conflict" :version n}` on mismatch.
- `GET /api/v1/blobs/<id>` — encrypted blob (auth).
- `PUT /api/v1/blobs/<id>` — upload encrypted blob (auth); idempotent for
  identical ciphertext, `409` for a different ciphertext under the same ID.

## NixOS module

The flake exposes `nixosModules.default` (alias `nixosModules.blindmirror`), an
overlay (`overlays.default`), `packages`, `apps`, `devShells` and `checks`.

```nix
{
  inputs.blindmirror.url = "github:example/blindmirror";
  outputs = { self, nixpkgs, blindmirror, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        blindmirror.nixosModules.default
      ];
    };
  };
}
```

Then enable the service:

```nix
services.blindmirror = {
  enable = true;
  # binds 127.0.0.1:8787 by default; expose it through a TLS reverse proxy
  dataDir = "/var/lib/blindmirror";
  host = "127.0.0.1";
  port = 8787;
  maxBlobMb = 512;
  maxManifestMb = 64;
  logLevel = "info";
  user = "blindmirror";
  group = "blindmirror";
  openFirewall = false;
};
```

The module creates the service account (unless you override `user`/`group`),
creates `dataDir` with mode `0700`, runs the server under systemd with
hardening options, and restarts on failure.

## Repository layout

```text
src/blindmirror/crypto.clj   key wrapping, PBKDF2, AES-GCM, blob/manifest crypto
src/blindmirror/util.clj     EDN, atomic files, path validation, CLI helpers
src/blindmirror/remote.clj   HTTP client
src/blindmirror/server.clj   HTTP server and encrypted-at-rest storage
src/blindmirror/sync.clj     three-way merge plan, materialisation, CAS retries
src/blindmirror/core.clj     CLI entry point
test/blindmirror/            crypto and end-to-end tests
nix/package.nix            Nix package derivation
nix/module.nix             NixOS module
flake.nix                  flake outputs
```
