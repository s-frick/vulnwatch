# vulnwatch

NixOS module that periodically scans

- the closure of the running system (`/run/current-system`),
- the images of running docker/podman containers,
- the images of running k3s/containerd containers

with [grype](https://github.com/anchore/grype) and sends a notification
(ntfy or webhook) for every finding that was not there on the previous run.

## Usage

```nix
{
  inputs.vulnwatch.url = "github:<owner>/vulnwatch";
  inputs.vulnwatch.inputs.nixpkgs.follows = "nixpkgs";

  # in nixosSystem { modules = [ ... ]; }
  #   vulnwatch.nixosModules.default
}
```

```nix
{
  services.vulnwatch = {
    enable = true;
    # File containing e.g. https://ntfy.sh/<some-unguessable-topic>
    notify.urlFile = config.sops.secrets.vulnwatch-url.path;
  };
}
```

Run once by hand: `systemctl start vulnwatch`, output: `journalctl -u vulnwatch`.
The first run reports everything it finds, later runs only what is new.

## Scanning a flake instead of a host

```sh
nix run github:<owner>/vulnwatch -- scan-flake <flake-ref>...
```

For every `nixosConfiguration` of the given flakes this builds the system
closure, writes an SBOM with [sbomnix](https://github.com/tiiuae/sbomnix) and
scans it, then scans the images of `virtualisation.oci-containers` straight
from their registry. No access to the hosts is needed, and because the
derivations are available the SBOM has real package names and versions
instead of the guesses the host scan has to make.

It is configured with the same environment variables as the service:

| Variable | |
|---|---|
| `STATE_DIRECTORY` | already reported findings, default `$XDG_STATE_HOME/vulnwatch`. Must survive between runs; use one directory per set of flakes |
| `VW_NAME` | name in the notification title, default: hostname |
| `VW_NOTIFY_URL_FILE`, `VW_NOTIFY_USER_FILE`, `VW_NOTIFY_JSON_FIELD` | as `notify.*` below; without a URL findings are printed |
| `VW_SEVERITIES`, `VW_IGNORE` | JSON arrays, e.g. `'["Critical","High"]'` |

Run it on a schedule from CI, in the repository that holds the flake or in
one job for several repositories. Forgejo/GitHub Actions, runner with nix:

```yaml
on:
  schedule:
    - cron: "17 * * * *"
jobs:
  vulnwatch:
    runs-on: nix
    steps:
      - run: |
          umask 077; echo "$NTFY_URL" > "$RUNNER_TEMP/url"
          VW_NOTIFY_URL_FILE="$RUNNER_TEMP/url" VW_NAME="$GITHUB_REPOSITORY" \
            nix run github:<owner>/vulnwatch -- scan-flake \
              "git+$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
        env:
          NTFY_URL: ${{ secrets.NTFY_URL }}
```

On runners that start from a clean home directory, cache or otherwise keep
`STATE_DIRECTORY`, or every run reports everything again.

Evaluating and building a flake runs its code. Only point this at flakes you
trust, or run it on an isolated runner.

The flake scan sees what the repository describes, the host scan what is
actually running (undeployed changes, containers started by hand, tags that
moved since the image was pulled). They complement each other; with the flake
scan in place the host can run with `system = false`.

## Options (`services.vulnwatch.*`)

| Option | Default | |
|---|---|---|
| `onCalendar` | `"hourly"` | systemd calendar expression |
| `severities` | `[ "Critical" ]` | grype severities to report; known exploited (CISA KEV) findings are always reported |
| `ignore` | `[ ]` | vulnerability ids that are never reported |
| `notify.urlFile` | `null` | file with the URL to POST to; `null` = journal only |
| `notify.userFile` | `null` | file with `user:password` for HTTP basic auth (ntfy with access control); no URL-encoding needed |
| `notify.jsonField` | `null` | `null` = plain text with ntfy headers; `"text"` (Slack, Mattermost, Matrix hookshot) or `"content"` (Discord) = JSON body |
| `system` | `true` | scan `/run/current-system` |
| `dockerSockets` | rootful docker/podman socket if enabled | Docker-API sockets; add rootless podman sockets here, e.g. `/run/user/1000/podman/podman.sock` |
| `containerdSockets` | k3s socket if `services.k3s.enable` | containerd (CRI) sockets |

State is kept in `/var/lib/vulnwatch`, the grype database and unpacked image
layers in `/var/cache/vulnwatch`. With an ephemeral root (impermanence),
persist both: otherwise every reboot reports everything again and the cache
lives in RAM.

## Limits

- **System closure matching is heuristic.** No vulnerability database tracks
  nixpkgs, so packages are matched against NVD CPEs by name and version. On a
  host these are taken from the store path name, `scan-flake` gets them from
  the derivations. Expect false positives
  (put them in `ignore`) and misses, e.g. the kernel and renamed packages.
  A finding is dropped when the package's derivation names the CVE in a patch
  (`CVE-2026-1234.patch`), which is how nixpkgs backports fixes. That needs the
  `.drv` files: always there for `scan-flake`, on a host only if it evaluated
  its own system (`nixos-rebuild` on the host, `system.autoUpgrade`), not if it
  just received the closure (deploy-rs, `--target-host`). Container
  images are matched against distro and language advisories and are much more
  precise.
- **"Immediately" means: once the grype database knows it.** The database is
  rebuilt about daily from NVD, GitHub advisories, distro trackers and CISA KEV.
  A CVE without a severity yet is `Unknown`; add that to `severities` if you
  would rather have noise than a delay.
- Only images of containers that are running at scan time are scanned.
- The containerd/k3s path is implemented but has not been run against a real
  cluster yet.
- If a notification cannot be delivered the run fails and the findings are
  reported again on the next run. A failed scan target also sends a notification.

## Development

`nix flake check` builds the script (shellcheck) and runs `vulnwatch --selftest`.
