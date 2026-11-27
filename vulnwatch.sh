#!/usr/bin/env bash
# vulnwatch: scan NixOS system closures and container images with grype,
# notify about findings that were not there on the previous run.
#
#   vulnwatch                       scan this host (used by module.nix)
#   vulnwatch scan-flake <ref>...   scan every nixosConfiguration of the flakes:
#                                   system closure (built, same SBOM as the host scan) and
#                                   the images of virtualisation.oci-containers
#   vulnwatch --selftest
#
# Configuration via environment:
#   STATE_DIRECTORY             where the list of already reported findings lives
#                               (default: $XDG_STATE_HOME/vulnwatch). Use one
#                               directory per set of scan targets.
#   VW_NAME                     name used in notifications (default: hostname)
#   VW_SEVERITIES               JSON array of grype severities to report, e.g. ["Critical"]
#                               (known-exploited findings are always reported)
#   VW_IGNORE                   JSON array of vulnerability ids to ignore
#   VW_SYSTEM                   store path whose closure is scanned, empty = skip
#   VW_DOCKER_SOCKETS           space separated Docker-API sockets (docker or podman)
#   VW_CONTAINERD_SOCKETS       space separated containerd sockets (k3s)
#   VW_NOTIFY_URL_FILE          file containing the ntfy/webhook URL
#   VW_NOTIFY_USER_FILE         optional file containing "user:password" for HTTP basic auth
#   VW_NOTIFY_JSON_FIELD        empty = plain text POST (ntfy), otherwise POST
#                               {"<field>": message} (Slack/Mattermost: text, Discord: content)
# -f: lists of images/sockets are word-split, they must not be glob-expanded.
set -efuo pipefail

: "${STATE_DIRECTORY:=${XDG_STATE_HOME:-$HOME/.local/state}/vulnwatch}" "${VW_SEVERITIES:=[\"Critical\"]}" "${VW_IGNORE:=[]}"
name=${VW_NAME:-$(hostname)}
mkdir -p "$STATE_DIRECTORY"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
current=$work/current.tsv
: >"$current"
failed=()

# Store paths on stdin -> minimal CycloneDX SBOM on stdout.
# ponytail: name/version are guessed from the store path name, so matching is
# heuristic (false positives and misses, e.g. the kernel). The CPE vendor is a
# wildcard: guessing vendor = name misses everything where they differ
# (gnu:gnutls, gnome:glib), at the price of matching same-named products of
# other vendors. Not sbomnix: it reads pname/version from the derivation
# environment and gets neither for __structuredAttrs derivations, which made it
# find fewer vulnerabilities than this (6 vs 28 criticals on a 26.11 desktop).
sbom() {
  jq -Rn '
    [ inputs
      | sub("^/nix/store/[a-z0-9]+-"; "")
      | capture("^(?<name>.+?)-(?<version>[0-9].*)$")?
      # Output names end up behind the version (bind-9.20.30-host,
      # glibc-2.42-103-getent) and would make it compare as older than 9.20.30.
      # ponytail: drops every trailing all-letter segment, so 1.0-beta reads as
      # 1.0; 1.0-rc1 is kept. Exact output names need the .drv.
      | .version |= sub("(-[A-Za-z_]+)+$"; "")
      | .name |= (ascii_downcase | sub("^(python[0-9.]+|perl[0-9.]+|ruby[0-9.]+|lua[0-9.]+)-"; ""))
    ] | unique
    | { bomFormat: "CycloneDX", specVersion: "1.4", version: 1,
        components: map({
          type: "library", name, version,
          purl: "pkg:nix/\(.name)@\(.version)",
          cpe: "cpe:2.3:a:*:\(.name):\(.version):*:*:*:*:*:*:*"
        }) }'
}

# grype JSON on stdin -> "target<TAB>id<TAB>package<TAB>version<TAB>severity<TAB>fix"
findings() {
  jq -r --arg t "$1" --argjson sev "$VW_SEVERITIES" --argjson ignore "$VW_IGNORE" '
    .matches[]
    | .vulnerability as $v
    | (($v.knownExploited // []) | length > 0) as $kev
    | select($kev or ($sev | index($v.severity)))
    | select($ignore | index($v.id) | not)
    | [ $t, $v.id, .artifact.name, .artifact.version,
        $v.severity + (if $kev then " (exploited)" else "" end),
        (($v.fix.versions // []) | join(",")) ]
    | @tsv'
}

# Findings on stdin -> findings whose id is not named in the derivation of the
# package. nixpkgs names backported fixes after the CVE (CVE-2026-1234.patch,
# sometimes lower case)
# and keeps the version, so a version match alone reports them as open.
# $1 = file listing the store paths of the scanned closure. Needs the .drv
# files: on a host that only received build outputs nothing is dropped.
drop_patched() {
  local line id pkg ver path drv
  while IFS= read -r line; do
    IFS=$'\t' read -r _ id pkg ver _ <<<"$line"
    while IFS= read -r path; do
      drv=$(nix-store -q --deriver "$path" 2>/dev/null) || continue
      if [ -f "$drv" ] && grep -qiE -- "$id([^0-9]|\$)" "$drv"; then
        echo "patched in nixpkgs, dropped: $id $pkg $ver" >&2
        continue 2
      fi
    done < <(grep -iF -- "-$pkg-$ver" "$1" || true)
    printf '%s\n' "$line"
  done
}

# scan <target label> <grype args...>
# With CLOSURE=<file of store paths> set, findings are run through drop_patched.
scan() {
  local target=$1
  shift
  echo "scanning $target" >&2
  if grype -q -o json "$@" >"$work/grype.json" && findings "$target" <"$work/grype.json" >"$work/found.tsv"; then
    if [ -n "${CLOSURE:-}" ]; then
      drop_patched "$CLOSURE" <"$work/found.tsv" >>"$current"
    else
      cat "$work/found.tsv" >>"$current"
    fi
  else
    failed+=("$target")
  fi
}

# Image reference without tag/digest: a new tag of the same image must not
# re-report every finding that is still open.
image_name() { sed -E 's/@.*$//; s/:[^/:]+$//' <<<"$1"; }

# Image names come from a container socket, which for rootless podman belongs
# to an unprivileged user, and they end up as a grype argument: accept only
# [host[:port]/]path[:tag][@sha256:digest], so no options (-c, --file=) and no
# other grype sources (dir:/, sbom:/).
valid_image() {
  [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?(/[A-Za-z0-9._-]+)*(:[A-Za-z0-9_][A-Za-z0-9._-]*)?(@sha256:[a-f0-9]{64})?$ ]]
}

# scan_image <label prefix> <image> <grype source: docker|containerd|registry>
scan_image() {
  if valid_image "$2"; then
    scan "$1$(image_name "$2")" --from "$3" -- "$2"
  else
    printf 'not an image reference, skipped: %q\n' "$2" >&2
    failed+=("$1invalid image reference")
  fi
}

# The URL is a secret: pass it as a curl config file, not as an argument that
# every local user can read from /proc/<pid>/cmdline.
# VW_NOTIFY_USER_FILE ("user:password") goes the same way, so a password may
# contain any character without having to be URL-encoded into the URL.
curlcfg() {
  printf 'url = "%s"\n' "$(<"$VW_NOTIFY_URL_FILE")"
  if [ -n "${VW_NOTIFY_USER_FILE:-}" ]; then
    # curl config strings: backslash and double quote must be escaped.
    printf 'user = "%s"\n' "$(sed 's/[\\"]/\\&/g' "$VW_NOTIFY_USER_FILE")"
  fi
}

notify() {
  local title=$1 body=$2
  if [ -z "${VW_NOTIFY_URL_FILE:-}" ]; then
    printf '%s\n%s\n' "$title" "$body"
    return
  fi
  # ntfy limits messages to 4096 bytes; the full list is in the journal.
  body=$(head -c 3500 <<<"$body")
  if [ -n "${VW_NOTIFY_JSON_FIELD:-}" ]; then
    jq -n --arg f "$VW_NOTIFY_JSON_FIELD" --arg m "$title"$'\n'"$body" '{($f): $m}' |
      curl -fsS --max-time 30 -H 'Content-Type: application/json' -d @- -K <(curlcfg) >/dev/null
  else
    # Body on stdin: as an argument a leading @ would make curl send a file,
    # and the list of open findings would be readable in /proc/<pid>/cmdline.
    printf '%s' "$body" |
      curl -fsS --max-time 30 -H "Title: $title" -H 'Priority: urgent' -H 'Tags: rotating_light' \
        --data-binary @- -K <(curlcfg) >/dev/null
  fi
}

scan_host() {
  if [ -n "${VW_SYSTEM:-}" ]; then
    nix-store -qR "$VW_SYSTEM" >"$work/closure"
    sbom <"$work/closure" >"$work/system.cdx.json"
    CLOSURE=$work/closure scan system "sbom:$work/system.cdx.json"
  fi

  local sock img imgs
  for sock in ${VW_DOCKER_SOCKETS:-}; do
    if imgs=$(curl -fsS --unix-socket "$sock" http://d/containers/json | jq -r '.[].Image' | sort -u); then
      for img in $imgs; do
        DOCKER_HOST="unix://$sock" scan_image "" "$img" docker
      done
    else
      failed+=("$sock")
    fi
  done

  for sock in ${VW_CONTAINERD_SOCKETS:-}; do
    if imgs=$(crictl -r "unix://$sock" ps -o json | jq -r '.containers[].imageRef' | sort -u); then
      for img in $imgs; do
        CONTAINERD_ADDRESS=$sock CONTAINERD_NAMESPACE=k8s.io scan_image "" "$img" containerd
      done
    else
      failed+=("$sock")
    fi
  done

}

nix_() { nix --extra-experimental-features 'nix-command flakes' "$@"; }

# Same SBOM as the host scan; unlike a deployed host this always has the .drv
# files, so drop_patched always works.
scan_flakes() {
  local ref cfg cfgs top img imgs
  for ref in "$@"; do
    if ! cfgs=$(nix_ eval --raw "$ref#nixosConfigurations" --apply 'c: toString (builtins.attrNames c)'); then
      failed+=("$ref")
      continue
    fi
    for cfg in $cfgs; do
      # The name ends up in an attribute path.
      if [[ ! $cfg =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$ ]]; then
        failed+=("$ref: unsupported configuration name")
        continue
      fi
      echo "building $ref#$cfg" >&2
      if top=$(nix_ build --no-link --print-out-paths "$ref#nixosConfigurations.$cfg.config.system.build.toplevel") &&
        nix-store -qR "$top" >"$work/closure" &&
        sbom <"$work/closure" >"$work/system.cdx.json"; then
        CLOSURE=$work/closure scan "$cfg" "sbom:$work/system.cdx.json"
      else
        failed+=("$ref#$cfg")
      fi
      if imgs=$(nix_ eval --raw "$ref#nixosConfigurations.$cfg.config.virtualisation.oci-containers.containers" \
        --apply 'c: toString (map (x: x.image) (builtins.attrValues c))'); then
        for img in $imgs; do
          scan_image "$cfg " "$img" registry
        done
      else
        failed+=("$ref#$cfg images")
      fi
    done
  done
}

report() {
  sort -u -o "$current" "$current"
  cat "$current"

  # A finding is identified by target + id + package (not version: an update
  # that does not fix it is not news).
  local seen=$STATE_DIRECTORY/seen.tsv new
  touch "$seen"
  cut -f1-3 "$current" >"$work/keys"
  new=$(awk -F'\t' 'FILENAME == ARGV[1] { seen[$0]; next } !(($1 FS $2 FS $3) in seen)' "$seen" "$current")

  if [ -n "$new" ]; then
    notify "$name: $(wc -l <<<"$new") new vulnerabilities" \
      "$(awk -F'\t' '{ printf "%s %s: %s %s [%s]%s\n", $2, $1, $3, $4, $5, ($6 == "" ? "" : " fix: " $6) }' <<<"$new")"
  fi

  if [ ${#failed[@]} -eq 0 ]; then
    # Fixed findings drop out, so a regression is reported again.
    cp "$work/keys" "$seen"
  else
    # Keep what a failed target reported earlier, otherwise it is "new" next time.
    sort -u -o "$seen" "$seen" "$work/keys"
    notify "$name: vulnerability scan failed" "$(printf '%s\n' "${failed[@]}")"
    exit 1
  fi
}

# Self-check of the parsing and filtering, no network: vulnwatch --selftest
selftest() {
  local out
  out=$(printf '%s\n' \
    /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-openssl-3.6.0-dev \
    /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-openssl-3.6.0 \
    /nix/store/cccccccccccccccccccccccccccccccc-python3.13-requests-2.32.5 \
    /nix/store/dddddddddddddddddddddddddddddddd-unit-sshd.service \
    /nix/store/ffffffffffffffffffffffffffffffff-bind-9.20.30-host \
    /nix/store/gggggggggggggggggggggggggggggggg-glibc-2.42-103-getent \
    /nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-foo-1.0-rc1 |
    sbom | jq -c '[.components[] | .name + "@" + .version]')
  [ "$out" = '["bind@9.20.30","foo@1.0-rc1","glibc@2.42-103","openssl@3.6.0","requests@2.32.5"]' ] || { echo "sbom: $out" >&2; exit 1; }

  out=$(VW_SEVERITIES='["Critical"]' VW_IGNORE='["CVE-3"]' findings img <<'EOF'
{"matches":[
 {"vulnerability":{"id":"CVE-1","severity":"Critical","fix":{"versions":["2.0"]}},"artifact":{"name":"a","version":"1.0"}},
 {"vulnerability":{"id":"CVE-2","severity":"High","knownExploited":[{"cve":"CVE-2"}]},"artifact":{"name":"b","version":"1.0"}},
 {"vulnerability":{"id":"CVE-3","severity":"Critical"},"artifact":{"name":"c","version":"1.0"}},
 {"vulnerability":{"id":"CVE-4","severity":"High"},"artifact":{"name":"d","version":"1.0"}}]}
EOF
  )
  [ "$out" = $'img\tCVE-1\ta\t1.0\tCritical\t2.0\nimg\tCVE-2\tb\t1.0\tHigh (exploited)\t' ] || { echo "findings: $out" >&2; exit 1; }

  # drop_patched: stub nix-store, the "derivation" names one CVE patch.
  echo 'patches CVE-2026-7598.patch cve-2026-85091.patch' >"$work/x.drv"
  echo /nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-libssh2-1.11.1 >"$work/closure"
  out=$(
    nix-store() { echo "$work/x.drv"; }
    printf 's\t%s\tlibssh2\t1.11.1\tCritical\t\n' CVE-2026-7598 CVE-2026-85091 CVE-2026-759 CVE-2026-1 | drop_patched "$work/closure" 2>/dev/null | cut -f2 | paste -sd,
  )
  [ "$out" = CVE-2026-759,CVE-2026-1 ] || { echo "drop_patched: $out" >&2; exit 1; }

  [ "$(image_name localhost:5000/foo/bar:1.2)" = localhost:5000/foo/bar ] || exit 1
  [ "$(image_name docker.io/library/nginx@sha256:abc)" = docker.io/library/nginx ] || exit 1

  local img
  for img in nginx nginx:1.27 localhost:5000/foo/bar:1.2 sha256:0123abcd \
    "ghcr.io/a/b:v1@sha256:$(printf '%064d' 0)"; do
    valid_image "$img" || { echo "valid_image rejects: $img" >&2; exit 1; }
  done
  for img in --file=/x -c/x @/etc/shadow dir:/root sbom:/x/y.json '*' ''; do
    ! valid_image "$img" || { echo "valid_image accepts: $img" >&2; exit 1; }
  done
  echo ok
}

case "${1:-}" in
  --selftest) selftest ;;
  scan-flake)
    shift
    [ $# -gt 0 ] || { echo "usage: vulnwatch scan-flake <flake-ref>..." >&2; exit 2; }
    scan_flakes "$@"
    report
    ;;
  "")
    scan_host
    report
    ;;
  *) echo "usage: vulnwatch [scan-flake <flake-ref>... | --selftest]" >&2; exit 2 ;;
esac
