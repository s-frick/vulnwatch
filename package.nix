{
  writeShellApplication,
  grype,
  cri-tools,
  jq,
  curl,
  nix,
  git,
  gawk,
  gnused,
  coreutils,
  hostname,
}:

writeShellApplication {
  name = "vulnwatch";
  runtimeInputs = [
    grype
    cri-tools
    jq
    curl
    nix
    git
    gawk
    gnused
    coreutils
    hostname
  ];
  text = builtins.readFile ./vulnwatch.sh;
}
