{
  writeShellApplication,
  grype,
  sbomnix,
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
    sbomnix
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
