{
  description = "NixOS module: scan system closure and running containers for vulnerabilities, notify on new ones";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      nixosModules.default = ./module.nix;

      packages = forAllSystems (system: {
        default = nixpkgs.legacyPackages.${system}.callPackage ./package.nix { };
      });

      # nix run <this flake> -- scan-flake <flake-ref>...
      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = nixpkgs.lib.getExe self.packages.${system}.default;
        };
      });

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          # Evaluates the module with every scan source enabled.
          nixos = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                services.vulnwatch = {
                  enable = true;
                  notify.urlFile = "/run/secrets/vulnwatch-url";
                };
                virtualisation.podman.enable = true;
                virtualisation.podman.dockerSocket.enable = true;
                services.k3s.enable = true;
                boot.loader.grub.enable = false;
                fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
                system.stateVersion = "26.05";
              }
            ];
          };
        in
        {
          # Builds the script (shellcheck via writeShellApplication) and runs its self-check.
          selftest = pkgs.runCommand "vulnwatch-selftest" { } ''
            HOME=$TMPDIR ${nixpkgs.lib.getExe self.packages.${system}.default} --selftest
            touch $out
          '';
          unit = nixos.config.systemd.units."vulnwatch.service".unit;
        }
      );
    };
}
