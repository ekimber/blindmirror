{
  description = "vaultsync - encrypted directory synchronisation with a zero-knowledge server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system:
          f (import nixpkgs { inherit system; }));
    in
    {
      packages = forAllSystems (pkgs:
        let
          vaultsync = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit vaultsync;
          default = vaultsync;
        });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/vaultsync";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.jdk21
            pkgs.clojure
          ];
        };
      });

      checks = forAllSystems (pkgs: {
        vaultsync = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });

      overlays.default = final: prev: {
        vaultsync = final.callPackage ./nix/package.nix { };
      };

      nixosModules = {
        vaultsync = import ./nix/module.nix self;
        default = self.nixosModules.vaultsync;
      };
    };
}
