{
  description = "blindmirror - encrypted directory synchronisation with a zero-knowledge server";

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
          blindmirror = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit blindmirror;
          default = blindmirror;
        });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/blindmirror";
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
        blindmirror = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });

      overlays.default = final: prev: {
        blindmirror = final.callPackage ./nix/package.nix { };
      };

      nixosModules = {
        blindmirror = import ./nix/module.nix self;
        default = self.nixosModules.blindmirror;
      };
    };
}
