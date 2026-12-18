self:

{ config, lib, pkgs, ... }:

let
  cfg = config.services.blindmirror;
  system = pkgs.stdenv.hostPlatform.system;
in
{
  options.services.blindmirror = {
    enable = lib.mkEnableOption "the blindmirror encrypted file synchronisation server";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${system}.default;
      defaultText = lib.literalExpression "blindmirror.packages.${system}.default";
      description = "The blindmirror package providing the `blindmirror` command.";
    };

    dataDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/blindmirror";
      description = ''
        Directory holding the encrypted server state (`envelope.edn`,
        `manifest.vsm` and `blobs/`).  It must be writable by the service user.
      '';
    };

    host = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      example = "0.0.0.0";
      description = ''
        Address the HTTP server binds to.  The API is encrypted in transit by
        TLS only when placed behind an HTTPS reverse proxy; keep the default
        loopback bind or firewall the port until TLS is in front of it.
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 8787;
      description = "TCP port the blindmirror server listens on.";
    };

    maxBlobMb = lib.mkOption {
      type = lib.types.ints.positive;
      default = 512;
      description = "Maximum size in MiB of a single uploaded encrypted blob.";
    };

    maxManifestMb = lib.mkOption {
      type = lib.types.ints.positive;
      default = 64;
      description = "Maximum size in MiB of an uploaded encrypted manifest.";
    };

    logLevel = lib.mkOption {
      type = lib.types.enum [ "debug" "info" "warn" "error" ];
      default = "info";
      description = ''
        Server log level.  At the default `info` level, routine no-change
        checks (health checks, `/api/v1/info`, and unchanged manifest polls)
        are omitted; use `debug` to include them.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "blindmirror";
      description = "User account the server runs as.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "blindmirror";
      description = "Group the server runs as.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the blindmirror TCP port in the NixOS firewall.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups = lib.mkIf (cfg.group == "blindmirror") {
      blindmirror = { };
    };

    users.users = lib.mkIf (cfg.user == "blindmirror") {
      blindmirror = {
        isSystemUser = true;
        group = cfg.group;
        home = cfg.dataDir;
      };
    };

    systemd.tmpfiles.rules = [
      "d '${cfg.dataDir}' 0700 ${cfg.user} ${cfg.group} -"
    ];

    systemd.services.blindmirror = {
      description = "blindmirror encrypted file synchronisation server";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        Group = cfg.group;
        ExecStart = lib.escapeShellArgs [
          (lib.getExe cfg.package)
          "server"
          "--data-dir" cfg.dataDir
          "--host" cfg.host
          "--port" (toString cfg.port)
          "--max-blob-mb" (toString cfg.maxBlobMb)
          "--max-manifest-mb" (toString cfg.maxManifestMb)
          "--log-level" cfg.logLevel
        ];
        Restart = "on-failure";
        RestartSec = 5;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        ReadWritePaths = [ cfg.dataDir ];
      };
    };

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ cfg.port ];
  };
}
