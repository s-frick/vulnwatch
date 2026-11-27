{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.vulnwatch;
in
{
  options.services.vulnwatch = {
    enable = lib.mkEnableOption "periodic vulnerability scan of the system closure and running containers";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalMD "the bundled `vulnwatch` script";
      description = "The vulnwatch script.";
    };

    onCalendar = lib.mkOption {
      type = lib.types.str;
      default = "hourly";
      description = ''
        How often to scan (systemd.time calendar expression). The grype
        database is published about once a day; scanning more often mainly
        picks up newly started containers sooner.
      '';
    };

    severities = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "Critical"
          "High"
          "Medium"
          "Low"
          "Negligible"
          "Unknown"
        ]
      );
      default = [ "Critical" ];
      description = ''
        Severities to report. Vulnerabilities listed as known exploited
        (CISA KEV) are always reported.
      '';
    };

    ignore = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "CVE-2000-0006" ];
      description = "Vulnerability ids that are never reported (false positives, accepted risks).";
    };

    notify = {
      urlFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        example = "/run/secrets/vulnwatch-url";
        description = ''
          File containing the URL new findings are POSTed to, e.g.
          `https://ntfy.sh/<topic>` or a webhook URL. Without it findings only
          go to the journal.
        '';
      };

      userFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        example = "/run/secrets/vulnwatch-user";
        description = ''
          File containing `user:password` for HTTP basic auth, e.g. for an
          ntfy server with access control. Unlike credentials embedded in the
          URL the password needs no URL-encoding.
        '';
      };

      jsonField = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "text";
        description = ''
          `null` sends the message as plain text with ntfy headers. Otherwise
          the message is sent as JSON `{"<jsonField>": "..."}`: `text` for
          Slack, Mattermost and Matrix hookshot, `content` for Discord.
        '';
      };
    };

    system = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Scan the closure of the running system (`/run/current-system`).";
    };

    dockerSockets = lib.mkOption {
      type = lib.types.listOf lib.types.path;
      default =
        lib.optional config.virtualisation.docker.enable "/run/docker.sock"
        ++ lib.optional (
          config.virtualisation.podman.enable && config.virtualisation.podman.dockerSocket.enable
        ) "/run/podman/podman.sock";
      defaultText = lib.literalMD "the rootful docker and podman sockets, if enabled";
      example = [ "/run/user/1000/podman/podman.sock" ];
      description = ''
        Docker-API sockets (docker or podman) whose running containers are
        scanned. Rootless podman has one socket per user.
      '';
    };

    containerdSockets = lib.mkOption {
      type = lib.types.listOf lib.types.path;
      default = lib.optional config.services.k3s.enable "/run/k3s/containerd/containerd.sock";
      defaultText = lib.literalMD "the k3s containerd socket, if k3s is enabled";
      description = "containerd (CRI) sockets whose running containers are scanned.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.vulnwatch = {
      description = "Vulnerability scan of system closure and running containers";
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      environment = {
        VW_SEVERITIES = builtins.toJSON cfg.severities;
        VW_IGNORE = builtins.toJSON cfg.ignore;
        VW_SYSTEM = lib.optionalString cfg.system "/run/current-system";
        VW_DOCKER_SOCKETS = toString cfg.dockerSockets;
        VW_CONTAINERD_SOCKETS = toString cfg.containerdSockets;
        VW_NOTIFY_URL_FILE = lib.mkIf (cfg.notify.urlFile != null) (toString cfg.notify.urlFile);
        VW_NOTIFY_USER_FILE = lib.mkIf (cfg.notify.userFile != null) (toString cfg.notify.userFile);
        VW_NOTIFY_JSON_FIELD = lib.mkIf (cfg.notify.jsonField != null) cfg.notify.jsonField;
        GRYPE_DB_CACHE_DIR = "/var/cache/vulnwatch";
        GRYPE_CHECK_FOR_APP_UPDATE = "false";
        # Image layers are unpacked here; /tmp is often a small tmpfs.
        TMPDIR = "/var/cache/vulnwatch";
      };
      serviceConfig = {
        Type = "oneshot";
        ExecStart = lib.getExe cfg.package;
        # Root: needs the container sockets. No ProtectHome: rootless podman
        # sockets live in /run/user, which it would hide.
        StateDirectory = "vulnwatch";
        StateDirectoryMode = "0700";
        CacheDirectory = "vulnwatch";
        CacheDirectoryMode = "0700";
        Nice = 19;
        IOSchedulingClass = "idle";
        ProtectSystem = "strict";
        PrivateDevices = true;
        NoNewPrivileges = true;
      };
    };

    systemd.timers.vulnwatch = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.onCalendar;
        RandomizedDelaySec = "10m";
        Persistent = true;
      };
    };
  };
}
