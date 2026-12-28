{
  pkgs,
  self,
  pyproject-nix,
  uv2nix,
  pyproject-build-systems,
  # devguard's own source requires a newer Go than the vendored security
  # tools below (trivy/gitleaks/crane/kratos) - those must keep building
  # with whatever Go version their own nixpkgs derivation pins, so this is
  # passed in separately rather than overriding `pkgs.buildGoModule` wholesale.
  buildGo127Module ? pkgs.buildGoModule,
}:
rec {
  devguardBinaries = import ./devguard.nix {
    inherit self;
    inherit (pkgs)
      lib
      runCommand
      jq
      ;
    buildGoModule = buildGo127Module;
  };

  # tzdata's `now.ck` self-test is time-dependent: since Nov 2026 it fails on
  # 2026e ("zones America/Phoenix and America/Vancouver identical from now on").
  # jq only needs tzdata for its own test suite, so skip tzdata's checks.
  staticJq = pkgs.pkgsStatic.jq.override {
    tzdata = pkgs.pkgsStatic.tzdata.overrideAttrs { doCheck = false; };
  };

  # gitMinimal: devguard-scanner and gitleaks only need core git. Full
  # `pkgs.git` ships python3/perl scripts (git-p4, send-email, ...) that pull
  # nixpkgs' default python3 into the image - a second interpreter next to the
  # venv's python313 (~140 MB) - plus perl and docs.
  # contrib/libgit-{rs,sys} is never built, but its Cargo.lock files make
  # trivy report the crates in them (libgit, libz-sys, ...) as image contents.
  # Copied rather than overrideAttrs: an override is not in cache.nixos.org, so
  # GitHub and GitLab would each compile git, with differing build IDs, and
  # verify-digests would fail.
  # git embeds its own store path, so the copy must be repointed at itself or
  # the original ends up in the image too. Keeping the derivation name keeps the
  # path length identical, which makes patching the binaries safe.
  gitForImage =
    pkgs.runCommand pkgs.gitMinimal.name { disallowedReferences = [ pkgs.gitMinimal ]; }
      ''
        cp -a ${pkgs.gitMinimal} $out
        chmod -R u+w $out
        rm -rf $out/share/git/contrib/libgit-rs $out/share/git/contrib/libgit-sys
        find $out -type f -exec sed -i "s|${pkgs.gitMinimal}|$out|g" {} +
        find $out -type l -lname "${pkgs.gitMinimal}*" | while read -r link; do
          ln -sfn "$(readlink "$link" | sed "s|${pkgs.gitMinimal}|$out|")" "$link"
        done
      '';

  trivyFromSource = import ./trivy.nix { inherit pkgs buildGo127Module; };
  craneFromSource = import ./crane.nix { inherit pkgs buildGo127Module; };
  gitleaksFromSource = import ./gitleaks.nix { inherit pkgs; };

  common = import ./common.nix {
    inherit self;
  };
  # Docker tags can't contain "/", so a branch like "feature/foo" -> "feature-foo".
  dockerTag = builtins.replaceStrings [ "/" ] [ "-" ] common.version;
  postgresql = import ./postgresql.nix {
    inherit pkgs;
  };
  pythonTools = import ./python-tools.nix {
    inherit (pkgs)
      lib
      python313
      callPackage
      runCommand
      jq
      ;
    trivy = trivyFromSource.package;
    # passed explicitly from flake.nix
    inherit uv2nix pyproject-nix pyproject-build-systems;
  };
  kratosFromSource = import ./kratos.nix { inherit pkgs; };

  # Unlike the Go tools above (see gitleaks.nix/trivy.nix/crane.nix, which each
  # own their own supplementary SBOM via nix/sbom-lib.nix), semgrep ships a
  # prebuilt, closed-source-to-us OCaml binary (semgrep-core) bundled inside
  # its Python wheel - there's no
  # go.sum-equivalent lockfile available to derive a real dependency tree
  # from, so this is a minimal hand-written descriptor (just identity +
  # version) rather than a full transitive graph like the Go tools get.
  # checkov, by contrast, doesn't need an entry here: it's pure Python with
  # no embedded compiled binary, so trivy already resolves it (and its
  # dependencies) as ordinary pypi library components.
  semgrepSBOM = pkgs.runCommand "semgrep-sbom" { } ''
        mkdir -p $out/sboms
        binPath="${pythonTools.pythonSet.semgrep}/lib/python3.13/site-packages/semgrep/bin/semgrep-core"
        name="''${binPath#/}"
        cat > $out/sboms/semgrep-core.json <<EOF
    {
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "metadata": {
        "component": {
          "type": "application",
          "bom-ref": "$name",
          "name": "$name",
          "version": "${pythonTools.pythonSet.semgrep.version}"
        }
      }
    }
    EOF
  '';

  appConfig = pkgs.runCommand "devguard-app-config" { } ''
    install -D -m 0644 ${../config/rbac_model.conf} $out/app/config/rbac_model.conf
    install -D -m 0644 ${../intoto-public-key.pem}  $out/app/intoto-public-key.pem
    install -D -m 0644 ${../cosign.pub} $out/app/cosign.pub
  '';

  devguardOCI =
    { debug }:
    pkgs.dockerTools.buildLayeredImage {
      name = "devguard";
      tag = dockerTag;

      contents = [
        pkgs.cacert # TLS root certificates (needed for outbound HTTPS)
        devguardBinaries.devguard
        devguardBinaries.devguardCLI
        devguardBinaries.devguardSBOM
        devguardBinaries.devguardCLISBOM
        appConfig
      ]
      ++ (if debug then [ pkgs.busybox ] else [ ]);

      config = {
        Cmd = [ "/bin/devguard" ];
        WorkingDir = "/app";
        User = "53111:53111";
        Env = [ "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt" ];
      };
    };

  devguardScannerOCI = pkgs.dockerTools.buildLayeredImage {
    name = "devguard-scanner";
    tag = dockerTag;
    contents = [
      pkgs.cacert # TLS root certificates (needed for outbound HTTPS)
      # devguard-scanner and crane are deliberately not listed here: they are
      # only copied to /usr/local/bin below. Listing them too would ship each
      # binary twice, and trivy would report the store copy as a second,
      # separate application.
      trivyFromSource.package
      pythonTools.venv
      gitleaksFromSource.package
      gitleaksFromSource.sbom
      trivyFromSource.sbom
      craneFromSource.sbom
      devguardBinaries.devguardScannerSBOM
      semgrepSBOM
      pythonTools.sbom
      staticJq
      pkgs.gettext
      pkgs.busybox
      gitForImage
    ];

    fakeRootCommands = ''
      mkdir -p tmp
      chmod 1777 tmp
      # Ensure this path exists in all CI environments for stable layer output.
      mkdir -p nix/var/nix/builds
      # Static binaries as regular files at stable paths, so other images can copy them without knowing the store paths
      # e.g. COPY --from=ghcr.io/l3montree-dev/devguard/scanner:<version> /usr/local/bin/jq /jq
      # crane and devguard-scanner exist only here; their supplementary SBOMs
      # are keyed to these paths (imagePath in crane.nix / devguard.nix).
      mkdir -p usr/local/bin
      cp ${staticJq.bin}/bin/jq usr/local/bin/jq
      cp ${craneFromSource.package}/bin/crane usr/local/bin/crane
      cp ${devguardBinaries.devguardScanner}/bin/devguard-scanner usr/local/bin/devguard-scanner
    '';

    config = {
      Cmd = [ "/usr/local/bin/devguard-scanner" ];
      User = "53111:53111";
      Env = [
        # same as the runtime default used so far, made explicit now that
        # devguard-scanner/crane are only reachable via /usr/local/bin
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt"
        "EIO_BACKEND=posix"
        "HOME=/tmp"
        "TRIVY_CACHE_DIR=/tmp/.cache/trivy"
        "SEMGREP_CACHE_DIR=/tmp/.cache/semgrep"
        "DOCKER_CONFIG=/tmp/.docker"
      ];
    };
  };

  kratosOCI =
    { debug }:
    pkgs.dockerTools.buildLayeredImage {
      name = "kratos";
      tag = dockerTag;
      contents = [
        pkgs.cacert # TLS root certificates (needed for outbound HTTPS)
        kratosFromSource.kratos
        kratosFromSource.kratosSBOM
      ]
      ++ (if debug then [ pkgs.busybox ] else [ ]);

      config = {
        Cmd = [ "/bin/kratos" ];
        User = "53111:53111";
        Env = [ "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt" ];
        Entrypoint = [ "/bin/kratos" ];
      };
    };

  postgresqlOCI =
    { debug }:
    pkgs.dockerTools.buildLayeredImage {
      name = "devguard-postgresql";
      tag = "16";

      contents = [
        postgresql.psql
      ]
      ++ (if debug then [ pkgs.busybox ] else [ ]);

      # Create the postgres user (uid/gid 999, matching the official image),
      # the data directory, and the unix socket directory.
      fakeRootCommands = ''
        mkdir -p etc
        echo 'postgres:x:999:999:PostgreSQL Server:/var/lib/postgresql:/bin/bash' \
          >> etc/passwd
        echo 'postgres:x:999:' >> etc/group
        mkdir -p var/lib/postgresql/data
        mkdir -p var/run/postgresql
        chown -R 999:999 var/lib/postgresql var/run/postgresql
        # Ensure this path exists in all CI environments for stable layer output.
        mkdir -p nix/var/nix/builds
      '';

      config = {
        Entrypoint = [ "/bin/docker-entrypoint.sh" ];
        Cmd = [
          "postgres"
          "-c"
          "config_file=/etc/postgresql/postgresql.conf"
        ];
        User = "999:999";
        Env = [
          "LANG=en_US.UTF-8"
          "LC_ALL=en_US.UTF-8"
          "PGDATA=/var/lib/postgresql/data"
          "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt"
          # Tell glibc where the locale archive is inside the Nix store.
          "LOCALE_ARCHIVE=${pkgs.glibcLocales}/lib/locale/locale-archive"
        ];
        Volumes = {
          "/var/lib/postgresql/data" = { };
        };
      };
    };
}
