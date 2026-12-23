{
  buildGoModule,
  lib,
  self,
  # optional: only needed to build the SBOMs (passed explicitly from oci.nix).
  # The plain "binaries" call site in flake.nix never references those
  # attributes, so it's fine for these to stay null there.
  runCommand ? null,
  jq ? null,
}:
rec {
  common = import ./common.nix { inherit self; };
  ldflags = [
    "-s"
    "-w"
    "-X github.com/l3montree-dev/devguard/config.Version=${common.version}"
    "-X github.com/l3montree-dev/devguard/config.Commit=${common.commit}"
    "-X github.com/l3montree-dev/devguard/config.Branch=main"
    "-X github.com/l3montree-dev/devguard/config.BuildDate=${common.buildDate}"
  ];

  # Only include files that affect the Go build output — Go sources, modules,
  # vendored deps, and directories used by //go:embed directives.
  # Excludes nix/, flake.nix, docs, etc. so those changes don't bust the cache.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      (lib.fileset.fileFilter (f: f.hasExt "go") ../.)
      # go:embed assets
      ../database/migrations
      ../licenses
      ../compliance
      ../normalize/package_mappings.json
      ../integrations/commonint/templates
      ../controllers/report-templates
      ../vulndb/cosign.pub
      ../shared/debian-keyring/archive-key-12-security.asc
      ../shared/debian-keyring/archive-key-12.asc
      ../shared/debian-keyring/archive-key-13-security.asc
      ../shared/debian-keyring/archive-key-13.asc
      ../shared/debian-keyring/release-12.asc
      ../shared/debian-keyring/release-13.asc
      ../controllers/dependencyfirewall/alpine-keys
    ];
  };

  # Shared build arguments for all three binaries.
  commonArgs = {
    inherit src;
    # Fetch modules via the Go module proxy instead of vendoring: a plain
    # `go mod vendor` tree only records resolved versions (vendor/modules.txt),
    # not which module requires which, so it can't give the supplementary
    # SBOMs below (see sbom-lib.nix) a real transitive dependency tree -
    # a `go mod download`-style module cache has each dependency's own
    # go.mod, which is what's actually needed.
    proxyVendor = true;
    vendorHash = "sha256-9R1f+cpzg1I47IodmRQMRfss8SQHFK7tKBwZbkb71Gw=";
    inherit ldflags;
    buildFlags = [ "-trimpath" ]; # compiler-level flag, mirrors Makefile FLAGS
    doCheck = false;
    env = {
      CGO_ENABLED = 0; # static binary, no cgo
    };
  };

  devguardScanner = buildGoModule (
    commonArgs
    // {
      pname = "devguard-scanner";
      inherit (common) version;
      subPackages = [ "cmd/devguard-scanner" ];
    }
  );

  devguard = buildGoModule (
    commonArgs
    // {
      pname = "devguard";
      inherit (common) version;
      subPackages = [ "cmd/devguard" ];
    }
  );

  devguardCLI = buildGoModule (
    commonArgs
    // {
      pname = "devguard-cli";
      inherit (common) version;
      subPackages = [ "cmd/devguard-cli" ];
    }
  );

  # One SBOM per binary: each links a different subset of go.mod, so the
  # graphs differ even though all three share the same source and module.
  sbomLib = import ./sbom-lib.nix { inherit lib runCommand jq; };

  devguardScannerSBOM = sbomLib.mkGoSBOM {
    toolName = "devguard-scanner";
    package = devguardScanner;
    inherit (common) version;
    modulePurl = "pkg:golang/github.com/l3montree-dev/devguard";
    binaries = [
      {
        name = "devguard-scanner";
        binPath = "${devguardScanner}/bin/devguard-scanner";
        # copied out of the store into the scanner image (oci.nix)
        imagePath = "/usr/local/bin/devguard-scanner";
      }
    ];
    externalReferences = [
      {
        type = "exploitability-statement";
        url = "https://api.main.devguard.org/api/v1/public/e1f24270-6e68-4571-9168-9c151c639c97/csaf.json/";
      }
    ];
  };

  devguardSBOM = sbomLib.mkGoSBOM {
    toolName = "devguard-api";
    package = devguard;
    inherit (common) version;
    modulePurl = "pkg:golang/github.com/l3montree-dev/devguard";
    binaries = [
      {
        name = "devguard";
        binPath = "${devguard}/bin/devguard";
      }
    ];
  };

  devguardCLISBOM = sbomLib.mkGoSBOM {
    toolName = "devguard-cli";
    package = devguardCLI;
    inherit (common) version;
    modulePurl = "pkg:golang/github.com/l3montree-dev/devguard";
    binaries = [
      {
        name = "devguard-cli";
        binPath = "${devguardCLI}/bin/devguard-cli";
      }
    ];
  };
}
