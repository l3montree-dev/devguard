# Upstream nixpkgs definition:
# https://github.com/NixOS/nixpkgs/blob/nixos-25.11/pkgs/by-name/tr/trivy/package.nix
{
  pkgs,
  buildGo127Module ? pkgs.buildGo127Module,
}:

let
  pname = "trivy";
  version = "0.77.0";
  modulePurl = "pkg:golang/github.com/aquasecurity/trivy";

  src = pkgs.fetchFromGitHub {
    owner = "aquasecurity";
    repo = "trivy";
    rev = "v${version}";
    hash = "sha256-ukyrvDvjTu9SZeP9dAX0EVPy/xwpcwg5mf5Os0Jzyi0=";
  };

  package = buildGo127Module {
    inherit pname version src;

    # vendor hash differs across Linux and Darwin builds — bypass the source
    # vendor dir entirely and fetch modules via the Go module proxy.
    proxyVendor = true;
    vendorHash = "sha256-khUhBngLiZwt1/BAe/55hodjbkRzvdued6FHdB6+uF8=";

    subPackages = [ "cmd/trivy" ];

    env = {
      GOEXPERIMENT = "jsonv2";
      # aws-sdk-go-v2/service/ec2 is extremely large; compiling it with full
      # parallelism OOM-kills the builder.  Cap to 1 parallel codegen unit.
      GOMAXPROCS = "1";
      CGO_ENABLED = 0;
    };

    ldflags = [
      "-s"
      "-w"
      "-X=github.com/aquasecurity/trivy/pkg/version/app.ver=${version}"
    ];

    nativeBuildInputs = [ pkgs.installShellFiles ];

    postInstall = "";

    doCheck = false;

    meta = {
      description = "A comprehensive and versatile security scanner";
      homepage = "https://github.com/aquasecurity/trivy";
      license = pkgs.lib.licenses.asl20;
      mainProgram = "trivy";
    };
  };

  sbomLib = import ./sbom-lib.nix { inherit (pkgs) lib runCommand jq; };
in
{
  inherit package;

  sbom = sbomLib.mkGoSBOM {
    toolName = "trivy";
    inherit package version modulePurl;
    binaries = [
      {
        name = "trivy";
        binPath = "${package}/bin/trivy";
      }
    ];
  };
}
