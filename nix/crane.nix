# Upstream nixpkgs definition:
# https://github.com/NixOS/nixpkgs/blob/nixos-25.11/pkgs/by-name/go/go-containerregistry/package.nix
{
  pkgs,
  buildGo127Module ? pkgs.buildGo127Module,
}:

let
  pname = "crane";
  version = "0.22.1";
  modulePurl = "pkg:golang/github.com/google/go-containerregistry";

  src = pkgs.fetchFromGitHub {
    owner = "google";
    repo = "go-containerregistry";
    rev = "v${version}";
    hash = "sha256-OxywOhruteTqkCVhTvWuxMqx7HQfPoSZM+mEXVihUl4=";
  };

  package = buildGo127Module {
    inherit pname version src;

    # mkGoSBOM runs `go list` against a `goModules` module cache, which only
    # exists with proxyVendor - and that requires deleting the committed
    # vendor/ dir first.
    deleteVendor = true;
    proxyVendor = true;
    vendorHash = "sha256-5g3AyDEqPxkjjsPjQzaKV8AVLgPuhdLgrHYhcYsvj58=";

    subPackages = [ "cmd/crane" ];

    ldflags = [
      "-s"
      "-w"
      "-X github.com/google/go-containerregistry/cmd/crane/cmd.Version=v${version}"
      "-X github.com/google/go-containerregistry/internal/version.Version=${version}"
    ];
    env = {
      CGO_ENABLED = 0;
    };
    nativeBuildInputs = [ pkgs.installShellFiles ];

    postInstall = "";

    doCheck = false;

    meta = with pkgs.lib; {
      description = "A tool for interacting with remote images and registries";
      homepage = "https://github.com/google/go-containerregistry";
      license = licenses.asl20;
      mainProgram = "crane";
    };
  };

  sbomLib = import ./sbom-lib.nix { inherit (pkgs) lib runCommand jq; };
in
{
  inherit package;

  sbom = sbomLib.mkGoSBOM {
    toolName = "crane";
    inherit package version modulePurl;
    binaries = [
      {
        name = "crane";
        binPath = "${package}/bin/crane";
        # copied out of the store into the scanner image (oci.nix)
        imagePath = "/usr/local/bin/crane";
      }
    ];
  };
}
