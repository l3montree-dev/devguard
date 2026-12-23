# Supplementary SBOMs for the Go binaries shipped in our images (devguard,
# devguard-scanner, trivy, gitleaks, crane, kratos).
#
# Trivy's gobinary scanner finds these statically linked binaries inside the
# image, but can't resolve a version for the binary itself (an unresolved
# "application" stub) or for the main module (nix builds stamp "(devel)"), and
# buildinfo carries no dependency edges. devguard-scanner's supplementary-SBOM
# merge matches components by exact Name, so an SBOM keyed to the binary's
# in-image path replaces both the stub and the versionless main module.
{
  lib,
  runCommand,
  jq,
}:

{
  # Callers should invoke it as `jq -S -f ${sbomNormalizeJQ}` (the `-S`
  # recursive key-sort lives on the jq invocation, not inside the filter).
  # See sbom-normalize.jq for what it fixes and why.
  sbomNormalizeJQ = ./sbom-normalize.jq;

  # A minimal, hand-written CycloneDX descriptor (just identity + version)
  # for a component with no derivable dependency tree to scan - e.g. a
  # prebuilt binary bundled inside another package (oci.nix's semgrepSBOM,
  # for the OCaml semgrep-core binary), or a package built from a different
  # origin than the identity it should be matched under for vulnerability
  # purposes (postgresql.nix, which deliberately claims an alpine apk purl
  # for a nixpkgs-built binary, since that's the identity upstream
  # advisories are tracked under). Piped through sbomNormalizeJQ purely for
  # output consistency with every other SBOM in this repo, even though a
  # hand-written document has no actual non-determinism to fix.
  mkHandwrittenSBOM =
    {
      name,
      fileName ? name,
      version,
      purl ? null,
      extra ? { },
    }:
    let
      component = {
        type = "application";
        "bom-ref" = if purl != null then purl else name;
        inherit name version;
      }
      // (if purl != null then { inherit purl; } else { })
      // extra;
      doc = {
        bomFormat = "CycloneDX";
        specVersion = "1.7";
        metadata.component = component;
        dependencies = [
          {
            ref = component."bom-ref";
            dependsOn = [ ];
          }
        ];
      };
      json = builtins.toJSON doc;
    in
    runCommand "${fileName}-sbom" { nativeBuildInputs = [ jq ]; } ''
      mkdir -p $out/sboms
      echo '${json}' | jq -S -f ${./sbom-normalize.jq} > $out/sboms/${fileName}.json
    '';

  # The graph comes from `go list -deps` over the exact packages the binary is
  # built from, not from the go.mod requirement graph (which also contains
  # modules never compiled in, and stale versions from dependencies' own
  # go.mod files). The build fails if the resulting module set drifts from the
  # binary's own buildinfo (`go version -m`), e.g. because this go list
  # invocation no longer mirrors the real build (tags, GOEXPERIMENT, CGO).
  mkGoSBOM =
    {
      toolName,
      package,
      version,
      modulePurl,
      binaries,
      subPackages ? package.subPackages,
      externalReferences ? [ ],
    }:
    let
      versionedModule = "${modulePurl}@${version}";
      externalReferencesJson = builtins.toJSON externalReferences;
      tags = package.tags or [ ];
      buildEnv = lib.filterAttrs (_: v: v != null) (
        lib.genAttrs [ "CGO_ENABLED" "GOEXPERIMENT" ] (
          name: (package.env or { }).${name} or package.${name} or null
        )
      );
    in
    runCommand "${toolName}-sbom"
      {
        nativeBuildInputs = [
          package.go
          jq
        ];
      }
      ''
        mkdir -p $out/sboms

        export HOME="$TMPDIR"
        export GOPATH="$TMPDIR/go"
        export GOCACHE="$TMPDIR/go-cache"
        export GOPROXY="file://${package.goModules}"
        export GOFLAGS="-mod=mod"
        export GOSUMDB=off
        export GOTOOLCHAIN=local
        ${lib.concatStringsSep "\n" (
          lib.mapAttrsToList (n: v: "export ${n}=${lib.escapeShellArg (toString v)}") buildEnv
        )}

        cp -r ${package.src} ./src
        chmod -R u+w ./src

        (
          cd ./src
          ${package.postPatch or ""}
          go list -deps -json \
            ${lib.optionalString (tags != [ ]) "-tags ${lib.concatStringsSep "," tags}"} \
            ${lib.concatMapStringsSep " " (p: "./${p}") subPackages}
        ) > golist.json

        jq -s \
          --arg mainPurl "${versionedModule}" \
          --arg goVersion "$(go env GOVERSION)" \
          -f ${./go-list-to-cdx.jq} golist.json \
          | jq '{bomFormat: "CycloneDX", specVersion: "1.7"} + .' \
          | jq -S -f ${./sbom-normalize.jq} > graph.json

        jq -r --arg main "${versionedModule}" '
          .components[] | select(.name != "stdlib" and .purl != $main) | "\(.name)@\(.version)"
        ' graph.json | sort > sbom-modules.txt

        ${lib.concatMapStringsSep "\n" (
          { name, binPath, ... }:
          ''
            # A replace pointing at a local directory (`=> ./oryx (devel)`) has no
            # version of its own; the SBOM keeps the required module@version for it.
            go version -m ${binPath} | awk '
              $1 == "dep" { r[NR] = $2 "@" $3 }
              $1 == "=>" && $2 !~ /^[.\/]/ { delete r[NR-1]; r[NR] = $2 "@" $3 }
              END { for (k in r) print r[k] }
            ' | sort > ${name}-buildinfo.txt
            if ! diff -u ${name}-buildinfo.txt sbom-modules.txt; then
              echo "SBOM module set for ${name} does not match its buildinfo (-: only in binary, +: only in SBOM)" >&2
              exit 1
            fi
          ''
        ) binaries}

        ${lib.concatMapStringsSep "\n" (
          # imagePath: where the binary actually lives in the image, if it is
          # copied out of the store (see oci.nix's fakeRootCommands). Keying the
          # SBOM to the store path instead would both miss trivy's component
          # (matched by exact path) and, since nix scans outputs for store
          # hashes, pull the store copy back into the image as a reference.
          {
            name,
            binPath,
            imagePath ? binPath,
          }:
          let
            binRef = lib.removePrefix "/" imagePath;
          in
          ''
            jq -S --argjson externalReferences '${externalReferencesJson}' '
              .metadata.component = {"type": "application", "bom-ref": "${binRef}", "name": "${binRef}"}
              | .dependencies += [{"ref": "${binRef}", "dependsOn": ["${versionedModule}"]}]
              | if ($externalReferences | length) > 0 then .externalReferences = ((.externalReferences // []) + $externalReferences) else . end
            ' graph.json > $out/sboms/${name}.json
          ''
        ) binaries}
      '';
}
