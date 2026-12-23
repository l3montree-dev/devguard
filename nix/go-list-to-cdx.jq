# Input: `go list -deps -json <pkgs>` slurped (jq -s). Output: CycloneDX
# components + dependencies at module granularity. An edge M -> N exists iff
# some package of M linked into the binary imports a package of N, so the graph
# contains exactly the modules `go version -m` reports, not the full go.mod
# requirement graph (which includes modules never compiled in).
#
# $mainPurl: versioned purl of the main module (buildinfo reports "(devel)" for
# local nix builds, so the version can't be taken from go list).
# $goVersion: toolchain version, emitted as pkg:golang/stdlib.

def effective: if .Replace and (.Replace.Version // "") != "" then .Replace else . end;

def purl($m):
  if $m.Main then $mainPurl
  else ($m | effective | "pkg:golang/\(.Path)@\(.Version)")
  end;

def stdlibPurl: "pkg:golang/stdlib@v\($goVersion | ltrimstr("go"))";

(map(select(.Standard | not) | {key: .ImportPath, value: .Module}) | from_entries) as $modOf
| [ .[] | select(.Standard | not) ] as $pkgs
| ([ $pkgs[].Module ] | unique_by(.Path)) as $mods
| {
    components: (
      [ $mods[] | select(.Main | not) | effective as $e
        | {
            "bom-ref": purl(.),
            type: "library",
            name: $e.Path,
            version: $e.Version,
            purl: purl(.)
          }
      ]
      + [{
          "bom-ref": stdlibPurl,
          type: "library",
          name: "stdlib",
          version: "v\($goVersion | ltrimstr("go"))",
          purl: stdlibPurl
        }]
      + [ $mods[] | select(.Main) | {
            "bom-ref": $mainPurl,
            type: "library",
            name: .Path,
            version: ($mainPurl | split("@") | last),
            purl: $mainPurl
          }
      ]
    ),
    dependencies: (
      [ $pkgs[] | purl(.Module) as $from
        | (.Imports // [])[] | $modOf[.] // empty | purl(.) as $to
        | select($from != $to)
        | {from: $from, to: $to}
      ]
      + [{from: $mainPurl, to: stdlibPurl}]
      | group_by(.from)
      | map({ref: .[0].from, dependsOn: ([.[].to] | unique)})
    )
  }
| [.dependencies[].ref] as $have
| .dependencies += [
    .components[]."bom-ref"
    | select(. as $r | $have | index($r) | not)
    | {ref: ., dependsOn: []}
  ]
