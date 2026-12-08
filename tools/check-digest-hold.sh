#!/usr/bin/env bash
# Is the hold on sha2 0.10 still needed?
#
#   tools/check-digest-hold.sh
#
# sha2 0.11 is out, and Dependabot is told not to propose it
# (.github/dependabot.yml). The reason is not this repo's code: it is that
# other crates in the graph still require sha2 0.10 (ic_principal through
# candid, ic-certification, ic-auction), so taking the bump puts two copies
# of sha2, digest, block-buffer and crypto-common in the module, which the
# dependency gate refuses (deny.toml, bans). ic-git and ic-vote hold the
# same crate for the same reason.
#
# What is in the way is not always reachable by a compatible update: a
# crate can be held on an older line as a direct dependency, and ic-auction
# is this project's own crate, which moves only with its own release. So
# the question asked here is the widest one: with EVERY direct dependency
# at its latest release, is there one sha2 in the graph? This makes that
# bump in a throwaway copy of the workspace, resolves it, and reads the
# result:
#
#   exit 0   still held. Even at the latest of everything, something
#            requires the old sha2; the crates that do are named. Nothing
#            to do.
#   exit 1   the hold can be lifted: one sha2 in the graph. The
#            requirements that had to move are printed, with whether the
#            canister tests pass on them as they are. This is the exit the
#            scheduled workflow (digest-hold-watch.yml) turns into a red
#            run and an email: the failure is the news.
#   exit 2   the check itself could not run. Read the output.
#
# Taken from ic-vote's tools/check-digest-hold.sh, which asks the same
# question of its poll canister.
#
# Needs the network (the latest releases are read from crates.io's index,
# and cargo resolves against it) and node (to read the index and cargo
# metadata). Touches nothing in this tree: the copy, its lockfile and its
# target directory are under a temporary directory that is removed on
# exit.
set -euo pipefail
cd "$(dirname "$0")/.."

# The crate whose duplication is the question. digest, block-buffer and
# crypto-common follow it.
probe=sha2
package=name_canister

say() { printf '\n== %s\n' "$*"; }
broken() { echo "CHECK BROKEN: $*" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export CARGO_TARGET_DIR="$tmp/target"
ws="$tmp/ws"

# Versions of a crate in the graph the module is built from: the wasm32
# target, no dev-dependencies -- the graph deny.toml looks at. Oldest
# first, by version and not by text (v0.9 before v0.10).
versions_of() {
  (cd "$ws" && cargo tree --locked --target wasm32-unknown-unknown \
      -e normal,build --prefix none --format '{p}') \
    | awk -v c="$1" '$1 == c { print $2 }' | sort -u -V
}

# The newest stable release of a crate: not yanked, not a pre-release.
# Read from crates.io's sparse index, the file cargo itself resolves
# against. `cargo search` will not do: it prints the newest version of any
# kind (rustls-webpki 0.104.0-alpha.9 over 0.103.x, 2026-12-08), so an
# alpha on the new sha2 would read as the hold lifting.
latest_stable() {
  node -e '
    const name = process.argv[1].toLowerCase();
    const path = name.length <= 2 ? `${name.length}/${name}`
      : name.length === 3 ? `3/${name[0]}/${name}`
      : `${name.slice(0, 2)}/${name.slice(2, 4)}/${name}`;
    const key = (v) => v.split(".").map(Number);
    const newer = (a, b) => {
      const x = key(a), y = key(b);
      for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
      return false;
    };
    fetch(`https://index.crates.io/${path}`)
      .then(async (r) => {
        if (!r.ok) throw new Error(`index.crates.io answered ${r.status} for ${name}`);
        let best = null;
        for (const line of (await r.text()).split("\n")) {
          if (!line) continue;
          const e = JSON.parse(line);
          const v = e.vers.split("+")[0];
          if (e.yanked || v.includes("-")) continue;
          if (best === null || newer(v, best)) best = v;
        }
        if (best === null) throw new Error(`no stable release of ${name} on crates.io`);
        console.log(best);
      })
      .catch((err) => { console.error(err.message); process.exit(1); });
  ' "$1"
}

say "copy the workspace"
git ls-files -z Cargo.toml Cargo.lock rust-toolchain.toml canisters \
  | while IFS= read -r -d '' f; do
      mkdir -p "$ws/$(dirname "$f")"
      cp "$f" "$ws/$f"
    done
[ -f "$ws/canisters/names/Cargo.toml" ] || broken "no canisters/names/Cargo.toml in the copy"

# The hold only means something while the committed graph is on one sha2.
before="$(versions_of "$probe")" || broken "cargo tree failed on the committed graph"
[ -n "$before" ] || broken "no $probe in the committed graph"
[ "$(printf '%s\n' "$before" | wc -l | tr -d ' ')" = 1 ] \
  || broken "the committed graph already carries more than one $probe: $(printf '%s' "$before" | tr '\n' ' ')"

say "every direct dependency to its latest release"
# Direct dependencies and their requirements, from the manifest as cargo
# reads it. Fields are tab-separated: name, requirement. A renamed or
# target-specific dependency is refused rather than bumped wrong: the
# `cargo add` below would add a second, plain entry beside it.
deps="$(cd "$ws" && cargo metadata --locked --no-deps --format-version 1 \
  | node -e '
      const m = JSON.parse(require("fs").readFileSync(0, "utf8"));
      const p = m.packages.find((p) => p.name === process.argv[1]);
      if (!p) process.exit(3);
      for (const d of p.dependencies) {
        if (d.kind !== null) continue;
        if (d.rename || d.target) {
          console.error(`${d.name} is renamed or target-specific; this script bumps neither`);
          process.exit(4);
        }
        console.log(d.name + "\t" + d.req);
      }
    ' "$package")" || broken "could not read $package's dependencies"
[ -n "$deps" ] || broken "$package has no dependencies, which is not this repo"

while IFS=$'\t' read -r name req; do
  latest="$(latest_stable "$name" 2>"$tmp/latest.err")" \
    || { cat "$tmp/latest.err" >&2; broken "could not read the latest stable release of $name"; }
  (cd "$ws" && cargo add -q -p "$package" "$name@$latest" 2>"$tmp/add.err") \
    || { cat "$tmp/add.err" >&2; broken "cargo add $name@$latest failed"; }
  printf '  %-22s %-8s -> %s\n' "$name" "$req" "$latest"
done <<EOF
$deps
EOF

say "resolve"
(cd "$ws" && cargo update -q 2>"$tmp/resolve.err") \
  || { cat "$tmp/resolve.err" >&2; broken "cargo could not resolve the bumped manifest"; }
after="$(versions_of "$probe")" || broken "cargo tree failed on the resolved graph"
[ -n "$after" ] || broken "no $probe in the resolved graph"
count="$(printf '%s\n' "$after" | wc -l | tr -d ' ')"
echo "  $probe in the module's graph: $(printf '%s' "$after" | tr '\n' ' ')"

if [ "$count" -gt 1 ]; then
  say "still held"
  old="$(printf '%s\n' "$after" | head -1)"
  echo "With everything at its latest release, these are still on $probe ${old#v}:"
  (cd "$ws" && cargo tree --locked --target wasm32-unknown-unknown \
      -e normal,build -i "$probe@${old#v}" --depth 1 --prefix none --format '{p}') \
    | sed 's/ (.*//' | awk -v c="$probe" 'NF && $1 != c' | sort -u | sed 's/^/  /' \
    || broken "cargo tree could not name what is on $probe ${old#v}"
  echo ""
  echo "The hold stays until each of them has a release on the new $probe."
  echo "Nothing to do."
  exit 0
fi

say "one $probe in the graph; canister tests on it"
if (cd "$ws" && cargo test --locked -q -p "$package" >"$tmp/test.log" 2>&1); then
  tests="pass as the code stands"
else
  tail -40 "$tmp/test.log"
  tests="FAIL as the code stands (above): the migration needs code changes"
fi

say "THE HOLD CAN BE LIFTED"
cat <<MSG
With every direct dependency at its latest release, one $probe is left in
the graph (${after}). The canister tests $tests.

To lift it:

  1. canisters/names/Cargo.toml: move the requirements listed above under
     "every direct dependency" (not all of them need to move; find the
     smallest set that leaves one $probe).
  2. cargo update, then cargo test -p name_canister, cargo deny check and
     tools/smoke-test.sh.
  3. .github/dependabot.yml: remove the sha2 entry from \`ignore\`.
  4. Delete tools/check-digest-hold.sh and
     .github/workflows/digest-hold-watch.yml, and the line about them in
     deny.toml.

It is a new Cargo.lock, so a new module hash: a release staged with
tools/stage-artifact.sh, pushed to ic-git, and recorded in verified.json.
Coordinate with ic-git and ic-vote, which hold the same crate for the same
reason.
MSG
exit 1
