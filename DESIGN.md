# ic-name-service: design brief

The naming layer for apps deployed and verified through ic-git. A name
answers three questions at once: which canister it is, what code that
canister runs, and where that code came from. The service also lists what
exists (the directory). Sibling to ic-git, ic-vote and ic-multisig.

Written 2026-09-24. The opening (sections 1 and 2, and "Version 1", a
proposal) was rewritten 2026-12-09. Built: milestones M0 to M2 (section
10; README). Not deployed.

## 1. The problem

Canister ids (`umobs-yiaaa-aaaab-agyrq-cai`) are not navigable, and the
IC has no platform-level name for a canister. Custom domains exist at
the boundary nodes, but each one needs its own DNS records, and they
give no discovery.

A name on its own is not enough. Earlier name services (ICNS, `.icp`
names, 2022) were a registry plus a browser extension, and they never got
adoption. A name there pointed at a canister and said nothing about what
it ran. The canister's controllers could upgrade it the next day, and the
name would still point there.

What makes a name worth having here is ic-git. A name rests on three
links:

1. **Name to canister.** This service gives it, as a certified answer.
2. **Canister to module hash.** The IC gives it: it certifies the hash of
   the code every canister runs, and anyone can read it.
3. **Module hash and served page to source code.** ic-git gives it. A
   reproducible build ties the hash to a commit, and ic-git's loader and
   extensions check the bytes a page is served with against that commit.

Without the third link, a module hash is a number nobody can map to
source code. With it, a name means "this repo, at this commit, running
now". DNS cannot say that, and neither could the earlier IC name
services.

Goal: a name leads to an app and to proof of what the app runs; a
canister or a tool can look up another canister by name; and the
directory lists what ic-git has deployed, with enough metadata to verify
it.

## 2. What it is and is not

It IS ic-git's naming layer: a resolver plus registry whose names come
from ic-git's `announce` (section 8). A caller asks for a name and gets
the canister id, the repo, the commit, the module hash, and a
certificate. The caller then talks to the target directly. A verifier
checks the announced module hash against the canister's live one: this
repo's `tools/verify` does today, and ic-git's loader and extensions will
once they take names.

It is NOT a general-purpose registry that ic-git happens to feed. Other
deployers can be listed the same way (section 8), but that is a later
option, not a goal.

It is NOT a router, relay or proxy. Nothing passes through it. Forwarding
does not work on the IC anyway: queries cannot make inter-canister calls,
composite queries only reach the same subnet, and upgrading `http_request`
to an update call costs cycles, adds seconds, and breaks asset certification.

It does NOT put names in the browser's address bar. A browser takes that
address only from DNS, and no domain is bought for this (decided
2026-12-09). A name reaches the browser three ways:

- ic-git's loader takes a name;
- ic-git's extensions take a name, including through an address-bar
  keyword (`ic <name>`);
- the redirect link `https://<this-canister>.icp0.io/<name>` works in any
  browser (section 6, stage 1).

After the jump, the address bar shows the app's own
`<canister-id>.icp0.io`. Per-name hostnames (section 6, stage 2) are
parked.

It is NOT a `.icp` top-level domain. No browser resolves that without an
extension.

## Version 1 (proposal, 2026-12-09)

The `register_handle` change below is made. The rest is a proposal,
not yet decided.

**Scope.** Launch with scoped names, `announce`, certified `resolve`, the
directory, and the stage 1 redirect.

Flat names and the Harberger market (section 5) stay built but closed.
`flat_names_open` stays false, which is already its default. Bidding is
the only way a flat name comes into being, so with the flag off none
exist. Revisit flat names if names ever get hostnames: a flat name that
is only a redirect link is a weak reason to pay a tax.

**Handles: one per ic-git instance.** This is what ic-git already does.
Its hook announces every repo of an instance under one configured handle,
so the repo `ic-vote` becomes `<handle>/ic-vote` (ic-git
`crates/authority/src/names.rs`). The first `announce` registers that
handle to the announcing ic-git canister.

Labels need no rule here. ic-git's `create_repo` refuses a label that
another repo holds, and creating a repo costs a fee. So ic-git already
settles squatting and collisions.

- **`register_handle` closes to the public.** Until this change any
  principal could claim any free handle, first come and forever. That
  included the handle an ic-git instance is configured to announce
  under: claimed before its first `announce`, every later `announce`
  failed. In version 1 only the controllers can register a handle, to
  an owner they name (to set one up for a deployer) or to themselves;
  otherwise handles come from `announce`. Done: see `register_handle`.
  No canister ran the open version (none is deployed), so no handle
  claimed under it needs taking back.
- **Names change only through `announce`.** The handle belongs to the
  ic-git canister, and it calls nothing but `announce`, so no name is set
  by hand. A record already shows whether a name was announced: only
  `announce` writes its `deployer` text record (schema 4).
- **Per-tenant handles (`<tenant>/<repo>`) are a later option.** They need
  ic-git to give each tenant a handle name and announce under it. They
  also need `set_handle_deployer`, already built, so a tenant's handle
  accepts ic-git's announcements.
- **Known gap.** A repo owner cannot edit its name's description or tags,
  because only the handle's owner (the ic-git canister) may write text
  records. The directory shows provenance only until ic-git passes repo
  metadata through.

**Code this needs.**

- `register_handle`: controllers only, with an optional owner, checked by
  `tools/smoke-test.sh`. Done.
- Flat names: no change. Keep the flag off.
- README: the stage 1 gateway works at this canister's own
  `<id>.icp0.io`; a custom domain is optional.
- Later, in ic-git: name lookup in `core/verifier.js`, then in the loader
  and the extensions.

## 3. Record model

One canister, one stable-memory map from name to record. Record types are
modelled on DNS because the semantics transfer:

- address:    name -> canister id
- alias:      name -> another name, resolved recursively (bounded depth)
- delegation: a subtree (`*.<zone>`) is owned by another registry canister,
              so zones can be run by others and the hierarchy scales
- text:       key/value metadata: description, tags, repo, commit,
              expected module hash, deployer

Every record also carries: owner principal, created/updated time,
"changed hands at" time, and (flat names only) the Harberger fields in
section 5.

Resolution is a query call. Because plain queries are not certified, the
map is placed behind certified data (a hash tree over entries, signed by
the subnet) so a resolver can verify an answer without trusting the
boundary node or the replica it hit.

## 4. Two namespaces, two products

Scoped names, `<owner>/<name>`, e.g. `alice/ic-git`:
- free, permanent, never for sale
- owned by an account the service already knows (the principal that
  registered the handle, or the ic-git tenant that pushed the repo)
- what verifiers pin to and what other canisters hard-code

Flat names, `ic-git`:
- scarce, first come, marketable
- held under a Harberger tax (section 5)
- resolve by ALIAS to a scoped name, so a sale of a flat name never changes
  what a scoped name means

The scoped name is the identity; the flat name is the vanity handle.

## 5. Harberger tax on flat names

Squatting prevention without an auction or a committee.

- The owner self-assesses a price P.
- Tax accrues continuously at rate r per year on P.
- Anyone can buy the name at P at any time; the seller receives P and the
  buyer becomes owner at their own new assessed price.
- Settle lazily: store P, prepaid balance, last settlement time. Tax due is
  P * r * elapsed, computed on any read or write of the record. No timers.
- When the balance hits zero: grace period, then the name becomes free.
- A free name (first sale, or lapsed) goes to a sealed-bid second-price
  (Vickrey) auction, not first come: commit a hash with a deposit, reveal,
  highest bid wins at the second-highest. The winner's bid becomes their
  assessed price, so bidding high costs tax from then on. Closing is lazy
  (anyone may close an ended auction), in keeping with no timers. The
  market flag gates new bids only.
- Pay in cycles (ICRC-2 approval against the cycles ledger, service pulls).
  The tax then funds the canister's own operation. ICP later if wanted.
- Zero-price names are fine: no tax, takeable for nothing. Set a small
  minimum P to stop free churn.
- Rate: 5-10%/year. Enough that hoarding a hundred names costs real money,
  low enough that one running project does not notice.

The sharp edge is the forced sale: a buyer takes `ic-git` and points it at
a phishing copy. Mitigations: the alias rule above (scoped identity is
untouched), the "changed hands at" field is public, and the verified module
hash on the record is cleared on transfer so the directory shows the name
unverified until it is re-announced.

## 6. Gateway: from redirect to real domains

Stage 2 below is parked (2026-12-09): it needs a DNS zone, and none is
being bought. Names reach the browser through ic-git's verifier and the
stage 1 redirect instead (section 2).

Stage 1, path-based, fully on-chain, works today:
- Register ONE custom domain for this canister (call it `<gateway>`).
- `https://<gateway>/ic-git` -> 302 to `https://<canister-id>.icp0.io/`.
- No wildcard DNS, no off-chain code. Cost: the browser bar ends up showing
  the raw canister URL after the redirect.

Stage 2, per-name custom domains, the ideal:
- For each name, write the DNS records (CNAME to `icp1.io`, `_canister-id`
  TXT, `_acme-challenge` CNAME) and register `ic-git.<gateway>` with the
  boundary nodes as a custom domain OF THE TARGET canister.
- The name stays in the browser bar; traffic never touches this canister.
- The target must list the domain in its `/.well-known/ic-domains`, so it
  has to cooperate.
- Driven by HTTPS outcalls to the DNS provider API and the boundary-node
  registration API, on a timer. The registry stays the source of truth.
- Boundary nodes do not take wildcards, which is why stage 1 is path-based
  rather than subdomain-based.

Stage 1 and stage 2 use the same records; nothing in the registry changes.

## 7. Directory and search

A registry answers "where is X"; search answers "what exists". Same
canister, same data, plus text records per entry: description, tags, repo,
commit, module hash, deployer, last verified. Index is a few maps
(tag -> names, substring over names and descriptions). A separate search
canister only earns its keep at a scale far away.

Anything deployed by git push through ic-git can be listed automatically
with all of that filled in, which gives a directory of verifiable apps
without asking anyone to register.

## 8. Integration with ic-git

Direction of dependency: this repo does not depend on ic-git code. ic-git
gets one small optional hook.

- After a successful install, ic-git calls `announce(repo, commit,
  canister_id, module_hash)` on this canister. ic-git's DeployRecord already
  has commit, target, wasm_sha256 and at_ns; announce is that record.
- This canister trusts the announcement because the CALLER PRINCIPAL is a
  listed deployer (ic-git's canister id), not because of anything in the
  payload. Other deployers can be listed the same way.
- The announcement creates or updates the scoped name under the pushing
  tenant's handle and fills the text records.
- Verification pin: the record carries the expected module hash. A resolver
  can read the target's live module hash from the state tree and refuse to
  route a name whose target no longer matches. A name becomes a pinned,
  verifiable alias rather than a mutable pointer.

This repo is itself deployed by git push through ic-git, verified against
its own record, and then lists itself.

## 9. Build and verification conventions

Same as ic-git: pinned rust toolchain (1.94.1 there), dfx 0.31.0,
ic-cdk 0.20, ic-stable-structures 0.7, reproducible build through a pinned
container with path remapping, `verified.json` recording module hashes per
tag, pure ASCII in messages, comments and docs. Copy the recipe rather than
reinventing it.

## 10. First milestone

M0, resolve and announce:
- records: address, alias, text; scoped names only
- `register_handle`, `set_record`, `resolve` (certified), `announce`
  (caller-gated)
- `http_request`: `/<name>` -> 302, `/api/resolve/<name>` -> JSON
- ic-git hook behind a config flag naming this canister
- reproducible build, verified.json, deployed by git push

M1: directory (text records, tags, `/api/search`).
M2: flat names with the Harberger tax, cycles payment, lazy settlement.
M3: delegation records; stage 2 gateway via HTTPS outcalls (stage 2
parked, section 6).

## 11. Open questions

- Handle allocation for scoped names: principal-registered, ic-git tenant,
  or both? Who arbitrates a handle collision? (Proposed: one handle per
  ic-git instance; see "Version 1".)
- Alias depth limit and loop detection.
- Grace period length. (A lapsed name is auctioned, like a first sale.)
- Which DNS provider for stage 2 (needs an API reachable by HTTPS outcalls
  with a stable response for consensus).
- Whether `resolve` for other canisters should be a plain query (cheap,
  uncertified in-canister) or an update (certified but slow); likely both.
