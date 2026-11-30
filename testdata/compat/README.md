Compatibility fixtures (used by compat_test.go):

- `v01_signed.mseal.json` — the demo IDOR guard (legacy `path_prefix` route, no `match`),
  signed by a murk-seal **v0.1.0** binary built from tag commit 6536031. v0.2 must load it
  and behave unchanged.
- `v02_segment.mseal.json` — the same guard with `"match": "segment"`, signed by v0.2 with
  the same key. A v0.1.0 binary rejects it (`bundle signature verification failed`), i.e.
  it fails closed instead of running with prefix semantics.
- `v01_operator.pub` — the public key for both (the private key was discarded).

The files use a `.json` suffix because `*.mseal` is git-ignored outside the demo bundle.
