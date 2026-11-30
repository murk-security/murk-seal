`prove` fixtures used by prove_test.go. Each directory holds:

- `seal.json`: how the test builds the bundle (`template` + `params`, or `wasm: demo_idor`),
  its `routes`, optional `jwt_secret`, and the expected outcome (`expect: pass|fail` plus
  `expect_failures`: case id -> reason substring);
- `cases.json`: the recorded cases in the `murk.seal.prove/v1` format, exactly what the
  runner passes to `murk-seal prove --cases`.

The `defect*` fixtures reproduce the Seal functional-test defects as proof FAILURES (and,
where applicable, their fixed counterparts as passes).
