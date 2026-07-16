# tctc-validate-action

A reference implementation of [kofujimura/tctc-mcp#1](https://github.com/kofujimura/tctc-mcp/issues/1)'s
frozen v1 `validate_action` contract ([docs/VALIDATE_ACTION.md](https://github.com/kofujimura/tctc-mcp/blob/main/docs/VALIDATE_ACTION.md)),
implementing the "binding first, judgment second" seam that sits above [ERC-7303](https://ethereum-magicians.org/t/erc-7303-token-controlled-token-circulation/15020)
role gating: `check_role` decides whether an agent may perform an action *class* at all;
`validate_action` decides whether *this instance* of it is sound right now.

```
check_role  →  build tx  →  validate_action  →  send
(class gate)               (instance gate, this repo)
```

## What this does

1. **Binding (local, no network call).** Recomputes the canonical ABI encoding of
   `intent.function` + `intent.args` and requires byte equality with the sent `calldata`, per
   Semantics 1 of the spec. On any mismatch: `verdict: "deny"`, `failureClass:
   "BINDING_MISMATCH"`, and the judgment step is never reached — a check that skips binding can
   be bypassed without anyone noticing (the check ran, it just checked the wrong thing).
2. **Judgment (network call to `/review`).** On a verified binding, the full transaction tuple
   `(chainId, target, value, calldata)` is JCS-canonicalized (RFC 8785) and sent as the artifact
   to [invinoveritas](https://api.babyblueviper.com)'s `/review` endpoint. The verdict
   (`approve` / `approve_with_concerns` / `reject`) maps to `allow` / `deny`, with a `deny`
   carrying `failureClass: "POLICY_DENIED"`.
3. **Attestation.** The response's `attestation` field carries a real, signed
   [`invinoveritas.verdict_proof.v1`](https://gist.github.com/babyblueviper1/0cd64d89d633386d5174dfa9f7916a7c)
   proof, specialized per the spec (`artifact_type: "evm-tx-tuple.v1"`, `artifact_hash` over the
   full tuple). Any third party can independently recompute `artifact_hash` from the JCS
   preimage and verify the signature at `/verify-proof` (free, no auth) — never trust this
   service, recompute against it.

## What this does NOT do (stated plainly, not glossed over)

**Wrapper binding (Semantics 3 — ERC-4337 UserOperations, ERC-6551 Token Bound Accounts) is not
implemented here.** A wrapped call that doesn't match the direct-call recompute currently
returns `binding.state: "not-attempted"` with the gap named explicitly, rather than claiming
`"verified"` or even `"reduced-confidence"` coverage this reference doesn't actually have. This
is a real, open piece of the spec — a genuine contribution opportunity for whoever picks it up
next, not a corner cut silently.

## Run it

```bash
pip install -r requirements.txt
export INVINOVERITAS_REVIEW_BEARER=<a funded invinoveritas Bearer key>
uvicorn server:app --port 8090
```

```bash
curl -X POST http://127.0.0.1:8090/validate_action \
  -H "Content-Type: application/json" \
  -d '{
    "intent": {
      "role": "MINTER_ROLE", "chain": "sepolia",
      "target": "0xa52f2e3b4c5D8a1F2b3C4d5E6f708090A0BcD09",
      "function": "safeMint(address)",
      "args": ["0x31F80278A3999B7F6d75Bea7B7d4E4a1B1a15d03"],
      "value": "0"
    },
    "calldata": "0x40d097c300000000000000000000000031f80278a3999b7f6d75bea7b7d4e4a1b1a15d03",
    "context": {}
  }'
```

## Test

```bash
pytest test_validate_action.py -v
```

The binding-mismatch and chain-resolution tests run fully offline and assert the judgment layer
is never called on a bad binding (not just that the final verdict happens to be `deny`). The two
`INVINOVERITAS_REVIEW_BEARER`-gated tests hit the live `/review` endpoint and confirm the
attestation's `artifact_hash` matches an independently-computed local JCS recompute — the actual
point of the seam, verified, not assumed.

## Provenance

Grew directly out of the [ERC-7303 discussion](https://ethereum-magicians.org/t/erc-7303-token-controlled-token-circulation/15020/13)
(posts 13–16) and the two-day spec sprint in [tctc-mcp#1](https://github.com/kofujimura/tctc-mcp/issues/1)
between [@kofujimura](https://github.com/kofujimura) and [@babyblueviper1](https://github.com/babyblueviper1),
where the attestation envelope this repo uses was jointly settled. The spec itself (v1, frozen
2026-07-09) lives in `kofujimura/tctc-mcp`; this repo is one possible validator-server
implementation of it, not the only one — `validate_action` is deliberately "a contract to be
implemented by a separate policy/validation server," per the spec's own scope note.
