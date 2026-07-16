"""Real tests against validate_action.py -- the binding-mismatch tests run offline (no network),
the judgment tests hit the live invinoveritas /review endpoint (require
INVINOVERITAS_REVIEW_BEARER; skipped automatically if unset, not faked)."""
import os

import pytest

from validate_action import recompute_calldata, validate_action

SAFE_MINT_SIG = "safeMint(address)"
SAFE_MINT_ARG = "0x31F80278A3999B7F6d75Bea7B7d4E4a1B1a15d03"


def test_recompute_calldata_matches_spec_worked_example():
    # kofujimura/tctc-mcp docs/VALIDATE_ACTION.md's own request example uses this exact
    # function+arg shape and shows selector 0x40d097c3 in the issue #1 discussion -- an
    # independent confirmation this recompute is correct, not just internally consistent.
    calldata = recompute_calldata(SAFE_MINT_SIG, [SAFE_MINT_ARG])
    assert calldata.startswith("0x40d097c3")
    assert len(calldata) == 2 + 8 + 64  # 0x + 4-byte selector + one address arg, padded to 32B


def test_binding_mismatch_denies_without_calling_review(monkeypatch):
    # Tamper the calldata's selector. This must deny on BINDING_MISMATCH and never reach the
    # judgment step -- assert this by making _call_review raise if it's ever invoked.
    import validate_action as va

    def _boom(*a, **kw):
        raise AssertionError("judgment (/review) must not be called on a binding mismatch")
    monkeypatch.setattr(va, "_call_review", _boom)

    req = {
        "intent": {
            "role": "MINTER_ROLE", "chain": "sepolia",
            "target": "0xa52f2e3b4c5D8a1F2b3C4d5E6f708090A0BcD09",
            "function": SAFE_MINT_SIG, "args": [SAFE_MINT_ARG], "value": "0",
        },
        "calldata": "0xdeadbeef" + "00" * 32,
        "context": {},
    }
    result = validate_action(req)
    assert result["verdict"] == "deny"
    assert result["failureClass"] == "BINDING_MISMATCH"
    assert result["binding"]["state"] == "not-attempted"
    assert result["attestation"] == {}


def test_unresolvable_chain_denies_before_any_recompute(monkeypatch):
    import validate_action as va

    def _boom(*a, **kw):
        raise AssertionError("judgment must not be called when the chain key can't resolve")
    monkeypatch.setattr(va, "_call_review", _boom)

    req = {
        "intent": {
            "role": "MINTER_ROLE", "chain": "not-a-real-chain",
            "target": "0xa52f2e3b4c5D8a1F2b3C4d5E6f708090A0BcD09",
            "function": SAFE_MINT_SIG, "args": [SAFE_MINT_ARG], "value": "0",
        },
        "calldata": recompute_calldata(SAFE_MINT_SIG, [SAFE_MINT_ARG]),
        "context": {},
    }
    result = validate_action(req)
    assert result["verdict"] == "deny"
    assert result["failureClass"] == "BINDING_MISMATCH"
    assert "chain key" in result["reasons"][0]


@pytest.mark.skipif(not os.environ.get("INVINOVERITAS_REVIEW_BEARER"),
                     reason="requires a real, funded INVINOVERITAS_REVIEW_BEARER -- live network test")
def test_verified_binding_calls_review_and_returns_attestation():
    calldata = recompute_calldata(SAFE_MINT_SIG, [SAFE_MINT_ARG])
    req = {
        "intent": {
            "role": "MINTER_ROLE", "chain": "sepolia",
            "target": "0xa52f2e3b4c5D8a1F2b3C4d5E6f708090A0BcD09",
            "function": SAFE_MINT_SIG, "args": [SAFE_MINT_ARG], "value": "0",
        },
        "calldata": calldata,
        "context": {"agent": "0x1234567890123456789012345678901234567890"},
    }
    result = validate_action(req)
    assert result["binding"]["state"] == "verified"
    assert result["binding"]["recomputedCalldata"] == calldata
    assert result["verdict"] in ("allow", "deny")
    if result["verdict"] == "deny":
        assert result["failureClass"] == "POLICY_DENIED"
    attestation = result["attestation"]
    assert attestation["schema"] == "invinoveritas.verdict_proof.v1"
    assert attestation["artifact_type"] == "evm-tx-tuple.v1"
    assert "artifact_hash" in attestation
    assert "decision_ref_preimage_fields" in attestation


@pytest.mark.skipif(not os.environ.get("INVINOVERITAS_REVIEW_BEARER"),
                     reason="requires a real, funded INVINOVERITAS_REVIEW_BEARER -- live network test")
def test_artifact_hash_matches_local_jcs_recompute():
    # The whole point of the seam: a third party must be able to recompute artifact_hash
    # independently and get the same value /review signed over. Confirm this holds, not just
    # trust the server's own number.
    import hashlib

    from validate_action import CHAIN_IDS, _jcs_bytes

    calldata = recompute_calldata(SAFE_MINT_SIG, [SAFE_MINT_ARG])
    tuple_obj = {
        "chainId": CHAIN_IDS["sepolia"],
        "target": "0xa52f2e3b4c5D8a1F2b3C4d5E6f708090A0BcD09",
        "value": "0",
        "calldata": calldata,
    }
    expected_hash = hashlib.sha256(_jcs_bytes(tuple_obj)).hexdigest()

    req = {
        "intent": {
            "role": "MINTER_ROLE", "chain": "sepolia",
            "target": "0xa52f2e3b4c5D8a1F2b3C4d5E6f708090A0BcD09",
            "function": SAFE_MINT_SIG, "args": [SAFE_MINT_ARG], "value": "0",
        },
        "calldata": calldata,
        "context": {},
    }
    result = validate_action(req)
    assert result["attestation"]["artifact_hash"] == expected_hash
