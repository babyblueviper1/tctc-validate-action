"""validate_action — a reference implementation of kofujimura/tctc-mcp#1's frozen v1 contract
(docs/VALIDATE_ACTION.md), backed by invinoveritas /review for the judgment step.

Scope, honestly stated: this implements the DIRECT-CALL binding path (Semantics 1-2) and the
attestation envelope (invinoveritas.verdict_proof.v1, evm-tx-tuple.v1 artifact) fully. The
ERC-4337 / ERC-6551 wrapper-binding upgrade path (Semantics 3) is NOT implemented here --
`binding.state` for a wrapped call correctly reports "not-attempted" rather than claiming
verified/reduced-confidence coverage this reference doesn't actually have. A real gap, named
plainly, not glossed over.

Binding first, judgment second: this module recomputes the canonical ABI encoding of
intent.function + intent.args and requires byte equality with the sent calldata BEFORE ever
calling the judgment layer. On any mismatch, no judgment call is made -- this is not an
optimization, it's the point of the seam (a check that skips binding can be bypassed without
anyone noticing).
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import requests
from eth_abi import encode as abi_encode
from eth_utils import function_signature_to_4byte_selector, keccak

REVIEW_URL = os.environ.get("INVINOVERITAS_REVIEW_URL", "https://api.babyblueviper.com/review")
REVIEW_BEARER = os.environ.get("INVINOVERITAS_REVIEW_BEARER", "")

# Chain-key -> chainId. Extend as needed; an unresolvable chain key is a not-attempted binding,
# never a guess.
CHAIN_IDS = {
    "mainnet": 1,
    "sepolia": 11155111,
    "base": 8453,
    "base-sepolia": 84532,
    "arbitrum": 42161,
    "optimism": 10,
}

_ABI_TYPE_KEYWORDS = ("uint", "int", "address", "bool", "bytes", "string", "fixed", "ufixed")


def _jcs_bytes(value: Any) -> bytes:
    """Restricted RFC 8785-shaped JCS -- object depth here is simple (int/str/list/dict only,
    no floats), same construction as scripts/conformance_registry_run.py's _jcs_bytes, kept
    independent (not imported) so this reference has zero dependency on the invinoveritas repo
    beyond the /review HTTP call itself."""
    def ser(v):
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, str):
            return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
        if isinstance(v, list):
            return "[" + ",".join(ser(x) for x in v) + "]"
        if isinstance(v, dict):
            return "{" + ",".join(
                f"{ser(k)}:{ser(v[k])}" for k in sorted(v, key=lambda s: s.encode("utf-16-be"))
            ) + "}"
        raise TypeError(f"unsupported type in JCS preimage: {type(v).__name__}")
    return ser(value).encode("utf-8")


def _parse_signature(function_sig: str) -> tuple[str, list[str]]:
    """'safeMint(address)' -> ('safeMint', ['address'])."""
    name, _, rest = function_sig.partition("(")
    types_str = rest.rsplit(")", 1)[0]
    types = [t.strip() for t in types_str.split(",") if t.strip()]
    return name, types


def _coerce_arg(t: str, v: Any) -> Any:
    """JSON -> Python type eth_abi expects for a given ABI type. Minimal, explicit -- no
    guessing across types this reference doesn't handle."""
    if t.startswith("uint") or t.startswith("int"):
        return int(v, 0) if isinstance(v, str) else int(v)
    if t == "address":
        return v
    if t == "bool":
        return bool(v)
    if t.startswith("bytes") and t != "bytes":
        return bytes.fromhex(v[2:] if v.startswith("0x") else v)
    if t == "bytes":
        return bytes.fromhex(v[2:] if v.startswith("0x") else v)
    if t == "string":
        return v
    raise ValueError(f"unsupported ABI type in this reference: {t!r}")


def recompute_calldata(function_sig: str, args: list[Any]) -> str:
    """Canonical ABI encoding: 4-byte selector + abi.encode(args), matching Semantics 1's
    'no decode heuristics, no equivalent-encodings ambiguity' requirement -- a pure recompute."""
    name, types = _parse_signature(function_sig)
    selector = function_signature_to_4byte_selector(function_sig)
    coerced = [_coerce_arg(t, a) for t, a in zip(types, args)]
    encoded = abi_encode(types, coerced) if types else b""
    return "0x" + (selector + encoded).hex()


def validate_action(request: dict) -> dict:
    intent = request["intent"]
    calldata = request["calldata"]
    context = request.get("context", {})

    chain_key = intent["chain"]
    chain_id = CHAIN_IDS.get(chain_key)
    if chain_id is None:
        return {
            "verdict": "deny",
            "failureClass": "BINDING_MISMATCH",
            "binding": {"state": "not-attempted", "gap": f"unresolvable chain key {chain_key!r}",
                        "recomputedCalldata": None},
            "reasons": [f"chain key {chain_key!r} not in this reference's CHAIN_IDS map"],
            "attestation": {},
        }

    try:
        recomputed = recompute_calldata(intent["function"], intent.get("args", []))
    except Exception as e:
        return {
            "verdict": "deny",
            "failureClass": "BINDING_MISMATCH",
            "binding": {"state": "not-attempted", "gap": f"recompute failed: {e}",
                        "recomputedCalldata": None},
            "reasons": [f"could not recompute canonical calldata: {e}"],
            "attestation": {},
        }

    sent = calldata.lower()
    matches = recomputed.lower() == sent

    # Wrapper detection: if it doesn't match the direct call, this MIGHT be a wrapped call
    # (ERC-4337 / ERC-6551). This reference does not implement the wrapper-binding upgrade
    # (Semantics 3) -- it reports the gap honestly rather than claiming coverage it lacks.
    if not matches:
        return {
            "verdict": "deny",
            "failureClass": "BINDING_MISMATCH",
            "binding": {
                "state": "not-attempted",
                "gap": "sent calldata does not match the direct-call recompute; this reference "
                       "does not implement ERC-4337/ERC-6551 wrapper-binding (Semantics 3) -- "
                       "a real gap, not a silent pass",
                "recomputedCalldata": recomputed,
            },
            "reasons": ["calldata does not byte-match the canonical encoding of "
                        "intent.function + intent.args (direct-call path only in this "
                        "reference; wrapped calls are not-attempted, not verified)"],
            "attestation": {},
        }

    # Binding verified (direct-call path). Build the full transaction-tuple artifact per spec
    # and hand it to invinoveritas /review for the judgment step.
    # Hex fields are lowercased before JCS (kofujimura/tctc-mcp@6c4a42d pins this at the spec
    # level, found via independent re-verification 2026-07-16): the binding compare above is
    # already case-insensitive, but the JCS preimage previously embedded target/calldata as-sent
    # -- uppercase-hex calldata would bind correctly yet hash differently from the lowercase
    # form. Pinning both hex fields to lowercase here matches the spec's pinned preimage shape.
    tuple_obj = {
        "chainId": chain_id,
        "target": intent["target"].lower(),
        "value": intent["value"],
        "calldata": calldata.lower(),
    }
    artifact_str = _jcs_bytes(tuple_obj).decode("utf-8")
    artifact_hash_local = hashlib.sha256(artifact_str.encode("utf-8")).hexdigest()

    review_resp = _call_review(artifact_str, context)

    review_verdict = review_resp.get("verdict", "reject")
    allow = review_verdict in ("approve", "approve_with_concerns")
    reasons = [i.get("description", "") for i in review_resp.get("issues", []) if i.get("description")]
    if not reasons and review_resp.get("summary"):
        reasons = [review_resp["summary"]]

    proof = review_resp.get("proof", {}).get("proof_payload", {})
    # Sanity: confirm /review's own artifact_hash matches our local recompute -- if it doesn't,
    # something is wrong with either side's JCS and this must not silently proceed as verified.
    server_hash = proof.get("artifact_hash", "")
    if server_hash and server_hash != artifact_hash_local:
        return {
            "verdict": "deny",
            "failureClass": "BINDING_MISMATCH",
            "binding": {"state": "not-attempted",
                        "gap": "local artifact_hash and /review's own artifact_hash disagree "
                               "-- JCS construction mismatch, refusing to proceed",
                        "recomputedCalldata": recomputed},
            "reasons": [f"local={artifact_hash_local} server={server_hash}"],
            "attestation": {},
        }

    return {
        "verdict": "allow" if allow else "deny",
        "failureClass": None if allow else "POLICY_DENIED",
        "binding": {
            "state": "verified",
            "gap": None,
            "recomputedCalldata": recomputed,
        },
        "reasons": reasons,
        "attestation": {
            **proof,
            "artifact_type": "evm-tx-tuple.v1",
        },
    }


def _call_review(artifact_str: str, context: dict) -> dict:
    if not REVIEW_BEARER:
        raise RuntimeError("INVINOVERITAS_REVIEW_BEARER not set -- refusing to call /review "
                            "unauthenticated rather than silently degrading judgment")
    # /review's own artifact_type is a fixed enum (code_diff/patch/shell_command/plan/
    # config_change/analysis/agent_output/trade/onchain_action/sanctions_screening/general) --
    # "evm-tx-tuple.v1" is NOT one of them (confirmed live, not assumed). "onchain_action" is
    # the correct semantic match for the OUTBOUND call. The spec's own artifact_type label
    # ("evm-tx-tuple.v1") belongs only in the RETURNED attestation, which validate_action()
    # overrides separately after this call returns -- the two are different namespaces
    # (invinoveritas's internal classification vs. this seam's spec-defined artifact type) and
    # must not be conflated.
    # /review's `context` field is a plain string, not an object (confirmed live, 422 on a
    # nested dict) -- fold the relevant bits into a short descriptive string instead.
    context_str = "seam=validate_action(kofujimura/tctc-mcp#1)" + (
        f" agent={context['agent']}" if context.get("agent") else ""
    ) + (f" sessionId={context['sessionId']}" if context.get("sessionId") else "")
    resp = requests.post(
        REVIEW_URL,
        headers={"Authorization": f"Bearer {REVIEW_BEARER}", "Content-Type": "application/json"},
        json={"artifact": artifact_str, "artifact_type": "onchain_action", "sign": True,
              "context": context_str},
        timeout=20,
    )
    resp.raise_for_status()
    return resp.json()
