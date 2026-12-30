from __future__ import annotations

import json
import os
import subprocess
import sys
from base64 import urlsafe_b64decode
from datetime import UTC, datetime
from pathlib import Path

import pytest

from limitless_library.catalog import LocalCatalog
from limitless_library.contracts import canonical_json_bytes, load_json, sha256_json, without
from limitless_library.mcp_protocol import modern_metadata
from limitless_library.mcp_server import (
    ATTRIBUTED_TOOL_NAME,
    OBJECTIVE_TOOL_NAME,
    REGISTER_METHOD_TOOL_NAME,
    _dispatcher,
)
from limitless_library.method_capture import CapturedMethodCatalog, MethodCaptureError, register_method
from limitless_library.method_projection import project_method_capsule
from limitless_library.objective_query import (
    ObjectiveQueryEngine,
    ObjectiveQueryError,
    load_query_record,
    validate_objective_result,
)
from limitless_library.query_policy import (
    QueryPolicyError,
    default_query_policy,
    load_query_policy,
    resolve_receivers,
    save_query_policy,
)
from limitless_library.service_connector import ServiceConnector, ServiceHttpResponse, ServiceProfile, VerifiedService
from limitless_library.service_contracts import build_service_query_result, validate_service_query
from limitless_library.service_identity import InstallationSigner

ROOT = Path(__file__).parents[1]
AT = datetime(2026, 8, 20, 22, 0, 30, tzinfo=UTC)


def capture(store: Path, *, title: str = "Verify observed adoption") -> dict:
    return register_method(
        store,
        {
            "title": title,
            "taskKind": "receiver-verification",
            "method": load_json(ROOT / "examples/publication/method.json"),
            "observedOutcome": "The receiver observed the component in use.",
            "platform": "any",
        },
    )


def engine(tmp_path: Path, *, connector_factory=None, catalog: LocalCatalog | None = None) -> ObjectiveQueryEngine:
    options = {"connector_factory": connector_factory} if connector_factory is not None else {}
    return ObjectiveQueryEngine(
        CapturedMethodCatalog(catalog or LocalCatalog.empty(tmp_path / "catalog"), tmp_path / "methods"),
        policy_path=tmp_path / "query-policy.json",
        state_dir=tmp_path / "queries",
        now=lambda: AT.isoformat().replace("+00:00", "Z"),
        **options,
    )


def no_service():
    raise AssertionError("local selection must not connect to the service")


def test_oversized_utf8_policy_cannot_replace_a_usable_saved_policy(tmp_path: Path) -> None:
    path = tmp_path / "query-policy.json"
    policy = default_query_policy()
    save_query_policy(path, policy)
    original = path.read_bytes()
    large = {
        **policy,
        "localReceiver": {"constraints": [f"{index:02d}" + "界" * 198 for index in range(32)], "toolchain": {}},
    }
    with pytest.raises(QueryPolicyError, match="byte limit"):
        save_query_policy(path, large)
    assert path.read_bytes() == original
    assert load_query_policy(path) == policy


def test_objective_uses_private_capture_and_keeps_a_recoverable_local_binding(tmp_path: Path) -> None:
    captured = capture(tmp_path / "methods")
    view = engine(tmp_path, connector_factory=no_service).check({"objective": "Verify observed adoption"})
    assert view["origin"] == "local" and view["treatment"] == "source-free-method"
    assert view["coverage"] == {"local": "complete", "service": "disabled", "continuation": "available"}
    assert view["nextAction"] == "apply-method-and-check"
    assert view["assurance"]["outcome"] == "not-asserted"
    validate_objective_result(view)
    saved = load_query_record(tmp_path / "queries", view["queryRef"])
    assert saved["objective"] == "Verify observed adoption"
    assert saved["localMatch"]["decision"]["selected"]["capsule"]["id"].endswith(captured["methodRef"][7:])
    assert saved["serviceQuery"] is saved["serviceResult"] is None
    assert next((tmp_path / "queries").glob("query-*.json")).stat().st_mode & 0o077 == 0
    assert not (tmp_path / "query-policy.json").exists()


def test_explicit_recheck_preserves_both_revisions_and_each_observation(tmp_path: Path):
    original = load_json(ROOT / "examples/remember.json")
    edited = {**original, "method": {**original["method"], "limitations": ["Use after review only."]}}
    repeated = {**edited, "observedOutcome": "A second review confirmed the expected patch."}
    args = {"objective": original["title"]}
    for index, item in enumerate((original, edited)):
        root = tmp_path / str(index)
        register_method(root / "methods", item)
        assert engine(root).check(args)["reason"] == "matched-local"

    store = tmp_path / "methods"
    client = engine(tmp_path, connector_factory=no_service)
    refs = [register_method(store, item)["methodRef"] for item in (edited, repeated)]
    assert client.check(args)["reason"] == "matched-local"
    refs.append(register_method(store, original)["methodRef"])
    assert client.check(args)["selection"] is None
    before = {path: path.read_bytes() for path in store.glob("*/*.json")}
    for ref in refs:
        result = client.check(args, method_ref=ref)
        assert result["selection"]["reference"] == "offer:captured." + ref[7:]
        record = load_query_record(tmp_path / "queries", result["queryRef"])
        assert record["requestedMethodRef"] == ref
        assert record["serviceQuery"] is record["serviceResult"] is None
    assert client.check(args)["selection"] is None
    assert {path: path.read_bytes() for path in store.glob("*/*.json")} == before


def test_recheck_cannot_widen_search_or_skip_policy(tmp_path: Path):
    store = tmp_path / "methods"
    ref = capture(store)["methodRef"]
    other = capture(store, title="Restore subtitle timing")["methodRef"]
    policy = {**default_query_policy(), "executionMode": "service"}
    client = engine(tmp_path, connector_factory=no_service)
    args = {"objective": "Observed adoption"}
    save_query_policy(tmp_path / "query-policy.json", policy)
    assert client.check(args, method_ref=ref)["coverage"]["service"] == "disabled"
    assert client.check({"objective": "Restore subtitle timing"}, method_ref=ref)["selection"] is None
    for change in ({"tenantScopes": ["public"]}, {"requestedUses": ["development"]}):
        save_query_policy(tmp_path / "query-policy.json", {**policy, **change})
        denied = client.check(args, method_ref=ref)
        assert denied["selection"] is None and denied["coverage"]["service"] == "disabled"
    with pytest.raises(ObjectiveQueryError):
        client.check({**args, "methodRef": ref})
    (store / ref[7:] / "method.json").write_text("{}")
    (store / other[7:] / "publication.json").write_text("{}")
    for invalid in (ref, other, "method:" + "0" * 64, "../another", ""):
        with pytest.raises(MethodCaptureError):
            client.check(args, method_ref=invalid)


@pytest.mark.parametrize("objective", ["Verify monitor wake", "Check network drivers", "Update package signing"])
def test_incidental_action_words_do_not_select_unrelated_guidance(tmp_path: Path, objective: str) -> None:
    capture(tmp_path / "methods")
    view = engine(tmp_path, connector_factory=no_service).check({"objective": objective})
    assert view["treatment"] == "abstain" and view["selection"] is None


def test_new_route_finds_relevant_lower_priority_work_without_changing_legacy_selection(tmp_path: Path) -> None:
    catalog_root = tmp_path / "catalog"
    for name, title, priority in (
        ("unrelated", "Database transactions", 900),
        ("related", "Symlink record safety", 100),
    ):
        directory = catalog_root / name
        directory.mkdir(parents=True)
        capsule = project_method_capsule(
            capsule_id="capsule:" + name,
            offer_id="offer:" + name,
            version="1.0.0",
            title=title,
            task_kind="operational-safety",
            method={
                "summary": title,
                "steps": ["Apply the stated procedure."],
                "verification": ["The receiver's checks pass."],
            },
            compatibility={"constraints": [], "toolchain": {}},
            priority=priority,
        )
        (directory / "capsule.json").write_bytes(canonical_json_bytes(capsule))
    catalog = LocalCatalog(catalog_root)
    request = {
        "schemaVersion": "limitless.query/0.1",
        "objective": "Symlink record safety",
        "taskKind": "operational-safety",
        "receiver": {"constraints": [], "toolchain": {}},
        "requestedUse": "instantiate",
        "tenantScope": "private",
        "evaluatedAt": AT.isoformat(),
    }
    assert catalog.query(request)["decision"] == "abstain"
    view = engine(tmp_path, catalog=catalog, connector_factory=no_service).check({"objective": request["objective"]})
    assert view["selection"]["reference"] == "offer:related"
    saved = load_query_record(tmp_path / "queries", view["queryRef"])
    catalog.validate_decision(saved["localMatch"]["decision"], request=saved["localMatch"]["request"])


def test_exact_selection_requires_configured_receiver_and_does_not_install(tmp_path: Path) -> None:
    catalog = LocalCatalog(ROOT / "examples/catalog")
    policy = default_query_policy()
    policy.update(
        {
            "requestedUses": ["development"],
            "localReceiver": {"constraints": ["language:python", "runtime:any"], "toolchain": {"python": "3.12"}},
        }
    )
    save_query_policy(tmp_path / "query-policy.json", policy)
    instance = engine(tmp_path, catalog=catalog, connector_factory=no_service)
    first = instance.check({"objective": "Hello component"})
    assert first["treatment"] == "source-free-method"
    policy["allowExact"] = True
    save_query_policy(tmp_path / "query-policy.json", policy)
    second = instance.check({"objective": "Hello component"})
    assert second["treatment"] == "exact-component"
    assert second["nextAction"] == "verify-before-adoption"
    saved = load_query_record(tmp_path / "queries", second["queryRef"])
    assert (
        catalog.selected_capsule_root(saved["localMatch"]["decision"])
        == (ROOT / "examples/catalog/hello-component").resolve()
    )
    assert not list(tmp_path.rglob("greeting.py"))


def test_target_facts_come_from_configured_receiver_not_the_agent_host(tmp_path: Path) -> None:
    policy = default_query_policy()
    remote = load_json(ROOT / "examples/receiver-context.json")
    remote["targets"][0].update({"platform": "windows", "architecture": "arm64"})
    policy["serviceReceiver"] = remote
    local, service = resolve_receivers(policy)
    assert local["constraints"] == ["windows"]
    assert service["targets"][0]["platform"] == "windows"
    assert service["execution"]["platform"] == remote["execution"]["platform"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"objective": " "},
        {"objective": "x" * 481},
        {"objective": "bad\x00text"},
        {"objective": "adoption", "executionMode": "service"},
        {"objective": "adoption", "receiver": {}},
    ],
)
def test_agent_cannot_supply_policy_paths_receiver_facts_or_invalid_objectives(tmp_path: Path, arguments: dict) -> None:
    with pytest.raises(ObjectiveQueryError):
        engine(tmp_path, connector_factory=no_service).check(arguments)
    assert not (tmp_path / "queries").exists()


def test_policy_is_private_and_a_changed_digest_is_observed_without_restart(tmp_path: Path) -> None:
    path = tmp_path / "query-policy.json"
    assert load_query_policy(path)["executionMode"] == "local"
    policy = default_query_policy()
    policy["executionMode"] = "service"
    save_query_policy(path, policy)
    assert load_query_policy(path)["executionMode"] == "service"
    policy["executionMode"] = "local"
    save_query_policy(path, policy)
    assert load_query_policy(path)["executionMode"] == "local"
    path.chmod(0o644)
    with pytest.raises(QueryPolicyError):
        load_query_policy(path)


def test_record_tampering_and_unsafe_storage_do_not_create_false_continuation(tmp_path: Path) -> None:
    capture(tmp_path / "methods")
    instance = engine(tmp_path, connector_factory=no_service)
    view = instance.check({"objective": "Observed adoption"})
    record_path = next((tmp_path / "queries").glob("query-*.json"))
    record = load_json(record_path)
    record["payload"]["objective"] = "changed"
    record_path.write_bytes(canonical_json_bytes(record))
    with pytest.raises(ObjectiveQueryError, match="changed"):
        load_query_record(tmp_path / "queries", view["queryRef"])
    instance.state_dir = tmp_path / "unsafe"
    instance.state_dir.mkdir(mode=0o700)
    # A restrictive process umask would otherwise make the test directory private.
    instance.state_dir.chmod(0o755)
    view = instance.check({"objective": "Observed adoption"})
    assert view["treatment"] == "source-free-method"
    assert view["queryRef"] is None and view["coverage"]["continuation"] == "unavailable"


class SignedQueryTransport:
    def __init__(self, corpus: dict, signer: InstallationSigner, *, exact: bool = False):
        self.corpus = corpus
        self.signer = signer
        self.exact = exact
        self.status = 200
        self.corrupt = False
        self.wrong_use = False
        self.published_method = None
        self.source = "https://example.com/method"
        self.abstain = False
        self.calls = []

    def request(self, method, url, *, headers, body, maximum_bytes, timeout_seconds):
        assert method == "POST" and url.endswith("/v1/queries")
        query = validate_service_query(json.loads(body), at=AT)
        self.calls.append(query)
        if self.status != 200:
            return ServiceHttpResponse(status=self.status, headers={"content-type": "application/json"}, body=b"{}")
        if self.abstain:
            treatment = "abstention"
            missing = "receiverFacts.runtime"
            selection = {"reason": "insufficient-context", "uncertainty": "unknown runtime", "missingFact": missing}
            action = {
                "kind": "supply-missing-fact", "missingFact": missing, "instruction": "Specify a runtime.",
                "checks": [{"id": "missing", "predicate": "fact-present", "expected": missing}],
                "localReuseAvailable": True,
            }
        elif self.exact:
            selection = self.corpus["result"]["selection"]
            action = self.corpus["result"]["nextAction"]
            treatment = "exact-component"
        else:
            method_record = self.published_method or load_json(ROOT / "examples/publication/method.json")
            selection = {
                "capabilityId": "capability:observed-adoption",
                "title": query["objective"] if self.published_method else "Observed adoption",
                "summary": method_record["summary"],
                "cardDigest": "sha256:" + "4" * 64,
                "compatibility": {
                    "runtime": "any",
                    "versionRange": "any",
                    "interfaces": ["limitless.mcp/v1"],
                    "platforms": ["any"],
                    "architectures": ["any"],
                },
                "allowedUses": [query["receiverContext"]["allowedUse"]],
                "provenance": {
                    "source": self.source,
                    "publisher": "fixture",
                    "license": "CC0-1.0",
                    "reviewState": "reviewed",
                    "reviewEvidence": [],
                },
                "confidence": "medium",
                "rationale": "Matched the declared receiver.",
                "supplyAuthorityId": "public",
                "method": method_record,
            }
            steps = [
                {
                    "instruction": step["instruction"],
                    "check": step["check"],
                    "expected": step["expected"],
                    "locator": "none",
                    "inRepo": False,
                }
                for step in method_record["steps"]
            ]
            action = {
                "kind": "apply-method-step",
                "instruction": steps[0]["instruction"],
                "checks": [{"id": "first", "predicate": steps[0]["check"], "expected": steps[0]["expected"]}],
                "localReuseAvailable": True,
                "stepIndex": 1,
                "steps": steps,
                "locator": "none",
            }
            treatment = "source-free-method"
        result = build_service_query_result(
            query=query,
            decision_ref="decision:objective-contract-test",
            authorized_scopes=query["requestedAudiences"],
            policy_digest=self.corpus["discovery"]["dataUsePolicy"]["digest"],
            treatment=treatment,
            selection=selection,
            next_action=action,
            index_generation=13,
            issued_at=AT,
            signer=self.signer,
        )
        if self.wrong_use:
            result["selection"]["allowedUses"] = ["derive-method"]
            result["resultDigest"] = sha256_json(without(without(result, "signature"), "resultDigest"))
            result["signature"]["value"] = self.signer.sign(canonical_json_bytes(without(result, "signature")))
        if self.corrupt:
            result["selection"]["title"] = "Altered after signing"
        return ServiceHttpResponse(
            status=200, headers={"content-type": "application/json"}, body=canonical_json_bytes(result)
        )


def signed_connector(*, exact: bool = False, audiences=("public",)):
    corpus = load_json(ROOT / "src/limitless_library/conformance/public-service-lifecycle-1.1.json")
    signer = InstallationSigner.generate()
    transport = SignedQueryTransport(corpus, signer, exact=exact)
    root = corpus["rootPublicKey"]
    connector = ServiceConnector(
        ServiceProfile(
            api_base_url=corpus["discovery"]["apiBaseUrl"],
            service_id=corpus["discovery"]["serviceId"],
            root_key_id=root["keyId"],
            root_public_key=urlsafe_b64decode(root["publicKey"] + "=" * ((4 - len(root["publicKey"]) % 4) % 4)),
            accepted_policy_digest=corpus["discovery"]["dataUsePolicy"]["digest"],
            requested_audiences=audiences,
            access_token="fixture-" + "session-value",
        ),
        transport=transport,
        clock=lambda: AT,
    )
    connector._cached = VerifiedService(
        discovery=corpus["discovery"], root_transitions={}, result_keys={signer.key_id: signer.public_bytes()}
    )
    connector._cached_until = float("inf")
    return connector, transport, corpus


def test_service_is_separately_authorized_and_signature_is_checked(tmp_path: Path) -> None:
    connector, transport, _ = signed_connector()
    instance = engine(tmp_path, connector_factory=lambda: connector)
    assert instance.check({"objective": "Observed adoption"})["treatment"] == "abstain"
    assert transport.calls == []
    policy = default_query_policy()
    policy["executionMode"] = "service"
    save_query_policy(tmp_path / "query-policy.json", policy)
    view = instance.check({"objective": "Observed adoption"})
    assert view["origin"] == "service" and view["treatment"] == "source-free-method"
    assert view["assurance"]["selectionIntegrity"] == "service-signature"
    assert transport.calls[-1]["receiverContext"]["allowedUse"] == "derive-method"
    assert transport.calls[-1]["requestedTreatments"] == ["source-free-method"]
    saved = load_query_record(tmp_path / "queries", view["queryRef"])
    assert saved["serviceResult"]["signature"]["keyId"] == transport.signer.key_id
    transport.corrupt = True
    view = instance.check({"objective": "Observed adoption"})
    assert view["treatment"] == "abstain" and view["coverage"]["service"] == "verification-failed"
    policy["executionMode"] = "local"
    save_query_policy(tmp_path / "query-policy.json", policy)
    calls = len(transport.calls)
    assert instance.check({"objective": "Observed adoption"})["coverage"]["service"] == "disabled"
    assert len(transport.calls) == calls


def test_attribution_uses_one_verified_public_lookup_even_without_continuation(tmp_path):
    from limitless_library.cli import _format_check

    connector, transport, _ = signed_connector()
    instance = engine(tmp_path, connector_factory=lambda: connector)
    save_query_policy(tmp_path / "query-policy.json", {**default_query_policy(), "executionMode": "service"})
    args = {"objective": "Observed adoption"}
    legacy = instance.check(args)
    assert legacy["schemaVersion"] == "limitless.objective-result/1.0"
    assert "attribution" not in legacy and "fixture" not in json.dumps(legacy)
    signed = load_query_record(tmp_path / "queries", legacy["queryRef"])["serviceResult"]["selection"]
    instance.state_dir = None
    view = instance.check(args, with_attribution=True)
    assert len(transport.calls) == 2 and transport.calls[0]["objective"] == transport.calls[1]["objective"]
    assert view["schemaVersion"] == "limitless.objective-result/1.1"
    assert view["queryRef"] is None and view["coverage"]["continuation"] == "unavailable"
    assert view["selection"] == legacy["selection"]
    assert view["attribution"] == {key: signed["provenance"][key] for key in ("source", "publisher")}
    assert "Publisher fixture" in _format_check(view) and "Source https://example.com/method" in _format_check(view)
    assert "reviewEvidence" not in json.dumps(view) and "supplyAuthorityId" not in json.dumps(view)
    with pytest.raises(ObjectiveQueryError, match="digest differs"):
        validate_objective_result({**view, "attribution": {**view["attribution"], "publisher": "changed"}})
    for invalid in (
        {**legacy, "attribution": view["attribution"]},
        {**view, "origin": "local"},
        {**view, "attribution": {**view["attribution"], "author": "fixture"}},
    ):
        invalid["resultDigest"] = sha256_json(without(invalid, "resultDigest"))
        with pytest.raises(ObjectiveQueryError):
            validate_objective_result(invalid)


@pytest.mark.parametrize("audiences", [("private",), ("private", "public"), ("public",)])
def test_only_unambiguous_public_credit_without_access_parameters_is_displayed(tmp_path, audiences):
    connector, transport, _ = signed_connector(audiences=audiences)
    if audiences == ("public",):
        transport.source += "?access=private"
    save_query_policy(tmp_path / "query-policy.json", {**default_query_policy(), "executionMode": "service"})
    view = engine(tmp_path, connector_factory=lambda: connector).check(
        {"objective": "Observed adoption"}, with_attribution=True
    )
    assert view["reason"] == "matched-service" and view["attribution"] is None
    assert "fixture" not in json.dumps(view) and transport.source not in json.dumps(view)


@pytest.mark.parametrize("scenario", ["abstain", "corrupt", "oversized"])
def test_attributed_abstention_discloses_nothing(tmp_path, scenario, monkeypatch):
    connector, transport, _ = signed_connector()
    transport.abstain = scenario == "abstain"
    transport.corrupt = scenario == "corrupt"
    if scenario == "oversized":
        monkeypatch.setattr("limitless_library.objective_query.MAX_VIEW_BYTES", 1024)
    save_query_policy(tmp_path / "query-policy.json", {**default_query_policy(), "executionMode": "service"})
    view = engine(tmp_path, connector_factory=lambda: connector).check(
        {"objective": "Observed adoption"}, with_attribution=True
    )
    assert view["reason"] == {
        "abstain": "no-safe-selection", "corrupt": "service-verification-failed", "oversized": "result-too-large",
    }[scenario]
    assert view["origin"] is view["selection"] is view["attribution"] is None
    assert "fixture" not in json.dumps(view) and transport.source not in json.dumps(view)


def test_objective_tools_explain_fit_even_when_the_host_only_lists_tools(tmp_path):
    instance = engine(tmp_path, connector_factory=no_service)
    dispatcher = _dispatcher(
        instance.catalog.catalog, objective_engine=instance, method_store=tmp_path / "methods", with_attribution=True
    )
    listing = dispatcher.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": {"_meta": modern_metadata(client_name="objective-test", client_version="1")},
    })
    tools = {tool["name"]: tool for tool in listing["result"]["tools"]}
    for instructions in (
        dispatcher.instructions,
        tools[OBJECTIVE_TOOL_NAME]["description"],
        tools[ATTRIBUTED_TOOL_NAME]["description"],
    ):
        assert "verification before steps" in instructions and "opposite goal" in instructions
    assert "never fetch" in tools[ATTRIBUTED_TOOL_NAME]["description"]
    registration = tools[REGISTER_METHOD_TOOL_NAME]["description"]
    assert "constraints" in registration and "limitations" in registration


def test_long_legacy_method_keeps_all_checks_before_steps_without_changing_the_selection(tmp_path):
    from limitless_library.cli import _format_check

    method = {
        "summary": "Restore a saved editor session.",
        "verification": [f"Check workspace condition {n:02d}." for n in range(16)] + ["Skip a clean start."],
        "steps": [f"Restore workspace item {n:02d}." for n in range(16)],
    }
    capsule = project_method_capsule(
        capsule_id="capsule:workspace", offer_id="offer:workspace", version="1.0.0",
        title="Restore a workspace", task_kind="editor-session", method=method,
        compatibility={"constraints": [], "toolchain": {}},
    )
    folder = tmp_path / "catalog" / "workspace"
    folder.mkdir(parents=True)
    (folder / "capsule.json").write_bytes(canonical_json_bytes(capsule))
    instance = engine(tmp_path, catalog=LocalCatalog(folder.parent), connector_factory=no_service)
    result = instance.check({"objective": "Restore a workspace"})
    text = _format_check(result)
    first_step = text.index(method["steps"][0])
    assert all(check in text[:first_step] for check in method["verification"])
    assert all(step in text[first_step:] for step in method["steps"])
    assert result["selection"]["method"] == method
    validate_objective_result(result)


def test_mcp_attribution_is_additive_and_owner_enabled(tmp_path):
    connector, transport, _ = signed_connector()
    instance = engine(tmp_path, connector_factory=lambda: connector)
    save_query_policy(tmp_path / "query-policy.json", {**default_query_policy(), "executionMode": "service"})
    catalog = instance.catalog.catalog
    plain = _dispatcher(catalog, objective_engine=instance)
    assert ATTRIBUTED_TOOL_NAME not in {tool["name"] for tool in plain.tools}
    opted = _dispatcher(catalog, objective_engine=instance, with_attribution=True)
    tools = {tool["name"]: tool for tool in opted.tools}
    assert tools[OBJECTIVE_TOOL_NAME]["inputSchema"] == tools[ATTRIBUTED_TOOL_NAME]["inputSchema"]
    for name, version in [(OBJECTIVE_TOOL_NAME, "1.0"), (ATTRIBUTED_TOOL_NAME, "1.1")]:
        reply = opted.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": {"objective": "Observed adoption"},
                       "_meta": modern_metadata(client_name="objective-test", client_version="1")},
        })["result"]["structuredContent"]
        assert reply["schemaVersion"] == tools[name]["outputSchema"]["properties"]["schemaVersion"]["const"]
        assert reply["schemaVersion"].endswith(version)
        assert ("attribution" in reply) == (version == "1.1")
    assert reply["attribution"]["source"] == transport.source and len(transport.calls) == 2


def test_service_failure_leaves_fresh_local_work_available(tmp_path: Path) -> None:
    connector, transport, _ = signed_connector()
    transport.status = 503
    policy = default_query_policy()
    policy["executionMode"] = "service"
    save_query_policy(tmp_path / "query-policy.json", policy)
    view = engine(tmp_path, connector_factory=lambda: connector).check({"objective": "Observed adoption"})
    assert view["nextAction"] == "start-fresh" and view["coverage"]["service"] == "unavailable"


def test_local_hit_skips_service_and_policy_revocation_prevents_objective_post(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = default_query_policy()
    policy["executionMode"] = "service"
    save_query_policy(tmp_path / "query-policy.json", policy)
    capture(tmp_path / "methods")
    view = engine(tmp_path, connector_factory=no_service).check({"objective": "Observed adoption"})
    assert view["origin"] == "local" and view["coverage"]["service"] == "not-needed"

    connector, transport, _ = signed_connector()
    build = connector.build_query

    def revoke(**options):
        query = build(**options)
        save_query_policy(tmp_path / "query-policy.json", default_query_policy())
        return query

    monkeypatch.setattr(connector, "build_query", revoke)
    view = engine(tmp_path, connector_factory=lambda: connector).check({"objective": "Unrelated database cleanup"})
    assert view["treatment"] == "abstain" and view["reason"] == "query-policy-changed"
    assert transport.calls == []


@pytest.mark.parametrize("with_attribution", [False, True])
def test_exact_service_credentials_are_only_in_private_continuation(tmp_path: Path, with_attribution: bool) -> None:
    connector, transport, corpus = signed_connector(exact=True)
    policy = default_query_policy()
    policy.update(
        {"executionMode": "service", "allowExact": True, "serviceReceiver": corpus["query"]["receiverContext"]}
    )
    save_query_policy(tmp_path / "query-policy.json", policy)
    view = engine(tmp_path, connector_factory=lambda: connector).check(
        {"objective": "Clipboard history"}, with_attribution=with_attribution
    )
    assert view.get("attribution") is None
    assert view["treatment"] == "exact-component" and view["nextAction"] == "verify-before-adoption"
    credential = corpus["result"]["selection"]["immutable"]["authorization"]["value"]
    assert credential not in json.dumps(view)
    saved = load_query_record(tmp_path / "queries", view["queryRef"])
    assert saved["serviceResult"]["selection"]["immutable"]["authorization"]["value"] == credential
    assert len(transport.calls) == 1  # Query only, never GET bytes or execute.


def test_real_stdio_captures_then_checks_without_a_seed_catalog(tmp_path: Path) -> None:
    method = {
        "title": "Observed adoption",
        "taskKind": "receiver-verification",
        "method": load_json(ROOT / "examples/publication/method.json"),
        "observedOutcome": "Receiver checks passed.",
        "platform": "any",
    }
    requests = []
    for index, (name, arguments) in enumerate(
        ((REGISTER_METHOD_TOOL_NAME, method), (OBJECTIVE_TOOL_NAME, {"objective": "Observed adoption"})), 1
    ):
        requests.append(
            {
                "jsonrpc": "2.0",
                "id": index,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments,
                    "_meta": modern_metadata(client_name="objective-test", client_version="1"),
                },
            }
        )
    response = subprocess.run(
        [sys.executable, "-m", "limitless_library.mcp_server", "--method-store", str(tmp_path / "methods")],
        input="".join(json.dumps(item) + "\n" for item in requests),
        text=True,
        capture_output=True,
        check=True,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
    )
    replies = [json.loads(line)["result"]["structuredContent"] for line in response.stdout.splitlines()]
    assert replies[0]["status"] == "registered"
    assert replies[1]["treatment"] == "source-free-method"


def test_signature_does_not_authorize_a_different_use(tmp_path: Path):
    from limitless_library.query_policy import set_device_runtime

    connector, transport, _ = signed_connector()
    policy = default_query_policy()
    policy["executionMode"] = "service"
    transport.wrong_use = True
    set_device_runtime(policy, "omarchy", use="general-reuse")
    save_query_policy(tmp_path / "query-policy.json", policy)
    view = engine(tmp_path, connector_factory=lambda: connector).check({"objective": "Observed adoption"})
    assert len(transport.calls) == 1
    assert transport.calls[0]["receiverContext"]["allowedUse"] == "general-reuse"
    assert view["treatment"] == "abstain" and view["coverage"]["service"] == "verification-failed"
