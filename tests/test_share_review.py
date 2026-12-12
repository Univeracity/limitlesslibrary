"""Private success, explicit review, and the normal resumable publication path."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from limitless_library.catalog import LocalCatalog
from limitless_library.contracts import load_json, sha256_json
from limitless_library.method_capture import CapturedMethodCatalog, MethodCaptureError, register_method
from limitless_library.method_feedback import MethodFeedbackError, record_method_feedback
from limitless_library.objective_query import ObjectiveQueryEngine
from limitless_library.share_review import prepare_share

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/remember.json"


def prepare_case(root, *, outcome="private observation", note="private note"):
    value = load_json(EXAMPLE)
    value["observedOutcome"] = outcome
    store, state = root / "methods", root / "queries"
    register_method(store, value)
    query = ObjectiveQueryEngine(
        CapturedMethodCatalog(LocalCatalog.empty(root), store),
        policy_path=None, state_dir=state,
    ).check({"objective": "dependency pull request for private-project"})
    report = {"status": "succeeded", "reasonCode": "checks-passed", "queryRef": query["queryRef"], "note": note}
    feedback = record_method_feedback(state, report)
    return (store, state, feedback["feedbackRef"]), report


def test_review_has_no_private_identifiers_or_outcome_and_cannot_auto_submit(tmp_path):
    args, report = prepare_case(tmp_path / "a")
    other, _ = prepare_case(tmp_path / "b", outcome="different observation", note="other receiver")
    preview = prepare_share(*args)
    assert prepare_share(*other) == preview
    serialized = json.dumps(preview)
    for private in ("private observation", "private note", "private-project", report["queryRef"], args[2]):
        assert private not in serialized
    assert preview["status"] == "preview" and not preview["submitted"]
    assert preview["reviewDigest"] == sha256_json(preview["proposal"])
    assert preview["proposal"]["evidence"]["assurance"] == "self-reported"
    assert preview["proposal"]["draft"]["compatibility"]["verifiedTargets"] == []
    with pytest.raises(MethodCaptureError):
        prepare_share(*args, approve_cc0="sha256:" + "0" * 64)
    assert not list(tmp_path.rglob("draft.json"))
    prepared = prepare_share(*args, approve_cc0=preview["reviewDigest"])
    assert not prepared["submitted"]
    assert prepare_share(*args, approve_cc0=preview["reviewDigest"]) == prepared
    path = Path(prepared["draftPath"])
    assert not path.is_relative_to(args[0])
    assert load_json(path) == preview["proposal"]["draft"]
    assert load_json(path.with_name("method.json")) == preview["proposal"]["method"]
    assert not list(tmp_path.rglob("publication.json"))
    assert path.stat().st_mode & 0o077 == 0
    path.write_text("{}")
    with pytest.raises(MethodCaptureError):
        prepare_share(*args, approve_cc0=preview["reviewDigest"])
    assert path.read_text() == "{}"


@pytest.mark.parametrize("status,reason", [
    ("failed", "check-failed"), ("blocked", "missing-capability"), ("not-used", "not-applicable"),
    ("succeeded", "other"),
])
def test_feedback_cannot_bypass_checks_or_hide_conflicts(tmp_path, status, reason):
    args, report = prepare_case(tmp_path)
    other = record_method_feedback(args[1], {**report, "status": status, "reasonCode": reason})
    with pytest.raises(MethodFeedbackError):
        prepare_share(args[0], args[1], other["feedbackRef"])
    if status != "succeeded":
        with pytest.raises(MethodFeedbackError, match="conflicting"):
            prepare_share(*args)
    assert not list(tmp_path.rglob("draft.json"))


@pytest.mark.parametrize("path", ["method.json", "capture.json", "queries/query-*.json", "method-feedback/*.json"])
def test_damaged_evidence_never_yields_a_draft(tmp_path, path):
    args, _ = prepare_case(tmp_path)
    next(tmp_path.rglob(path)).write_text("{}")
    with pytest.raises((MethodFeedbackError, MethodCaptureError)):
        prepare_share(*args)


def test_preview_uses_checked_local_reference_only(tmp_path):
    args, _ = prepare_case(tmp_path)
    with pytest.raises(MethodFeedbackError):
        prepare_share(*args[:2], "../escape")
    with pytest.raises(MethodCaptureError):
        prepare_share(tmp_path / "unrelated", *args[1:])


def test_prepared_method_can_resume_through_real_client_with_fake_service(tmp_path):
    from test_publication import NOW, _fixture

    from limitless_library.publication import publish_draft

    args, _ = prepare_case(tmp_path)
    preview = prepare_share(*args)
    draft = prepare_share(*args, approve_cc0=preview["reviewDigest"])
    connector, transport, signer, publisher = _fixture()
    options = {
        "draft_path": Path(draft["draftPath"]), "state_path": None, "signer": signer, "publisher": publisher,
        "accepted_publication_policy_digest": transport.policy["digest"], "now": NOW,
    }
    first = publish_draft(connector, **options)
    second = publish_draft(connector, **options)
    assert first["admissionState"] == "pending"
    assert first["submissionRef"] == second["submissionRef"]
    assert transport.upload_calls == 1
    assert "private observation" not in json.dumps(transport.intent)
    assert transport.intent["rights"]["allowedUses"] == ["derive-method", "general-reuse"]


@pytest.mark.parametrize("changed", ["draft.json", "method.json", "symlink"])
def test_reviewed_bytes_are_checked_again_before_submission(tmp_path, changed):
    from test_publication import NOW, _fixture

    from limitless_library.contracts import canonical_json_bytes
    from limitless_library.publication import PublicationError, publish_draft

    args, _ = prepare_case(tmp_path)
    digest = prepare_share(*args)["reviewDigest"]
    draft = Path(prepare_share(*args, approve_cc0=digest)["draftPath"])
    if changed == "symlink":
        renamed = draft.rename(tmp_path / "other.json")
        draft.symlink_to(renamed)
    else:
        path = draft.with_name(changed)
        value = load_json(path)
        if changed == "method.json":
            value["summary"] = "Different method after review"
        else:
            value["evidenceDigests"] = ["sha256:" + "1" * 64]
        path.write_bytes(canonical_json_bytes(value) + b"\n")
    connector, transport, signer, publisher = _fixture()
    with pytest.raises(PublicationError, match="reviewed .*changed"):
        publish_draft(connector, draft_path=draft, state_path=None, signer=signer, publisher=publisher,
                      accepted_publication_policy_digest=transport.policy["digest"], now=NOW)
    assert transport.upload_calls == 0


def test_other_receiver_checks_real_patch_before_reporting(tmp_path):
    """A transport fixture simulates admission. Each receiver owns its own check and records."""
    import os
    import shutil
    import subprocess

    from test_objective_query import engine, signed_connector
    from test_publication import NOW, _fixture

    from limitless_library.objective_query import load_query_record
    from limitless_library.publication import publish_draft
    from limitless_library.query_policy import default_query_policy, save_query_policy

    git_path = shutil.which("git")
    if not git_path:
        pytest.skip("Git required to exercise the dependency review method")
    args, _ = prepare_case(tmp_path / "author")
    preview = prepare_share(*args)
    draft = prepare_share(*args, approve_cc0=preview["reviewDigest"])
    connector, upload, signer, publisher = _fixture()
    publish_draft(connector, draft_path=Path(draft["draftPath"]), state_path=None, signer=signer,
                  publisher=publisher, accepted_publication_policy_digest=upload.policy["digest"], now=NOW)
    receiver = tmp_path / "receiver"
    query_connector, transport, _ = signed_connector()
    transport.published_method = json.loads(upload.uploaded_bytes)
    save_query_policy(receiver / "query-policy.json", {**default_query_policy(), "executionMode": "service"})
    result = engine(receiver, connector_factory=lambda: query_connector).check(
        {"objective": preview["proposal"]["draft"]["candidate"]["title"]}
    )
    assert result["origin"] == "service" and result["assurance"]["outcome"] == "not-asserted"
    state = receiver / "queries"
    saved = load_query_record(state, result["queryRef"])
    assert saved["serviceResult"]["selection"]["method"] == load_json(EXAMPLE)["method"]
    assert "private-project" not in json.dumps(transport.calls)

    repo = receiver / "review"
    repo.mkdir()

    def git(*arguments):
        return subprocess.run(
            [git_path, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *arguments],
            cwd=repo, capture_output=True, text=True, check=True,
            env={"PATH": os.environ["PATH"], "HOME": str(receiver), "GIT_CONFIG_NOSYSTEM": "1"},
        ).stdout.strip()

    git("init", "-b", "main")
    (repo / "dependency").write_text("1.0\n")
    git("add", "dependency")
    git("commit", "-m", "Initial")
    git("checkout", "-b", "update")
    (repo / "dependency").write_text("1.1\n")
    git("commit", "-am", "Update")
    reviewed = git("diff", "main", "HEAD")
    git("checkout", "main")
    (repo / "other").write_text("base moved\n")
    git("add", "other")
    git("commit", "-m", "Unrelated")
    assert git("diff", "main", "update") != reviewed
    git("checkout", "update")
    git("rebase", "main")
    assert git("diff", "main", "HEAD") == reviewed
    assert git("diff", "--name-only", "main", "HEAD") == "dependency"
    assert git("show", "HEAD:dependency") == "1.1"
    checked = git("rev-parse", "HEAD")
    git("checkout", "main")
    git("merge", "--ff-only", "update")
    assert git("rev-parse", "HEAD") == checked
    outcome = record_method_feedback(state, {
        "status": "succeeded", "reasonCode": "checks-passed", "queryRef": result["queryRef"], "note": checked,
    })
    assert outcome["assurance"] == "self-reported" and outcome["destination"] == "private"
    with pytest.raises(MethodFeedbackError, match="private method"):
        prepare_share(receiver / "methods", state, outcome["feedbackRef"])
    assert len(transport.calls) == 1 and upload.upload_calls == 1
