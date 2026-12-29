"""End-to-end checks of the private quick start and target declaration."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from limitless_library.query_policy import QueryPolicyError, default_query_policy, set_device_runtime

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/remember.json"
OBJECTIVE = "Review a dependency pull request after main changed"


def cli(root, *args, data=b"", status=0):
    run = subprocess.run(
        [sys.executable, "-m", "limitless_library.cli", *args],
        env={**os.environ, "XDG_DATA_HOME": str(root / "data"), "HOME": str(root)},
        input=data, capture_output=True, check=False,
    )
    assert run.returncode == status, run.stderr
    assert b"Traceback" not in run.stderr
    return run.stdout.decode()


def test_private_first_use(tmp_path):
    store = ("--method-store", str(tmp_path / "methods"))
    first = json.loads(cli(tmp_path, "remember", *store, data=EXAMPLE.read_bytes()))
    retry = json.loads(cli(tmp_path, "remember", *store, data=EXAMPLE.read_bytes()))
    assert first["destination"] == first["submission"] == "local"
    assert retry["status"] == "duplicate" and retry["methodRef"] == first["methodRef"]
    args = ("check", *store, "--objective", OBJECTIVE)
    result = json.loads(cli(tmp_path, *args))
    assert result["origin"] == "local" and result["coverage"]["service"] == "disabled"
    assert result["assurance"]["outcome"] == "not-asserted"
    attributed = json.loads(cli(tmp_path, *args, "--with-attribution"))
    assert attributed["schemaVersion"] == "limitless.objective-result/1.1"
    assert attributed["attribution"] is None and attributed["selection"] == result["selection"]
    text = cli(tmp_path, *args, "--format", "text")
    assert result["selection"]["title"] in text and "Passing CI alone" in text
    assert "No safe match" in cli(tmp_path, "check", *store, "--objective", "Align subtitle timestamps",
                                 "--format", "text")
    assert not list(tmp_path.rglob("publication.json"))


def test_owner_can_recheck_a_correction_and_preview_only_that_revision(tmp_path):
    value = json.loads(EXAMPLE.read_bytes())
    original = json.loads(cli(tmp_path, "remember", data=EXAMPLE.read_bytes()))
    check = ("check", "--objective", value["title"])
    first = json.loads(cli(tmp_path, *check))
    value["method"]["limitations"] = ["Only after reviewing the dependency diff."]
    corrected = json.loads(cli(tmp_path, "remember", data=json.dumps(value).encode()))
    assert original["methodRef"] != corrected["methodRef"]
    assert json.loads(cli(tmp_path, *check))["reason"] == "no-safe-selection"

    fresh = json.loads(cli(tmp_path, *check, "--method-ref", corrected["methodRef"]))
    assert fresh["queryRef"] and fresh["queryRef"] != first["queryRef"]
    assert fresh["selection"]["reference"] == "offer:captured." + corrected["methodRef"][7:]
    feedback = json.loads(cli(tmp_path, "record-outcome", "--checks-passed", fresh["queryRef"]))
    preview = json.loads(cli(tmp_path, "prepare-share", "--feedback-ref", feedback["feedbackRef"]))
    assert preview["proposal"]["method"] == value["method"]
    assert not list(tmp_path.rglob("publication.json"))
    assert not list(tmp_path.rglob("draft.json"))


def test_scope_precedes_instructions_for_a_moved_base_and_a_title_edit(tmp_path):
    example = json.loads(EXAMPLE.read_bytes())
    example["method"]["constraints"] = ["The reviewed base revision has moved."]
    example["method"]["limitations"] = ["Skip a title-only edit on an unchanged base."]
    cli(tmp_path, "remember", data=json.dumps(example).encode())
    for objective in (example["title"], "The base branch is unchanged. Edit only the pull request title."):
        args = ("check", "--objective", objective)
        view = json.loads(cli(tmp_path, *args))
        if view["selection"] is None:
            # A future selector may abstain on the near miss.
            assert objective != example["title"]
            continue
        method = view["selection"]["method"]
        text = cli(tmp_path, *args, "--format", "text")
        first_step = text.index("1. " + example["method"]["steps"][0]["instruction"])
        assert all(text.index(item) < first_step for item in method["verification"])
        assert example["method"]["limitations"][0] in text[:first_step]
        assert all(step["expected"] in text[first_step:] for step in example["method"]["steps"])


@pytest.mark.parametrize("bad", [b'{"a":1,"a":2}', b"\xff", b" " * 65537, b"9" * 10000, b"[]"])
def test_private_input_is_bounded_and_strict(tmp_path, bad):
    cli(tmp_path, "remember", data=bad, status=2)
    assert not (tmp_path / "data").exists()


def test_device_target_never_enables_transfers_or_overwrites_custom_facts(tmp_path):
    def update(runtime):
        return json.loads(cli(tmp_path, "query-policy", "--device-runtime", runtime))["policy"]

    policy = update("media-pipeline")
    assert policy["executionMode"] == "local" and not policy["allowExact"]
    assert policy["serviceReceiver"]["targets"][0]["runtime"] == "media-pipeline"
    assert update("omarchy")["serviceReceiver"]["targets"][0]["runtime"] == "omarchy"
    assert update("any") == default_query_policy()
    policy["serviceReceiver"]["targets"][0]["id"] = "target:custom"
    with pytest.raises(QueryPolicyError):
        set_device_runtime(policy, "python")
    with pytest.raises(QueryPolicyError):
        set_device_runtime({**policy, "allowExact": True}, "python")


def test_one_search_target_and_owner_settings_are_separate(tmp_path):
    from limitless_library.objective_query import load_query_record

    args = ("--device-runtime", "python", "--device-version", "3.12", "--service-use", "general-reuse")
    result = json.loads(cli(tmp_path, "check", "--objective", OBJECTIVE, *args))
    record = load_query_record(tmp_path / "data/limitless-library/queries", result["queryRef"])
    assert result["coverage"]["service"] == "disabled"
    assert record["serviceReceiver"]["targets"][0]["versionRange"] == "3.12"
    assert record["serviceReceiver"]["allowedUse"] == "general-reuse"
    assert json.loads(cli(tmp_path, "query-policy"))["policy"] == default_query_policy()
    saved = json.loads(cli(tmp_path, "query-policy", *args))["policy"]
    assert saved["serviceReceiver"] == record["serviceReceiver"]
    assert saved["executionMode"] == "local" and not saved["allowExact"]
    changed = json.loads(cli(tmp_path, "query-policy", "--device-runtime", "omarchy"))["policy"]
    assert changed["serviceReceiver"]["targets"][0]["versionRange"] == "any"
    assert changed["serviceReceiver"]["allowedUse"] == "general-reuse"
    reset = cli(tmp_path, "query-policy", "--device-runtime", "any", "--service-use", "derive-method")
    assert json.loads(reset)["policy"] == default_query_policy()


@pytest.mark.parametrize("runtime,version", [(None, "3.12"), ("any", "3"), ("python", "*"),
                                             ("python", ">=3.11"), ("python", "3.12."), ("python", "٣")])
def test_version_requires_a_concrete_named_target(runtime, version):
    policy = default_query_policy()
    with pytest.raises(QueryPolicyError):
        set_device_runtime(policy, runtime, version=version)
    assert policy == default_query_policy()


def test_capturing_first_permits_later_policy_and_separate_offline_review(tmp_path):
    cli(tmp_path, "remember", data=EXAMPLE.read_bytes())
    cli(tmp_path, "query-policy", "--device-runtime", "omarchy")
    result = json.loads(cli(tmp_path, "check", "--objective", OBJECTIVE))
    report = json.loads(cli(tmp_path, "record-outcome", "--checks-passed", result["queryRef"]))
    args = ("prepare-share", "--feedback-ref", report["feedbackRef"])
    preview = json.loads(cli(tmp_path, *args))
    assert preview["status"] == "preview" and not list(tmp_path.rglob("draft.json"))
    staged = json.loads(cli(tmp_path, *args, "--approve-cc0", preview["reviewDigest"]))
    assert not staged["submitted"] and Path(staged["draftPath"]).is_file()
    assert not list(tmp_path.rglob("publication.json"))
