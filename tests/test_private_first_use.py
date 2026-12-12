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
    text = cli(tmp_path, *args, "--format", "text")
    assert result["selection"]["title"] in text and "Passing CI alone" in text
    assert "No safe match" in cli(tmp_path, "check", *store, "--objective", "Align subtitle timestamps",
                                 "--format", "text")
    assert not list(tmp_path.rglob("publication.json"))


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
