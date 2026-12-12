"""Owner review of a source-free method. No connector, sync queue or network."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .contracts import canonical_json_bytes, sha256_json, without, write_new_json
from .method_capture import MethodCaptureError, _publication, _read, capture_for_review
from .method_feedback import checked_local_selection
from .publication import checked_method_proposal
from .query_policy import private_directory


def prepare_share(
    store: Path, query_state: Path, feedback_ref: str, *, approve_cc0: str | None = None
) -> dict[str, Any]:
    try:
        return _prepare_share(store, query_state, feedback_ref, approve_cc0)
    except (OSError, UnicodeError, RecursionError) as error:
        raise MethodCaptureError("private capture or review files are unavailable") from error


def _prepare_share(
    store: Path, query_state: Path, feedback_ref: str, approve_cc0: str | None
) -> dict[str, Any]:
    selection = checked_local_selection(query_state, feedback_ref)
    capture = capture_for_review(store, selection["reference"], selection["contentDigest"])
    public = without(capture, "observedOutcome")
    draft = _publication(capture, sha256_json(public))
    # Only this new, explicitly reviewed CC0 proposal offers both uses.
    draft["rights"]["allowedUses"] = ["derive-method", "general-reuse"]
    proposal = checked_method_proposal(draft, public["method"])
    draft = proposal["draft"]
    digest = sha256_json(proposal)
    if approve_cc0 is None:
        return {
            "status": "preview", "reviewDigest": digest, "proposal": proposal, "submitted": False,
            "review": "Inspect all text for private details. Only approve if you can dedicate this method to CC0.",
        }
    if approve_cc0 != digest:
        raise MethodCaptureError("review digest differs, inspect the current preview first")

    # The publication worker never scans this separate owner-only area.
    root = private_directory(store.parent / "reviewed-methods")
    folder = private_directory(root / digest[7:])
    for name, value in (("method.json", proposal["method"]), ("draft.json", draft)):
        path = folder / name
        if path.exists():
            if _read(path, 64 * 1024) != canonical_json_bytes(value) + b"\n":
                raise MethodCaptureError("reviewed draft contents differ, refusing to overwrite")
        else:
            write_new_json(path, value)
    return {"status": "prepared", "reviewDigest": digest, "draftPath": str(folder / "draft.json"), "submitted": False}
