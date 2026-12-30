"""Command-line interface for the sanitized local alpha."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .agent_integration import (
    AgentIntegrationError,
    antigravity_connection_status,
    connect_antigravity,
    disconnect_antigravity,
)
from .catalog import CatalogError, LocalCatalog, seal_capsule
from .contracts import ContractError, load_json, strict_json_loads, write_new_json
from .demo import DemoError, format_demo, run_demo
from .installer import AdoptionError, adopt_exact_component, seal_recipe, validate_recipe
from .method_capture import (
    CapturedMethodCatalog,
    MethodCaptureError,
    default_method_store,
    query_with_captured_methods,
    register_method,
)
from .method_feedback import MethodFeedbackError, record_method_feedback
from .objective_query import ObjectiveQueryEngine, ObjectiveQueryError
from .official_service import (
    activate_official_service,
    activated_service_connector,
    activated_service_profile,
    activation_details,
)
from .publication import (
    PublicationError,
    publication_status,
    publish_draft,
    revoke_publication,
    seal_publication_method,
)
from .query_policy import (
    QueryPolicyError,
    load_query_policy,
    read_private_json,
    resolve_receivers,
    save_query_policy,
    set_device_runtime,
)
from .sandbox import containment_readiness
from .service_connector import (
    ServiceConnector,
    ServiceConnectorError,
    ServiceProfile,
)
from .service_contracts import PublicServiceContractError, validate_service_receiver_context
from .service_identity import installation_publisher_authority
from .share_review import prepare_share


def _print(value: dict[str, object]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _format_check(result: dict) -> str:
    def plain(value: str) -> str:
        # Never pass terminal controls from a contributed method to the terminal.
        return "".join(c if c.isprintable() else " " for c in value)

    coverage = result["coverage"]
    lines = [f"Local search {coverage['local']} · Service {coverage['service']}"]
    selected = result["selection"]
    if selected is None:
        lines.append(f"No safe match ({result['reason']}).")
        if result["reason"] == "no-safe-selection":
            if coverage["service"] == "complete":
                lines.append("Check --device-runtime, --device-version and --service-use against the real task.")
            lines.append("After checking your solution, save a private method with limitless remember.")
    else:
        lines.append(f"{plain(selected['title'])} ({result['origin']}, {plain(selected['license'])})")
        if result.get("attribution"):
            credit = result["attribution"]
            lines.append(f"Publisher {plain(credit['publisher'])}")
            lines.append(f"Source {plain(credit['source'])}")
        if result["treatment"] == "source-free-method":
            method = selected["method"]
            lines.extend([plain(method["summary"]), "Checks and limits to review first"])
            lines.extend(f"- {plain(item)}" for item in method["verification"])
            lines.append("Steps if the method fits your task")
            lines.extend(f"{i}. {plain(step)}" for i, step in enumerate(method["steps"], 1))
        else:
            lines.append("Verify this component locally before adoption. Nothing was installed.")
    if result["queryRef"]:
        lines.append(f"Private query reference {result['queryRef']}")
    else:
        lines.append("Private continuation unavailable.")
    return "\n".join(lines)


def _read_method() -> object:
    limit = 64 * 1024
    try:
        data = sys.stdin.buffer.read(limit + 1)
        if len(data) > limit:
            raise MethodCaptureError("method input exceeds 64 KiB")
        return strict_json_loads(data.decode("utf-8"))
    except MethodCaptureError:
        raise
    except (ValueError, RecursionError, OSError) as error:
        raise MethodCaptureError("expected one UTF-8 method JSON object on standard input") from error


def _format_doctor(result: dict[str, object]) -> str:
    checks = result["checks"]
    if not isinstance(checks, dict):
        raise TypeError("doctor checks must be an object")

    def state(name: str) -> str:
        return "ready" if checks[name] is True else "blocked"

    lines = [
        "Limitless local readiness",
        "",
        f"  Python: {result['pythonVersion']}",
        f"  Linux host: {state('linuxHost')}",
        f"  POSIX resource limits: {state('posixResourceLimits')}",
        f"  Bubblewrap executable: {state('bubblewrapExecutable')}",
        f"  Bubblewrap containment probe: {state('bubblewrapProbe')}",
        "",
    ]
    if result["status"] == "ready":
        lines.append("READY: exact adoption can run with receiver-owned containment.")
    else:
        lines.extend([f"BLOCKED: {result['reason']}", f"Next: {result['remediation']}"])
    return "\n".join(lines)


def _service_connector(profile_path: Path | None) -> ServiceConnector:
    try:
        token = os.environ.get("LIMITLESS_SERVICE_TOKEN")
        if profile_path is None and token is None:
            return activated_service_connector()
        profile = (
            activated_service_profile(access_token=token)
            if profile_path is None
            else ServiceProfile.from_json(
                load_json(profile_path),
                access_token=token,
            )
        )
    except (ContractError, OSError, ValueError) as error:
        raise ServiceConnectorError("service profile is invalid") from error
    return ServiceConnector(profile)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="run the complete verified-reuse lifecycle locally")
    demo.add_argument("--workspace", type=Path, help="new directory in which to retain all demo evidence")
    demo.add_argument("--format", choices=("text", "json"), default="text")

    doctor = subparsers.add_parser("doctor", help="check whether exact adoption can run safely on this host")
    doctor.add_argument("--format", choices=("text", "json"), default="text")

    validate_catalog = subparsers.add_parser("validate-catalog", help="validate every capsule and exact file")
    validate_catalog.add_argument("--catalog", type=Path, required=True)

    query = subparsers.add_parser("query", help="select exact reuse, a method, or abstention")
    query.add_argument("--catalog", type=Path, required=True)
    query.add_argument(
        "--method-store", type=Path, help="include private captured methods without changing the catalog"
    )
    query.add_argument("--request", type=Path, required=True)
    query.add_argument("--output", type=Path)

    remember = subparsers.add_parser(
        "remember", help="save a private source-free method from standard input without publishing",
        description="Read one method JSON object from standard input (64 KiB maximum). See examples/remember.json.",
    )
    remember.add_argument("--method-store", type=Path, help="absolute path to an owner-private method directory")

    check = subparsers.add_parser("check", help="check reusable work with only a concise objective")
    check.add_argument("--objective", required=True)
    check.add_argument(
        "--with-attribution", action="store_true",
        help="return objective result 1.1 with the public method source and publisher when available",
    )
    source = check.add_mutually_exclusive_group()
    source.add_argument("--catalog", type=Path)
    source.add_argument(
        "--method-ref", metavar="METHOD_REF",
        help="recheck only this private capture from remember, without service search",
    )
    check.add_argument("--method-store", type=Path)
    check.add_argument("--query-policy", type=Path)
    check.add_argument("--query-state", type=Path)
    check.add_argument("--output", type=Path)
    check.add_argument("--format", choices=("json", "text"), default="json")

    feedback = subparsers.add_parser("record-outcome", help="retain a private self-report for an existing queryRef")
    source = feedback.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="owner-private bounded outcome JSON")
    source.add_argument("--checks-passed", metavar="QUERY_REF", help="report successful receiver checks privately")
    feedback.add_argument("--query-state", type=Path)

    review = subparsers.add_parser("prepare-share", help="preview one checked private method offline")
    review.add_argument("--feedback-ref", required=True)
    review.add_argument("--method-store", type=Path)
    review.add_argument("--query-state", type=Path)
    review.add_argument(
        "--approve-cc0", metavar="REVIEW_DIGEST",
        help="confirm authority to dedicate this method to CC0 and stage the reviewed proposal locally",
    )

    query_policy = subparsers.add_parser(
        "query-policy", help="inspect or configure separate objective-query permission"
    )
    query_policy.add_argument("--path", type=Path)
    query_policy.add_argument("--execution-mode", choices=["local", "service"])
    query_policy.add_argument("--local-receiver", type=Path)
    query_policy.add_argument("--service-receiver", type=Path)
    for command in (check, query_policy):
        command.add_argument("--device-runtime", help="method target on this device, e.g. omarchy, python or any")
        command.add_argument("--device-version", help="actual target version for this runtime, e.g. 3.12")
        command.add_argument(
            "--service-use", choices=("general-reuse", "derive-method"),
            help="intended use of the guidance, checked against the publisher's grant",
        )
    query_policy.add_argument("--allow-exact", action="store_true")
    query_policy.add_argument("--method-only", action="store_true")
    query_policy.add_argument("--requested-use", action="append")
    query_policy.add_argument("--tenant-scope", action="append")

    agent_connect = subparsers.add_parser(
        "agent-connect",
        help="connect a supported agent to the local Limitless MCP server",
    )
    agent_connect.add_argument("agent", choices=("antigravity", "agy"))
    agent_connect.add_argument("--catalog", type=Path, required=True)

    agent_status = subparsers.add_parser(
        "agent-status",
        help="inspect a supported agent's local Limitless MCP connection",
    )
    agent_status.add_argument("agent", choices=("antigravity", "agy"))

    agent_disconnect = subparsers.add_parser(
        "agent-disconnect",
        help="remove only a plugin-owned supported-agent MCP connection",
    )
    agent_disconnect.add_argument("agent", choices=("antigravity", "agy"))

    subparsers.add_parser(
        "service-activate",
        help="enable the release-pinned official service after verifying its authority",
    )

    subparsers.add_parser(
        "service-status",
        help="show the local or explicitly enabled official-service boundary",
    )

    service_inspect = subparsers.add_parser(
        "service-inspect",
        help="verify the enabled official service without sending a task",
    )
    service_inspect.add_argument(
        "--profile",
        type=Path,
        help="advanced: inspect an explicit alternate service profile",
    )

    service_query = subparsers.add_parser(
        "service-query",
        help="submit and verify one query to the enabled official service",
    )
    service_query.add_argument(
        "--profile",
        type=Path,
        help="advanced: query through an explicit alternate service profile",
    )

    service_publish = subparsers.add_parser(
        "service-publish",
        help="prepare, resume, and publish one draft through anonymous authority",
    )
    service_publish.add_argument("--draft", type=Path, required=True)
    service_publish.add_argument(
        "--state",
        type=Path,
        help="local resumable state (defaults beside the draft)",
    )
    service_publish.add_argument(
        "--accept-publication-policy-digest",
        required=True,
        help="exact digest of the service-advertised policy reviewed for this submission",
    )

    publication_status_parser = subparsers.add_parser(
        "service-publication-status",
        help="inspect admission for one locally prepared publication",
    )
    publication_status_parser.add_argument("--state", type=Path, required=True)

    publication_revoke = subparsers.add_parser(
        "service-publication-revoke",
        help="withdraw the active release for one locally prepared publication",
    )
    publication_revoke.add_argument("--state", type=Path, required=True)
    publication_revoke.add_argument(
        "--reason-code",
        default="publisher-withdrawal",
        help="non-sensitive machine-readable withdrawal reason",
    )
    service_query.add_argument("--request", type=Path)
    service_query.add_argument("--objective")
    service_query.add_argument(
        "--receiver", type=Path, help="service receiver context JSON; see examples/receiver-context.json"
    )
    service_query.add_argument("--request-id")
    service_query.add_argument("--output", type=Path)
    service_query.add_argument(
        "--artifact-output",
        type=Path,
        help="fetch a selected exact artifact into this new file",
    )

    method = subparsers.add_parser(
        "seal-method", help="validate and write canonical method JSON locally without publishing"
    )
    method.add_argument("--draft", type=Path, required=True)
    method.add_argument("--output", type=Path, required=True)

    capsule = subparsers.add_parser("seal-capsule", help="bind a capsule draft to exact payload bytes")
    capsule.add_argument("--draft", type=Path, required=True)
    capsule.add_argument("--root", type=Path, required=True)
    capsule.add_argument("--output", type=Path, required=True)

    recipe = subparsers.add_parser("seal-recipe", help="bind a receiver recipe to verifier bytes")
    recipe.add_argument("--draft", type=Path, required=True)
    recipe.add_argument("--receiver", type=Path, required=True)
    recipe.add_argument("--output", type=Path, required=True)

    validate_recipe_parser = subparsers.add_parser("validate-recipe", help="validate a sealed receiver recipe")
    validate_recipe_parser.add_argument("--recipe", type=Path, required=True)
    validate_recipe_parser.add_argument("--receiver", type=Path, required=True)

    adopt = subparsers.add_parser("adopt", help="install and verify an exact component")
    adopt.add_argument("--catalog", type=Path, required=True)
    adopt.add_argument("--decision", type=Path, required=True)
    adopt.add_argument("--recipe", type=Path, required=True)
    adopt.add_argument("--receiver", type=Path, required=True)
    adopt.add_argument("--receipt", type=Path, required=True)
    adopt.add_argument("--owner-authorized", action="store_true", help="assert receiver-owner authorization")
    return parser


def _device_options(args: argparse.Namespace, policy: dict) -> bool:
    if args.device_runtime is None and args.device_version is None and args.service_use is None:
        return False
    if getattr(args, "service_receiver", None) is not None:
        raise QueryPolicyError("choose a receiver file or a device declaration")
    set_device_runtime(policy, args.device_runtime, version=args.device_version, use=args.service_use)
    return True


def main() -> None:
    args = _parser().parse_args()
    try:
        if args.command == "remember":
            _print(register_method(args.method_store or default_method_store(), _read_method(), schedule=False))
        elif args.command == "check":
            if args.format == "text" and args.output is not None:
                raise ObjectiveQueryError("--output saves JSON only, omit it for text")
            method_store = args.method_store or default_method_store()
            catalog = (
                LocalCatalog(args.catalog) if args.catalog is not None else LocalCatalog.empty(method_store.parent)
            )
            def receivers(policy: dict) -> tuple[dict, dict]:
                # Leave the stored consent snapshot intact for the pre-transfer check.
                effective = dict(policy)
                _device_options(args, effective)
                return resolve_receivers(effective)

            engine = ObjectiveQueryEngine(
                CapturedMethodCatalog(catalog, method_store),
                policy_path=args.query_policy or method_store.parent / "query-policy.json",
                state_dir=args.query_state or method_store.parent / "queries",
                receiver_resolver=receivers,
            )
            result = engine.check(
                {"objective": args.objective}, method_ref=args.method_ref, with_attribution=args.with_attribution
            )
            if args.format == "text":
                print(_format_check(result))
            elif args.output is not None:
                write_new_json(args.output, result)
            else:
                _print(result)
        elif args.command == "record-outcome":
            state = args.query_state or default_method_store().parent / "queries"
            outcome = read_private_json(args.input, maximum=8 * 1024) if args.input else {
                "queryRef": args.checks_passed, "status": "succeeded", "reasonCode": "checks-passed", "note": "",
            }
            report = record_method_feedback(state, outcome)
            _print(report)
            if args.checks_passed and sys.stderr.isatty():
                print(
                    "For your own private method, preview a shareable draft locally with "
                    f"limitless prepare-share --feedback-ref {report['feedbackRef']}", file=sys.stderr,
                )
        elif args.command == "prepare-share":
            store = args.method_store or default_method_store()
            _print(prepare_share(store, args.query_state or store.parent / "queries", args.feedback_ref,
                                 approve_cc0=args.approve_cc0))
        elif args.command == "query-policy":
            path = args.path or default_method_store().parent / "query-policy.json"
            policy = load_query_policy(path)
            changed = False
            if args.execution_mode is not None:
                policy["executionMode"] = args.execution_mode
                changed = True
            for argument, key in ((args.local_receiver, "localReceiver"), (args.service_receiver, "serviceReceiver")):
                if argument is not None:
                    policy[key] = load_json(argument)
                    changed = True
            if args.allow_exact and args.method_only:
                raise QueryPolicyError("choose --allow-exact or --method-only")
            if args.allow_exact or args.method_only:
                policy["allowExact"] = args.allow_exact
                changed = True
            if _device_options(args, policy):
                changed = True
            for values, key in ((args.requested_use, "requestedUses"), (args.tenant_scope, "tenantScopes")):
                if values:
                    policy[key] = list(dict.fromkeys(values))
                    changed = True
            if changed:
                save_query_policy(path, policy)
            _print({"schemaVersion": "limitless.query-policy-status/1.0", "saved": changed, "policy": policy})
        elif args.command == "demo":
            result = run_demo(args.workspace)
            if args.format == "json":
                _print(result)
            else:
                print(format_demo(result))
        elif args.command == "doctor":
            result = containment_readiness()
            if args.format == "json":
                _print(result)
            else:
                print(_format_doctor(result))
            if result["status"] != "ready":
                raise SystemExit(1)
        elif args.command == "validate-catalog":
            catalog = LocalCatalog(args.catalog)
            _print({"status": "valid", "catalogDigest": catalog.catalog_digest})
        elif args.command == "query":
            decision = query_with_captured_methods(
                LocalCatalog(args.catalog), load_json(args.request), args.method_store
            )
            if args.output:
                write_new_json(args.output, decision)
            else:
                _print(decision)
        elif args.command == "agent-connect":
            _print(connect_antigravity(args.catalog))
        elif args.command == "agent-status":
            _print(antigravity_connection_status())
        elif args.command == "agent-disconnect":
            _print(disconnect_antigravity())
        elif args.command == "service-activate":
            activate_official_service()
            _print(activation_details())
        elif args.command == "service-status":
            _print(activation_details())
        elif args.command == "service-inspect":
            connector = _service_connector(args.profile)
            verified = connector.inspect()
            _print(
                {
                    "status": "connected",
                    "profile": connector.profile.public_summary(),
                    "policy": verified.discovery["dataUsePolicy"],
                    "publicationPolicy": verified.discovery.get("publicationPolicy"),
                    "resultVersions": verified.discovery["resultVersions"],
                    "expiresAt": verified.discovery["expiresAt"],
                }
            )
        elif args.command == "service-query":
            if args.request is not None:
                if any(item is not None for item in (args.objective, args.receiver, args.request_id)):
                    raise ServiceConnectorError("--request cannot be combined with query-building arguments")
                request = load_json(args.request)
                connector = _service_connector(args.profile)
            else:
                if not args.objective or args.receiver is None or not args.request_id:
                    raise ServiceConnectorError("use --request, or provide --objective, --receiver, and --request-id")
                try:
                    receiver = validate_service_receiver_context(load_json(args.receiver))
                except PublicServiceContractError as error:
                    raise ServiceConnectorError(
                        f"{error}; use a service receiver context (see examples/receiver-context.json)"
                    ) from error
                connector = _service_connector(args.profile)
                request = connector.build_query(
                    request_id=args.request_id,
                    objective=args.objective,
                    receiver_context=receiver,
                )
            result = connector.query(request)
            staged = None
            if args.artifact_output:
                staged = connector.fetch_selected_artifact(
                    query=request,
                    result=result,
                    destination=args.artifact_output,
                )
            if args.output:
                write_new_json(args.output, result)
            if staged is not None:
                _print(staged)
            elif not args.output:
                _print(result)
        elif args.command == "service-publish":
            connector = activated_service_connector()
            signer, publisher = installation_publisher_authority(service_id=connector.profile.service_id)
            _print(
                publish_draft(
                    connector,
                    draft_path=args.draft,
                    state_path=args.state,
                    signer=signer,
                    publisher=publisher,
                    accepted_publication_policy_digest=args.accept_publication_policy_digest,
                )
            )
        elif args.command in {
            "service-publication-status",
            "service-publication-revoke",
        }:
            connector = activated_service_connector()
            signer, publisher = installation_publisher_authority(service_id=connector.profile.service_id)
            if args.command == "service-publication-status":
                result = publication_status(
                    connector,
                    state_path=args.state,
                    signer=signer,
                    publisher=publisher,
                )
            else:
                result = revoke_publication(
                    connector,
                    state_path=args.state,
                    signer=signer,
                    publisher=publisher,
                    reason_code=args.reason_code,
                )
            _print(result)
        elif args.command == "seal-method":
            _print(seal_publication_method(args.draft, args.output))
        elif args.command == "seal-capsule":
            write_new_json(args.output, seal_capsule(load_json(args.draft), args.root))
        elif args.command == "seal-recipe":
            write_new_json(args.output, seal_recipe(load_json(args.draft), args.receiver))
        elif args.command == "validate-recipe":
            recipe = validate_recipe(load_json(args.recipe), args.receiver)
            _print({"status": "valid", "recipeDigest": recipe["recipeDigest"]})
        elif args.command == "adopt":
            receipt = adopt_exact_component(
                LocalCatalog(args.catalog),
                load_json(args.decision),
                load_json(args.recipe),
                args.receiver,
                owner_authorized=args.owner_authorized,
                receipt_path=args.receipt,
            )
            _print(receipt)
    except (
        AdoptionError,
        AgentIntegrationError,
        CatalogError,
        ContractError,
        DemoError,
        MethodCaptureError,
        MethodFeedbackError,
        ObjectiveQueryError,
        QueryPolicyError,
        PublicationError,
        ServiceConnectorError,
    ) as error:
        print(f"limitless: {error}", file=sys.stderr)
        raise SystemExit(2) from error


if __name__ == "__main__":
    main()
