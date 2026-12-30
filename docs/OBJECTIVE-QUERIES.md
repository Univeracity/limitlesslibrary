# Check reusable work with one objective

`limitless_check` accepts only `{"objective": "what you intend to do"}`. The
CLI equivalent is `limitless check --objective "what you intend to do"`.
The agent tool accepts only the objective. The owner can set CLI target
facts or choose an existing policy file. Service activation stays separate.

The client checks its configured local catalog and private captured methods
first. If a useful local result fits, it skips the service. If none fits and
the owner permits service queries, the existing connector authenticates the
service and verifies its signed result. The response contains one treatment:
method guidance, a component to verify before adoption, or honest abstention.
Querying never fetches artifact bytes, installs files, or executes a verifier.

## Defaults and service consent

No seed catalog is required. `limitless-mcp` can capture methods and check them
through one connection. An explicitly provided `--catalog` retains the original
catalog loading and integrity checks.

The default query policy uses this device's observed platform for local method
eligibility. It does not infer the language or toolchain of a receiving program.
The default service context requests source-free methods with `derive-method`
use, and describes unknown target runtimes as unknown rather than borrowing the
agent host's Python version. Exact selection is disabled until the owner provides
receiver facts and elects it.

Activating the service does not itself permit objective-based MCP queries.
After reviewing service activation, use:

```sh
limitless query-policy --execution-mode service
```

Inspect with `limitless query-policy`; disable with
`limitless query-policy --execution-mode local`. This policy is stored separately
from service activation, publication consent, and existing plugin settings. It
is reloaded on each query and checked again before transferring an objective.
Public contribution still requires its own standing authorization and reviewed
publication-policy digest.

## Configure the actual receiver

For method searches on this device, name the actual target if you know it.
For example, an editor checking a media pipeline can run
`limitless query-policy --device-runtime media-pipeline`. A package maintainer
working on an Omarchy target on this device can use `--device-runtime omarchy`.
These commands save device facts. You can also declare them for one check.
Neither action activates the service or changes search consent.

```sh
limitless check --objective "Preserve AUR overlay patches when upstream changes" \
  --device-runtime omarchy --service-use general-reuse
limitless check --objective "Find shared-binding collisions" \
  --device-runtime python --device-version 3.12
```

Use `general-reuse` to apply existing guidance directly and the default
`derive-method` when deriving a method. The service must permit the requested
use. There is no automatic retry under another use. Name only an actual local
target. An unspecified runtime only qualifies for runtime-independent methods.
Supply a numeric version with its runtime when known. Naming a runtime without
a version clears any previous version for that device. Use a receiver file for
remote, multi-target or exact-component work.

To persist the Omarchy choice use `limitless query-policy --device-runtime
omarchy --service-use general-reuse`. To restore automatic local facts and
the default use, run `limitless query-policy --device-runtime any --service-use
derive-method`. Both keep the owner's existing search consent.

Add `--format text` to `limitless check` to read checks and limits before
the steps. In JSON, review `selection.method.verification` first. A topic
match can point in the wrong direction. For example, rechecking a change
after a base revision moves is unnecessary for a title edit on an unchanged
base. Skip an unsuitable method and, if useful, record `not-used` with
`not-applicable` for the returned `queryRef`.

The default output remains JSON. To save your own method privately,
use `limitless remember < my-method.json` with the
[sample fields](../examples/remember.json) and an accurate observed outcome.
The command reads up to 64 KiB and creates no publication draft. Repeating
the same capture returns its existing reference. It cannot withdraw a prior
submission or change its sharing state.

When work targets another device or program, configure that receiver rather
than treating the agent host as the target. Advanced setup accepts an existing
service receiver context and/or a local receiver's constraints and toolchain:

```sh
limitless query-policy \
  --service-receiver /absolute/path/to/service-receiver.json \
  --local-receiver /absolute/path/to/local-receiver.json \
  --allow-exact
```

Local exact selection requires the local receiver facts. Service exact selection
uses the declared service targets and allowed use. Host-owned receiver facts are
declarations to check, not proof of compatibility or successful adoption. The
existing role-separated receiver environment can produce the bounded service
context; see [the receiver example](../examples/receiver-context.json).

Use `--requested-use` and `--tenant-scope` for an existing local catalog with
different declared policy labels. These affect local eligibility; they do not
grant remote audience authority. `--method-only` disables exact selection again.

## Results and continuity

`limitless.objective-result/1.0` carries one selection, its content digest, a next
action, and separate local/service/continuation coverage. Its integrity labels
distinguish local catalog digests from a verified service signature. Every result
keeps `outcome: not-asserted`; successful delivery is not evidence of receiver use.

Generic action words in verification text do not establish topic fit. Objective
selection considers descriptive title and summary matches across task kinds and
requires a unique best eligible result. The original structured query's selection
rules and `limitless.decision/0.1` wire shape remain unchanged.

A valid selection from the configured catalog remains authoritative for the
legacy structured tool; adding private captures cannot replace that working
selection. Captures can fill a legacy abstention. The new objective route ranks
across both sources, so newer agents can find a better captured method without
changing existing callers' selections or adoption bindings.

Replies are limited to 32 KiB. A method is never silently truncated to meet this
limit; an oversized result becomes an explicit abstention. Incomplete local
coverage or unavailable service search is visible rather than represented as a
complete unsuccessful search.

A `queryRef` addresses an immutable private continuation record containing the
underlying query and validated decision. Signed service results remain intact
there, including any short-lived delivery authority. Those credentials, artifact
URLs, local paths, raw source, and verifier output are excluded from MCP replies.
The view's own digest is not a substitute for the underlying service signature.
Later operations must revalidate that underlying authority and receiver state.

Records use the sibling `queries` directory beside the method store, with private
directory/file permissions. Each record is capped at 256 KiB and the store at
2,000 records. Current private query policy and continuation storage require
POSIX; portability of receiver targets is separate from this host storage
qualification. If storage is unsafe,
busy, full, or unavailable, querying still returns useful guidance and reports
`continuation: unavailable` with a null `queryRef`; it does not invent a usable
continuation. Records stay local and are not automatically published.

Advanced hosts may bind `--query-policy` and `--query-state` at MCP startup or on
the CLI. Neither path becomes a model tool argument. Original Python connectors
receive their compatible query-only listing; other agents discover the new tool
alongside the existing tools.

Host integrations can supply a `CatalogSnapshot` as the captured catalog's
`catalog_source`. It reuses validated in-process snapshots while checking the
metadata of manifests and exact source files. Changes require full validation
before selection; a failed or busy source produces partial coverage, rather
than serving its previous selection. The default bound is 2,000 manifests.
Its optional host writer lock is read-only and non-blocking. Owner receiver
resolvers may add native facts for a dedicated local integration; explicit
remote target configuration must take precedence over those host facts.

## Cite a public method

Request credit on the original check when you need to cite a method.

```sh
limitless check --with-attribution --objective "Verify observed adoption"
```

Python callers can use `engine.check({"objective": goal}, with_attribution=True)`.
Starting `limitless-mcp --with-attribution` adds `limitless_check_with_attribution`
alongside the unchanged `limitless_check`. Call one tool for a given search.
Both take only the objective. All three interfaces keep the owner's existing
search policy. This option never enables hosted search or fetches a source URL.

The opt-in [1.1 result](../src/limitless_library/schemas/objective-result-1.1.schema.json)
adds one top-level field covered by `resultDigest`. For a signed public method,
it can look like this even when private continuation storage is unavailable.

```json
{"attribution":{"source":"https://example.com/method","publisher":"Example Library"}}
```

These are the source and publisher listed in the verified response. The
source can be a catalog landing page. The publisher may differ from the
original author. Keep independent author credits and evidence links when you
have them. Treat links as untrusted data and review them before opening.

`attribution` is null for local results, exact components, abstentions, and
responses whose authorized audience is anything other than public alone.
The client also withholds the pair if the source includes query parameters
or cannot be displayed as a plain HTTPS link. The default 1.0 result omits
the field entirely. Both versions retain the 32 KiB bound.

## Shared draft registration

Host integrations can call `method_drafts.register_draft` with an owner-selected
draft policy and their catalog projection. It retains the original
`limitless.local-method-draft/0.1` record format, immutable IDs, revision lineage,
and registration result. Its default task kind is `general-work`; Omarchy adds
its own compatibility declaration and existing sharing initializer.

Registration is local. A destination in a draft is sharing intent, not proof of
submission or publication. A host integration must separately authorize and
implement sharing. The original canonical capture tool and its stored records
remain supported alongside these compact drafts.

## Reuse observations

After actual use, `limitless_record_outcome` accepts the returned `queryRef`,
a status (`succeeded`, `failed`, `blocked`, or `not-used`), a bounded reason
code, and a short private note. A failed check or missing capability is useful
information. Delivery alone is not success.

The kernel resolves the selection and receiver digest from the immutable
private continuation. The model cannot substitute another selection, choose a
public destination, or set verified assurance. Identical reports are idempotent;
changed outcomes become separate immutable observations. An abstention or
damaged continuation cannot be reported as a selected success.

Records live in the sibling `method-feedback` directory, capped at 2,000
16 KiB private records. Feedback does not alter capture/publication state or
send anything to the service. `assurance: self-reported` is deliberately
distinct from checked receiver evidence; validated JSON or a digest is not
proof that a check occurred. An owner may use `limitless record-outcome` with
an owner-private input JSON file and the corresponding `--query-state`.

Publisher feedback and independently checked receiver outcomes still require
separate qualification and authorization; these private reports do not grant
either.


## Review one checked method

Use this path for an original private `remember` capture. Run a fresh
`limitless check` in JSON mode and apply the method. Once you have performed
its checks successfully, use the returned `queryRef`, then the resulting
`feedbackRef`.

```sh
limitless record-outcome --checks-passed "$QUERY_REF"
limitless prepare-share --feedback-ref "$FEEDBACK_REF"
```

This previews the proposed public method, draft, build context and summary of
the self-report. It excludes the objective, observation, private notes and
receiver records. Read every field for secrets or identifying text you may
have put into the method yourself. Discard the preview to decline. For edits,
capture the corrected method and check it again. Conflicting failures require
a fresh check. Service results, queued contributions and native plugin drafts
are ineligible.

Two versions with the same title and summary can tie. Ordinary search
abstains in that case. Keep the corrected capture's `methodRef` from
`remember` and use it to limit the next check to that exact observation.

```sh
limitless remember < corrected.json
limitless check --method-ref "$METHOD_REF" --objective "Recheck a pull request after the base branch moves"
```

This owner option checks only the named private capture. It checks the
objective, receiver and local policy as usual and never searches the service.
Local coverage refers to that capture alone. A missing, damaged or already
queued capture fails the command. No older observation is changed. Inspect
the returned guidance, perform the checks and use the **new** `queryRef`
for the outcome and preview above.

Only if you have authority to dedicate the method to CC0 and intend to allow
both general reuse and derivation, confirm the exact preview's `reviewDigest`.

```sh
limitless prepare-share --feedback-ref "$FEEDBACK_REF" --approve-cc0 "$REVIEW_DIGEST"
```

This writes a private draft outside automatic sync. Neither command sends
anything. Use the returned `draftPath` unchanged only if you also decide to
[authorize publication](MANAGED-SERVICE.md#explicit-anonymous-publication).
Publication separately identifies the publisher and signs the submission
under the current service policy. Edits to the staged method or draft stop
that submission. A pending submission still needs admission.

For custom storage, pass the same `--query-state` to all three commands and
the same `--method-store` to both review commands as for the original check.


## Try a review with another maintainer

Pick a real dependency update where the base has moved. Write down what
files and versions you expect to change before searching. Describe the task
in your own words. Record whether the method helped, missed the task or
pointed you in the wrong direction. Try one unrelated task as a control.

Compare the effective patch against the new base and check that repository
checks cover the revision you would accept. Follow your normal review rules.
Count the minutes spent searching, adapting and verifying. Compare with a
similar review you performed without help. A useful result might catch an
unrelated change even when it saves no time.

If you exchange results, share only what you both agree is public. A short
summary can name the task type, method, check performed and outcome. Include
failures and abstentions. Keep raw queries, private revisions, notes and
identifiers on your device. The private outcome command sends no feedback
to another maintainer.
