# Backward compatibility

Installed clients must continue using their existing local query and signed
service contracts without a mandatory update. New tools are additive. New
objective-query consent and private outcome files do not rewrite old settings,
capture identities, draft revisions, sharing state, or publication signatures.

`python scripts/verify-legacy-compatibility.py` runs unchanged 0.1.0a0 and
0.1.0a1 client code from pinned public Git commits against the candidate MCP
server. It compares complete exact, method, and abstention decisions with each
original client's own local baseline. Both clients also consume a capture
written by the original 0.1.0a1 producer. Queries must leave owner state intact.
The test does not download or contact a service; the checkout needs full Git
history. CI runs it on each supported Python version.

## A query broke when a second tool became available

In [issue #19](https://github.com/Univeracity/limitlesslibrary/issues/19),
the Python connector worked with a catalog alone. Enabling a method store
also advertised registration. The connector rejected the discovery response
before it could ask for reusable work. An extra tool had changed the
connector's view of a working query.

We repeated the same request with four pairs of Python packages. Each server
had `examples/catalog` and a fresh private method store. The query was
[`exact-python.json`](../examples/requests/exact-python.json).

| Connector | Server | Observed result |
| --- | --- | --- |
| Released 0.1.0a1 | Released 0.1.0a1 | Discovery refused the extra tool |
| Released 0.1.0a1 | Candidate 0.1.0a2 | Reuse decision |
| Candidate 0.1.0a2 | Released 0.1.0a1 | Reuse decision |
| Candidate 0.1.0a2 | Candidate 0.1.0a2 | Reuse decision |

The [server](../src/limitless_library/mcp_compat.py) presents the original
listing to the two known single-tool connectors. The [connector](../src/limitless_library/connector.py)
now looks for one unambiguous query tool. Client metadata changes which
tools appear in discovery. It grants no access. The
[regression cases](../tests/test_mcp.py) also exercise missing and duplicated
query names. A reuse decision here establishes protocol compatibility only.
This exercise did not install a selected component or measure time saved.

For other extensions, test both upgrade orders with unchanged clients, then
exercise missing and ambiguous capabilities before widening discovery.

## Host integration

Pass `--omarchy-root /path/to/limitless-omarchy` to test both unchanged clients
against the candidate adapter too, and test original 0.2.1 draft state through
the shared kernel. The original plugin writes a draft, the candidate preserves
its duplicate identity and writes a revision, the original plugin reads and
revises that record, and the candidate reads the next revision. Original record,
settings, and sharing bytes must remain unchanged.

This is source interoperability evidence. A coordinated release also requires
tests against its actual installed wheels and bundles, existing activation and
publication identities, all supported signed service result generations, and
native user journeys. Keep historical release artifacts immutable and report
these gates separately; a passing source test does not establish deployment
continuity or prove useful receiver outcomes.
