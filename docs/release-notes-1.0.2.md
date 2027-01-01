# Robotweax Transport 1.0.2 — Bonded listener security update

## Who should upgrade

Upgrade listeners that accept broadcast or backup connection groups, especially
when independent senders share a listener or listener bond. Group admission
remains disabled by default.

## What changes

In 1.0.1, independent senders could share a receive group when their group
identifiers coincided. Applications could receive data from the wrong stream.

In 1.0.2, an incompatible sender instance receives a group rejection. The
original stream continues. Matching paths can still join the group. Once a
group is fully closed, a new sender can reuse its identifier.

## Deployment

- Update listeners first. Handle a group rejection explicitly and provision
  separate listeners for conflicting senders that need concurrent service.
- Continue authenticating peers and enforcing application admission domains.
  Legacy senders may omit instance information. See the
  [security guidance](../SECURITY.md#bonded-listener-isolation).
- Restart processes that load the shared library. Relink statically linked
  applications and verify the deployed Robotweax project version.

Shared-library ABI 1 and its 97 public C symbols are unchanged from
[1.0.1](release-notes-1.0.1.md). The compatible SRT API reported by
`srt_getversion()` remains 1.5.7. Encryption defaults are unchanged.
