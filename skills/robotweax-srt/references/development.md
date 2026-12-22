# Unreleased development snapshot

Use this reference only for work explicitly pinned to the development tree. The snapshot is `0a68d0bfe94983b0403fd822d22c756206c738bf`. The changelog assigns authenticated Backup groups to unreleased v0.4.0. The private AG1 profile is an experimental, default-off opt-in for synthetic Backup testing on macOS and Linux. [Snapshot changelog][changelog] · [Group scope][groups]

Post-v0.3.7 changes to ACP1, session setup, and pinned-key peer authentication have separate contracts at this commit. ACP1 remains experimental and requires AES-GCM on this snapshot. Pinned-key peer authentication remains experimental and default-off. Evaluate these paths only with compatible development peers and exact build gates. Report their evidence under the development commit. [ACP1 scope][acp1] · [Peer-authentication scope][peer-auth]

[changelog]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/CHANGELOG.md
[groups]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/docs/connection-groups.md#experimental-authenticated-backup-members
[acp1]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/docs/experimental-acp1.md
[peer-auth]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/docs/peer-authentication.md

## Post-v0.5.0 main snapshot

At `bf591f7b9ddd00b4186b893c2e7fb81498907ff7`, main includes the `SRT_OPT_SECDIST` and related flow/reliability changes from PR #654, and the follow-up hardening in PR #660. The [v0.5.0 release notes](https://github.com/Robotweax/transport/blob/v0.5.0/docs/release-notes-0.5.0.md#security-audit-and-release-scope-disclosures) defer #654 to v0.5.1 pending review. Use the [v0.5.0 integration profile](release-0.5.0.md) for deployed v0.5.0. Track tests of the development behavior by commit. [PR #654](https://github.com/Robotweax/transport/pull/654) · [PR #660](https://github.com/Robotweax/transport/pull/660)

## Post-v1.0.1 main snapshot

At `086c443366e4d3d95f073d4abae396298b95e55f`, the RTP gateway includes post-tag v2-KEM support and static weighted load sharing. Use the [published v1.0.1 profile](release-1.0.1.md) and its tagged RTP guide for deployed v1.0.1. Record tests of the development gateway by commit. [PR #716](https://github.com/Robotweax/transport/pull/716) · [PR #717](https://github.com/Robotweax/transport/pull/717)
