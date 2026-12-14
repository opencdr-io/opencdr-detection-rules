# Reviewed Core detection packages

Release: [`aws-core-packages-2026-12-14`](../../releases/aws-core-packages-2026-12-14.json). The cumulative starting choices are Essential (11 unique signals), Standard (20, including Essential), and Extended visibility (26, including Standard). These counts describe this pinned catalog, not customer coverage, active deployments or a security score. Context templates, customer lists, blocked correlations and superseded definitions are excluded.

The release index binds the source commit and SHA-256 of each raw rule. Logical paths such as `cloudtrail/...` resolve below `catalog/source/aws-core-packages-2026-12-14/` at that exact commit. Profile, set and quality documents live beside this README. Existing top-level rules remain a separate legacy catalog; they are not overwritten by these snapshots. Consumers must select this package explicitly and support rule contract 3.2.0 or newer. Do not bulk-import the repository's `catalog/` tree or mix its snapshots with legacy rule IDs.

Source `enabled` and `notify` flags are preserved, including notify-enabled signals (11 / 12 / 14 in the three profiles). All package rules have no automatic response actions. Merely selecting a profile does not apply it: inspect exact rule versions, permissions, notification settings and target scope, verify telemetry requirements, and complete the owner's separate review and activation process. Source settings are not evidence of deployment or delivery. A Core home Region does not establish the recipient account or event Region.

The per-rule quality file retains the analytic assessment and telemetry caveats. Its original local native review is labeled historical. Run the public content-integrity checks with:

```sh
python3 -m unittest discover -s tests -p 'test_core_packages.py' -v
```

These checks verify source hashes, identity/version/effects, quality pins and cumulative recipe membership. They do not run the Core evaluator, authorize an owner, dispatch notifications, configure CloudTrail/EventBridge, prove event delivery, or activate rules. In particular, GuardDuty findings and GuardDuty administrative API calls have different delivery paths; Secrets Manager/SSM read-management events and DynamoDB Scan data events need the appropriate source logging and forwarding. DynamoDB export event-category evidence must be checked before category-specific setup. No customer logging, selector, permission or cost change is made by this catalog.

AWS setup references: [CloudTrail events delivered to EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) and [DynamoDB CloudTrail logging](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/logging-using-cloudtrail.html). These describe source configuration; configured logging alone is not proof of delivery to a selected Core.
