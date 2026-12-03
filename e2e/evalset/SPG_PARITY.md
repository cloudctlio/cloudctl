# SPG across IaC tools (orders app)

Same fix in Terraform, CDK and Pulumi: 10 of 10 faults.
Right resource in each tool: Terraform 10, CDK 10, Pulumi 10 of 10.

Offline only: the CDK and Pulumi apps are not synthesized or deployed here, and drift is synthetic.

| fault | same | Terraform | CDK | Pulumi |
|---|---|---|---|---|
| o01 | yes | worker permission revert_change | worker permission revert_change | worker permission revert_change |
| o02 | yes | worker capacity revert_change | worker capacity revert_change | worker capacity revert_change |
| o03 | yes | api reference revert_change | api reference revert_change | api reference revert_change |
| o04 | yes | order_processed event_routing revert_change; worker timeout revert_change | order_processed event_routing revert_change; worker timeout revert_change | order_processed event_routing revert_change; worker timeout revert_change |
| o06 | yes | orders capacity revert_change | orders capacity revert_change | orders capacity revert_change |
| o08 | yes | get_order event_routing revert_change | get_order event_routing revert_change | get_order event_routing revert_change |
| o10 | yes | worker reference revert_change | worker reference revert_change | worker reference revert_change |
| o05 | yes | worker event_routing reapply_iac | worker event_routing reapply_iac | worker event_routing reapply_iac |
| o07 | yes | notifier reference reapply_iac | notifier reference reapply_iac | notifier reference reapply_iac |
| o09 | yes | default throttling reapply_iac | default throttling reapply_iac | default throttling reapply_iac |
