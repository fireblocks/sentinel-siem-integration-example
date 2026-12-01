# Fireblocks audit events in Microsoft Sentinel

This repository contains example code. Review and adapt it to your environment before you use it in production.

The examples send Fireblocks audit events into Microsoft Sentinel. Each example deploys an Azure Function with a Bicep template, writes events to a Sentinel custom table through a data collection rule, and includes sample analytics rules written in KQL.

| Folder | Source | Table | Name prefix |
| --- | --- | --- | --- |
| [`polling/`](polling/README.md) | Fireblocks Audit Logs API, read every minute by a timer-triggered Function | `FireblocksAudit_CL` | `fbsent` |
| [`webhook/`](webhook/README.md) | Fireblocks Console audit event webhook, which posts events in the categories you select to an HTTP-triggered Function | `FireblocksWebhook_CL` | `fbhook` |

The folders use different resource prefixes, table names and deployment names (`main` for `polling/` and `webhook` for `webhook/`), so both can be deployed into the same resource group and Log Analytics workspace.

## Prerequisites

Both examples need the following.

- The Azure CLI with Bicep, signed in with `az login`.
- Azure Functions Core Tools v4.
- Python 3.13.
- An Azure subscription with a resource group and a Log Analytics workspace in the same region as the resource group.
- Permission to create resources and role assignments in the resource group and to enable Microsoft Sentinel on the workspace.
- A Fireblocks workspace. The Audit Logs API needs an API key with the Auditor role, and the webhook needs a Console administrator who can add an audit-event webhook.

## Tests

Each folder has unit tests that use fakes and the Python standard library, so they need no network access and no Azure resources. Run them from inside the folder.

```bash
cd polling && python3.13 -m unittest discover -s tests -v
cd ../webhook && python3.13 -m unittest discover -s tests -v
```

## License

This repository is released under the MIT License. See [LICENSE](LICENSE).
