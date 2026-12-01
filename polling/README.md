# Fireblocks audit logs to Microsoft Sentinel by polling

This folder deploys an Azure Function that reads the Fireblocks Audit Logs API once a minute and writes each event into a Microsoft Sentinel custom table named `FireblocksAudit_CL`. It also contains three sample analytics rules for the table and a generator that sends synthetic or replayed events so the rules can be tested.

Run every command in this guide from the `polling/` folder.

## What the template deploys

The template `infra/main.bicep` enables Microsoft Sentinel on an existing Log Analytics workspace and creates the following resources in the resource group.

| Resource | Purpose |
| --- | --- |
| Custom table `FireblocksAudit_CL` | Holds one row per audit event |
| Data collection rule `<namePrefix>-dcr` (kind `Direct`) | Accepts rows from the Logs Ingestion API and writes them to the table |
| Key Vault | Holds the Fireblocks API key and its private key, which you store after deployment, as the secrets `fireblocks-api-key` and `fireblocks-secret-key` |
| Storage account | Holds the Function deployment package. The code creates the Table Storage table `fbstate`, which records the poller position, at run time |
| Application Insights | Receives the Function logs, using the same Log Analytics workspace |
| Function App on the Flex Consumption plan | Runs the timer-triggered poller with a system-assigned managed identity |
| Role assignments | Give the Function identity the access that it needs, and give the deploying person access when `adminPrincipalId` is set |

## Prerequisites

You need the following tools and access.

- The Azure CLI with Bicep, Azure Functions Core Tools v4 and Python 3.13.
- An Azure subscription, an existing resource group, and an existing Log Analytics workspace in the same region as that resource group.
- Permission to create resources and role assignments in the resource group, and to enable Microsoft Sentinel on the workspace.
- A Fireblocks API key with the Auditor role and the matching private key file. Create the API key as a workspace administrator and keep the private key file under `secrets/`, which `.gitignore` excludes.

Sign in with `az login` and select the subscription with `az account set --subscription <subscription-id>`.

## Deploy

```bash
az deployment group create -g <resource-group> -n main -f infra/main.bicep \
  -p workspaceName=<workspace-name> \
     fireblocksBasePath=<api-base-path> \
     adminPrincipalId=$(az ad signed-in-user show --query id -o tsv)
```

Add `--what-if` to the command, or run `az deployment group what-if` with the same arguments, to preview the changes.

The template accepts the following parameters.

| Parameter | Meaning | Default |
| --- | --- | --- |
| `workspaceName` | Name of the existing Log Analytics workspace in the resource group | Required |
| `fireblocksBasePath` | Fireblocks API base path for your workspace environment: `https://api.fireblocks.io/v1` for US, `https://eu-api.fireblocks.io/v1` for EU, `https://eu2-api.fireblocks.io/v1` for EU2 and `https://sandbox-api.fireblocks.io/v1` for a Sandbox workspace | Required |
| `namePrefix` | Lowercase prefix of 3 to 10 characters that begins the resource names | `fbsent` |
| `location` | Region of the resources, which must match the region of the workspace | The resource group location |
| `adminPrincipalId` | Object ID of the person deploying, who receives Key Vault Secrets Officer on the vault and Monitoring Metrics Publisher on the data collection rule | Empty, which skips both assignments |

The deployment outputs `functionAppName`, `keyVaultName`, `workspaceName`, `dcrEndpoint`, `dcrImmutableId`, `streamName` and `stateAccountUrl`. Read one with `az deployment group show -g <resource-group> -n main --query properties.outputs.<name>.value -o tsv`.

## Store the Fireblocks credentials

The Function reads the API key and the private key through Key Vault references. Store them from the shell without placing the values in a file in the repository.

```bash
KV=$(az deployment group show -g <resource-group> -n main --query properties.outputs.keyVaultName.value -o tsv)
read -rs FIREBLOCKS_API_KEY   # paste the API key and press Enter
FIREBLOCKS_SECRET_KEY_PATH=secrets/fireblocks_secret.key
az keyvault secret set --vault-name $KV -n fireblocks-api-key --file <(printf %s "$FIREBLOCKS_API_KEY") >/dev/null
az keyvault secret set --vault-name $KV -n fireblocks-secret-key --file "$FIREBLOCKS_SECRET_KEY_PATH" >/dev/null
```

## Publish the Function

```bash
FUNC=$(az deployment group show -g <resource-group> -n main --query properties.outputs.functionAppName.value -o tsv)
(cd function && func azure functionapp publish "$FUNC")
```

## Confirm events in Sentinel

The Function log stream shows the line `Fetched N events, uploaded M` after each run. Open the workspace Logs blade and run the following query to see the rows.

```kusto
FireblocksAudit_CL
| where TimeGenerated > ago(1h)
| summarize Events = count() by Category, Subject, Event
```

Rows appear after the Log Analytics ingestion delay. The poller starts from the last hour on its first run and then continues from the position stored in Table Storage.

## Send test events

The generator writes synthetic or replayed events straight to the data collection rule, flagged with `Synthetic = true`, so the analytics rules can be tested without waiting for activity. It needs the Monitoring Metrics Publisher role on the rule, which the deployment grants when `adminPrincipalId` is set.

```bash
python3.13 -m venv .venv && .venv/bin/pip install -r function/requirements.txt
cp .env.example .env   # set DCR_ENDPOINT and DCR_IMMUTABLE_ID from the deployment outputs
set -a; source .env; set +a
.venv/bin/python tools/generate.py scenario policy-change
```

The available scenarios are `off-hours-admin`, `policy-change` and `rejection-burst`. The command `tools/generate.py replay <file>` sends the events in a JSON file and shifts their timestamps so that the newest event lands at the current time.

## Save events from the API

`tools/capture_sample.py` saves the events of the last 24 hours to `samples/audit_sample.json` and prints every category, subject and event name it finds, followed by the first event so that the field names and the timestamp unit are visible. Set `FIREBLOCKS_API_KEY` and `FIREBLOCKS_SECRET_KEY_PATH` in `.env`. Set `FIREBLOCKS_BASE_PATH` in `.env` to the API base path of your environment, which is `https://api.fireblocks.io/v1` for US, `https://eu-api.fireblocks.io/v1` for EU, `https://eu2-api.fireblocks.io/v1` for EU2 and `https://sandbox-api.fireblocks.io/v1` for a Sandbox workspace, because `.env.example` uses the Sandbox host. The `samples/` folder is excluded by `.gitignore` because the file holds workspace data.

```bash
set -a; source .env; set +a
.venv/bin/python tools/capture_sample.py --hours 24
```

## How it works

```
Fireblocks workspace
   │  GET /v1/management/audit_logs, once a minute, overlapping window
   ▼
Azure Function (managed identity)  ── position and seen event ids ──▶ Table Storage
   │  Logs Ingestion API
   ▼
Data collection rule (Direct) ──▶ FireblocksAudit_CL ──▶ Sentinel analytics rules (kql/)
                                          ▲
                        tools/generate.py (synthetic and replayed events)
```

The function `poll_audit_logs` in `function/function_app.py` runs on a timer at the start of every minute and calls `run_once` in `function/poller.py`. Each run does the following.

1. It loads the stored position, which is the start time of the next query and a list of recently seen event ids. On the first run the start time is one hour before the current time.
2. It requests the events from the start time to the current time in ascending order, 500 events per page and up to 50 pages.
3. It drops events whose id is in the seen list and uploads the remaining events to the data collection rule in the Logs Ingestion API, authenticating with the managed identity.
4. It stores the new position and seen list only after the upload succeeds, so a failed upload leaves the position unchanged and the next run repeats the window.

When a run reaches the end of the window, the new start time is the current time minus 2 minutes (`OVERLAP_MS`), so each run queries the previous 2 minutes again and picks up events that become available shortly after their timestamp. The seen list prevents the repeated events from being uploaded twice. It holds at most 500 entries and at most 30000 characters when serialized for Table Storage, and the oldest ids are dropped first when either limit applies.

When a run reaches the limit of 50 pages before the cursor ends, it uploads the events it fetched, sets the next start time as described below, and logs an error that contains `AUDIT_POLL_CAP_HIT`. The next start time is the newest event timestamp minus the overlap. When that value is not later than the previous start time, the next start time is the newest event timestamp, or 1 millisecond after the previous start time when that is later. An Application Insights alert on that text shows when a backlog is being worked through. When the page limit is reached and none of the fetched events has a readable timestamp, the start time stays unchanged and the next run repeats the window.

The poller accepts `timestamp` or `createdAt` as epoch seconds, epoch milliseconds or ISO 8601 text. An event without a readable timestamp receives the time of the run as `TimeGenerated`.

### Table columns

| Column | Type | Content |
| --- | --- | --- |
| `TimeGenerated` | datetime | The event timestamp |
| `EventId` | string | The event `id`, or a SHA-256 hash of the event prefixed `h-` when it has no `id` |
| `Category`, `Subject`, `Event` | string | The audit event classification fields |
| `UserName`, `UserId` | string | The `user` and `userId` fields of the event |
| `FbTenantId` | string | The `tenantId` field of the event |
| `Synthetic` | boolean | `true` for rows sent by `tools/generate.py` |
| `Raw` | dynamic | The complete event |

## Detection rules

The files in `kql/` are queries for scheduled analytics rules. Create a rule in Sentinel from each file and use the run frequency and query period stated in the first comment of the file.

| File | Detects | Run frequency | Query period |
| --- | --- | --- | --- |
| `kql/policy_change.kql` | Any event in the `Policies` category | 5 minutes | 1 day |
| `kql/off_hours_admin_change.kql` | A user, role or IP allowlist change outside 07:00 to 19:59 UTC | 15 minutes | 1 day |
| `kql/rejection_burst.kql` | 5 or more rejected or policy-blocked transactions by one user in 10 minutes | 5 minutes | 10 minutes |

The policy and off-hours rules select rows with `ingestion_time()` and include 5 minutes of slack beyond the run frequency, so rows that arrive after their event time are still evaluated, and they need the 1 day query period for that reason. The slack lets consecutive runs see the same row, so group alerts into one incident per user. Adjust the business hours in the off-hours rule to your time zone.

Trigger each rule with `tools/generate.py scenario <name>` and confirm that an incident appears.

## Security

- The Function reaches Azure with a managed identity, so no Azure client secret exists. The Fireblocks credentials are stored in Key Vault as secrets that the app settings reference, and the app settings hold no Fireblocks secret values.
- The Function identity receives Monitoring Metrics Publisher on the data collection rule, Key Vault Secrets User on the vault, and Storage Blob Data Owner, Storage Table Data Contributor and Storage Queue Data Contributor on the storage account.
- The storage account disables shared-key access and public blob access and requires TLS 1.2. The Function app accepts HTTPS only, disables FTPS and requires TLS 1.2.
- No diagnostic settings are configured on Key Vault or on the storage account.
- Key Vault uses Azure RBAC with purge protection and a 7 day soft-delete retention, so the name of a deleted vault stays reserved for 7 days.
- `function/requirements.txt` pins every dependency and is resolved from `function/requirements.in`. Run `pip-audit -r function/requirements.txt` to check the pinned versions.
- Key Vault, the storage account and the data collection rule endpoint use public endpoints that are protected by Microsoft Entra authentication and role assignments. The template configures no storage or Key Vault firewall rules and no private endpoints. Application Insights writes to the same Log Analytics workspace as Sentinel.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

The tests use fakes and the Python standard library, so they need no network access and no Azure resources.

## Layout

| Path | Purpose |
| --- | --- |
| `infra/main.bicep` | Sentinel onboarding, table, data collection rule, Key Vault, storage, Application Insights, Function App and role assignments |
| `function/function_app.py` | The timer trigger `poll_audit_logs` |
| `function/poller.py` | The poller, the row mapping and the Azure clients |
| `function/requirements.in`, `function/requirements.txt` | Direct dependencies and the pinned dependency set |
| `function/host.json`, `function/.funcignore`, `function/local.settings.json.example` | Function host settings, files excluded from publishing, and an example of local settings |
| `tools/capture_sample.py` | Saves events from the API and prints the event vocabulary |
| `tools/generate.py` | Sends synthetic scenarios or replays a saved sample |
| `kql/` | The three analytics rule queries |
| `tests/` | Unit tests for the poller |
| `.env.example` | Environment variables used by the tools |
