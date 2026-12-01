# Fireblocks audit events to Microsoft Sentinel by webhook

This folder deploys an Azure Function that receives the Fireblocks Console audit-event webhook and writes each event into a Microsoft Sentinel custom table named `FireblocksWebhook_CL`. It also contains three sample analytics rules for the table, a saved function that returns one row per event, an optional job that reads the Audit Logs API on a schedule, and a generator that sends synthetic or replayed events so the rules can be tested.

Run every command in this guide from the `webhook/` folder.

## What the template deploys

The template `infra/main.bicep` enables Microsoft Sentinel on an existing Log Analytics workspace and creates the following resources in the resource group.

| Resource | Purpose |
| --- | --- |
| Custom table `FireblocksWebhook_CL` | Holds one row per audit event |
| Data collection rule `<namePrefix>-dcr` (kind `Direct`) | Accepts rows from the Logs Ingestion API and writes them to the table |
| Saved function `FireblocksWebhookDedup` | Returns the earliest row for each `EventId`, and is the source of the analytics rules |
| Key Vault | Stores the webhook secret as `fireblocks-webhook-secret` and the optional Fireblocks API credentials as `fireblocks-api-key` and `fireblocks-secret-key` |
| Storage account | Holds the Function deployment package and the queue `fb-audit-webhook`. The Functions host creates the poison queue `fb-audit-webhook-poison`, and the code creates the Table Storage tables `fbstate` (reconcile position) and `fbcapture` (capture records) at run time |
| Application Insights | Receives the Function logs, using the same Log Analytics workspace |
| Function App on the Flex Consumption plan | Runs the receiver, the queue processor and the optional reconcile job with a system-assigned managed identity |
| Role assignments | Give the Function identity the access that it needs, and give the deploying person access when `adminPrincipalId` is set |

## Prerequisites

You need the following tools and access.

- The Azure CLI with Bicep, Azure Functions Core Tools v4 and Python 3.13.
- An Azure subscription, an existing resource group, and an existing Log Analytics workspace in the same region as that resource group.
- Permission to create resources and role assignments in the resource group, and to enable Microsoft Sentinel on the workspace.
- A Fireblocks Console administrator who can add an audit-event webhook.
- For the reconcile job and for `tools/capture_sample.py` only, a Fireblocks API key with the Auditor role and the matching private key file. Keep the private key file under `secrets/`, which `.gitignore` excludes.

Sign in with `az login` and select the subscription with `az account set --subscription <subscription-id>`.

## Deploy

```bash
az deployment group create -g <resource-group> -n webhook -f infra/main.bicep \
  -p workspaceName=<workspace-name> \
     fireblocksBasePath=<api-base-path> \
     'allowedSourceIps=["203.0.113.10"]' \
     adminPrincipalId=$(az ad signed-in-user show --query id -o tsv)
```

Set `allowedSourceIps` to the source addresses of Fireblocks deliveries for your region to restrict the endpoint to them, and replace `203.0.113.10` with those addresses. Leave the parameter out to apply no address restriction. Add `--what-if` to the command, or run `az deployment group what-if` with the same arguments, to preview the changes.

The template accepts the following parameters.

| Parameter | Meaning | Default |
| --- | --- | --- |
| `workspaceName` | Name of the existing Log Analytics workspace in the resource group | Required |
| `fireblocksBasePath` | Fireblocks API base path, which the reconcile job uses: `https://api.fireblocks.io/v1` for US, `https://eu-api.fireblocks.io/v1` for EU, `https://eu2-api.fireblocks.io/v1` for EU2 and `https://sandbox-api.fireblocks.io/v1` for a Sandbox workspace | Required |
| `namePrefix` | Lowercase prefix of 3 to 10 characters that begins the resource names | `fbhook` |
| `location` | Region of the resources, which must match the region of the workspace | The resource group location |
| `adminPrincipalId` | Object ID of the person deploying, who receives Key Vault Secrets Officer on the vault and Monitoring Metrics Publisher on the data collection rule | Empty, which skips both assignments |
| `webhookAuthMode` | How the receiver treats a delivery. `jwt` verifies the HS256 token in the `x-webhook-secret` header and queues the delivery. `capture` stores a sanitized record of the delivery for inspection and queues nothing | `jwt` |
| `allowedSourceIps` | Array of IPv4 addresses that may reach the Function app. Each address becomes an allow rule for a single address, and any other address is denied. When the array is empty, no address restriction applies and the token in the `x-webhook-secret` header is the access control | Empty array |
| `alwaysReadyReceivers` | Number of always-ready instances for the receiver, from 0 to 2. Fireblocks waits up to 10 seconds for a response, and an always-ready instance answers without a cold start. With 0 the app scales to zero | `1` |
| `enableReconcile` | Turns on the reconcile job, which reads the Audit Logs API on a schedule and uploads the events it reads. When `true`, the Function app also references the Fireblocks API key and private key from Key Vault | `false` |
| `reconcileSchedule` | NCRONTAB schedule of the reconcile job, stored as the app setting `RECONCILE_SCHEDULE` | `0 */10 * * * *` |
| `reconcileOverlapMs` | Milliseconds that each reconcile run queries again, stored as the app setting `RECONCILE_OVERLAP_MS` | `120000` |

The deployment outputs `functionAppName`, `keyVaultName`, `workspaceName`, `dcrEndpoint`, `dcrImmutableId`, `streamName`, `stateAccountUrl`, `webhookUrl`, `webhookQueueName` and `webhookPoisonQueueName`. Read one with `az deployment group show -g <resource-group> -n webhook --query properties.outputs.<name>.value -o tsv`. Use the deployment name `webhook` so the deployment record does not share a name with another deployment in the resource group.

### Source address restriction

The allow rules apply to the Function app site that serves the webhook URL. A delivery from an address that is not on the list is rejected by the platform before it reaches the Function, so it does not appear in the Function logs. The deployment site (`scm`) that `func azure functionapp publish` uses is not restricted by address, so publishing works from any machine.

## Store the webhook secret

The receiver verifies the token that Fireblocks sends in the `x-webhook-secret` header with a secret that you choose and enter in both Key Vault and the Console. Use a random secret of at least 32 bytes. The Function reads it through a Key Vault reference. The receiver answers 503 while the secret is empty or the reference is unresolved.

```bash
KV=$(az deployment group show -g <resource-group> -n webhook --query properties.outputs.keyVaultName.value -o tsv)
WEBHOOK_SECRET=$(openssl rand -hex 32)
az keyvault secret set --vault-name $KV -n fireblocks-webhook-secret --file <(printf %s "$WEBHOOK_SECRET") >/dev/null
az functionapp restart -g <resource-group> -n $(az deployment group show -g <resource-group> -n webhook --query properties.outputs.functionAppName.value -o tsv)
printf '%s\n' "$WEBHOOK_SECRET"   # enter this value in the Console
```

## Publish the Functions

```bash
FUNC=$(az deployment group show -g <resource-group> -n webhook --query properties.outputs.functionAppName.value -o tsv)
(cd function && func azure functionapp publish "$FUNC")
```

## Connect the Console webhook

1. In the Fireblocks Console, open Settings, then Audit log, then Manage subscriptions, then Webhooks, and add a webhook.
2. Enter a name and select the audit categories to send.
3. Enter the value of the `webhookUrl` output as the URL, which ends with `/api/audit_webhook`.
4. Enter the webhook secret from the previous step in the secret key field.

Fireblocks waits up to 10 seconds for a 2xx response, so the receiver returns 200 and the Functions host writes the delivery to the queue, and the processor works on it afterwards.

## Confirm events in Sentinel

Trigger an event in a selected category and run the following query in the workspace Logs blade.

```kusto
FireblocksWebhook_CL
| where Channel == "webhook"
| order by TimeGenerated desc
| take 10
```

Rows appear after the Log Analytics ingestion delay. The queue and its poison queue are named by the `webhookQueueName` and `webhookPoisonQueueName` outputs.

## Send test events

The generator writes synthetic or replayed events straight to the data collection rule with `Channel = "synthetic"` and `Synthetic = true`, so the analytics rules can be tested without waiting for activity. It needs the Monitoring Metrics Publisher role on the rule, which the deployment grants when `adminPrincipalId` is set.

```bash
python3.13 -m venv .venv && .venv/bin/pip install -r function/requirements.txt
cp .env.example .env   # set DCR_ENDPOINT and DCR_IMMUTABLE_ID from the deployment outputs
set -a; source .env; set +a
.venv/bin/python tools/generate.py scenario policy-change
```

The available scenarios are `off-hours-admin`, `policy-change` and `rejection-burst`. The command `tools/generate.py replay <file>` sends the events in a JSON file and shifts their timestamps so that the newest event lands at the current time.

## Inspect deliveries in capture mode

Capture mode shows the headers and the body of a delivery without queueing it. Run the deployment command again with `webhookAuthMode=capture` and the same other parameters, including `allowedSourceIps`, connect the Console webhook, trigger an event, and print the records. `tools/show_capture.py` needs the Storage Table Data Reader role on the storage account, and `--delete` needs Storage Table Data Contributor. The template does not assign these roles to the deploying user.

```bash
set -a; source .env; set +a   # STATE_ACCOUNT_URL is the stateAccountUrl output
.venv/bin/python tools/show_capture.py
```

In capture mode the receiver does not check the token. It stores a sanitized record in the table `fbcapture` and answers 200 with the body `captured`. It answers 503 when no capture store is available and 500 when storing the record fails. The record lists the header names, the content type, the first word of an `Authorization` header, the body with sensitive values redacted, and a one-line `body_shape`. Redaction is by key name: a value is replaced with `[redacted]` when its key contains, in any letter case, one of `secret`, `signature`, `password`, `token`, `authorization`, `private`, `apikey`, `api_key`, `credential`, `passphrase`, `seed`, `mnemonic`, `otp` or `cookie`. The `secret_header` block describes the `x-webhook-secret` header without its value. `has_three_dot_separated_base64url_parts` is `true` for a JWT-shaped value, and `hs256_signature_valid_with_configured_secret` is `true` when the token is signed with the secret in Key Vault.

The table keeps at most 10 records (`WEBHOOK_CAPTURE_MAX`) and removes records older than 7 days (`WEBHOOK_CAPTURE_RETENTION_DAYS`) when it writes the next record. Run `.venv/bin/python tools/show_capture.py --delete` to delete the table. Run the deployment command again with `webhookAuthMode=jwt` and the same other parameters, including `allowedSourceIps`, to forward events.

## Save events from the API

`tools/capture_sample.py` saves the events of the last 24 hours to `samples/audit_sample.json` and prints every category, subject and event name it finds, followed by the first event so that the field names and the timestamp unit are visible. Set `FIREBLOCKS_API_KEY` and `FIREBLOCKS_SECRET_KEY_PATH` in `.env`. Set `FIREBLOCKS_BASE_PATH` in `.env` to the API base path of your environment, which is `https://api.fireblocks.io/v1` for US, `https://eu-api.fireblocks.io/v1` for EU, `https://eu2-api.fireblocks.io/v1` for EU2 and `https://sandbox-api.fireblocks.io/v1` for a Sandbox workspace, because `.env.example` uses the Sandbox host. The `samples/` folder is excluded by `.gitignore` because the file holds workspace data.

```bash
set -a; source .env; set +a
.venv/bin/python tools/capture_sample.py --hours 24
```

## Reconcile job

The function `poll_audit_logs` is a timer-triggered job that reads the Audit Logs API and uploads the events it reads with `Channel = "poll"`. The template disables it through the app setting `AzureWebJobs.poll_audit_logs.Disabled` while `enableReconcile` is `false`. To enable it, store the Fireblocks credentials in Key Vault and run the deployment command again with `-p enableReconcile=true` and the same other parameters, including `allowedSourceIps`. The Function app references the credentials only when `enableReconcile` is `true`.

```bash
KV=$(az deployment group show -g <resource-group> -n webhook --query properties.outputs.keyVaultName.value -o tsv)
read -rs FIREBLOCKS_API_KEY   # paste the API key and press Enter
FIREBLOCKS_SECRET_KEY_PATH=secrets/fireblocks_secret.key
az keyvault secret set --vault-name $KV -n fireblocks-api-key --file <(printf %s "$FIREBLOCKS_API_KEY") >/dev/null
az keyvault secret set --vault-name $KV -n fireblocks-secret-key --file "$FIREBLOCKS_SECRET_KEY_PATH" >/dev/null
```

The job reads the API base path from `fireblocksBasePath`.

Each run requests the events from the stored start time to the current time, drops events whose id is in the stored seen list (at most 500 entries and 30000 serialized characters, with the oldest ids dropped first), uploads the rest, and then stores the new position in the table `fbstate`. The new start time is the current time minus `RECONCILE_OVERLAP_MS`, so each run queries that margin again. The first run starts `RECONCILE_LOOKBACK_MS` before the current time, which is 3600000 milliseconds when the setting is absent. A run fetches up to 50 pages of 500 events. When it reaches 50 pages it uploads what it fetched and logs an error that contains `AUDIT_POLL_CAP_HIT`. The next start time is the newest event timestamp minus the overlap. When that value is not later than the previous start time, the next start time is the newest event timestamp, or 1 millisecond after the previous start time when that is later.

## How it works

```
Fireblocks Console audit-event webhook
   │  POST with the x-webhook-secret header
   ▼
audit_webhook (HTTP trigger, anonymous authorization, always-ready instance, optional address allow list)
   │  verifies the header, wraps the raw body in an envelope, returns 200
   ▼
Storage queue fb-audit-webhook ──(5 failed attempts)──▶ fb-audit-webhook-poison
   │
   ▼
process_webhook_event (queue trigger)  ── parses the events and maps rows with Channel = webhook
   │  Logs Ingestion API
   ▼
Data collection rule (Direct) ──▶ FireblocksWebhook_CL ──▶ FireblocksWebhookDedup ──▶ Sentinel analytics rules (kql/)
   ▲                                     ▲
   │  Logs Ingestion API                 └── tools/generate.py (Channel = synthetic)
poll_audit_logs (timer, optional)
      GET /v1/management/audit_logs  →  Channel = poll
```

The three functions are defined in `function/function_app.py` and use the code in `function/webhook.py` and `function/poller.py`.

### Receiver

`audit_webhook` accepts `POST /api/audit_webhook`. The HTTP trigger uses anonymous authorization, and the receiver authenticates each request with the signed token in the `x-webhook-secret` header instead of an Azure function key. In `jwt` mode the receiver does the following for each delivery.

1. It answers 413 when the body is larger than `WEBHOOK_MAX_BODY_BYTES` (32768 bytes) or the declared `Content-Length` is larger. This check runs before the credential check.
2. It answers 503 when `WEBHOOK_SECRET` is empty or an unresolved Key Vault reference.
3. It verifies that the `x-webhook-secret` header is an HS256 JWT signed with the configured secret and with an `exp` claim in the future, comparing the signature in constant time. Any other value receives a 401 with the body `unauthorized`.
4. It answers 400 when the body is not UTF-8.
5. It wraps the body, the content type and the headers `content-type`, `content-length`, `user-agent`, `x-forwarded-for`, `x-forwarded-proto`, `x-request-id` and `traceparent` in a JSON envelope. It answers 413 when the envelope is longer than `WEBHOOK_MAX_ENVELOPE_CHARS` (45000 characters), which keeps it within the queue message size.
6. It writes the envelope to the queue and answers 200.

The receiver logs the mode, the status code, the body size and the outcome of each delivery. The receiver does not log header values or request bodies.

### Processor

`process_webhook_event` reads one envelope from the queue and parses the body. The body can be a single event, a list of events, an object with an `events` list, or an object with a `data` list or object, with wrappers nested up to 3 levels and up to 1000 events in one message. The processor maps each event to a row and uploads the rows to the data collection rule.

A message that fails is retried and then moved to `fb-audit-webhook-poison` after 5 attempts (`maxDequeueCount` in `function/host.json`), with a 30 second visibility timeout between attempts. The log line below uses the `WEBHOOK_MAX_DEQUEUE` app setting (default 5) to recognize the last attempt, and the setting must equal `maxDequeueCount` in `function/host.json`. A body that is not valid JSON, or that contains no recognizable event, fails in the same way, so the message is kept in the poison queue for inspection.

On the last attempt the processor logs an error that starts with `WEBHOOK_POISON:`. Create a scheduled query alert in Application Insights that runs every 5 minutes and fires when the count is above 0.

```kusto
AppTraces
| where Message startswith "WEBHOOK_POISON:"
| summarize Poisoned = count() by bin(TimeGenerated, 5m)
```

To inspect a poisoned message, run `az storage message peek --queue-name fb-audit-webhook-poison --account-name <storage-account-name> --auth-mode login`, which needs a Storage Queue Data role on the storage account that the template does not assign to the deploying user. After the cause is fixed, copy the message back to `fb-audit-webhook` to process it again.

### Table columns

| Column | Type | Content |
| --- | --- | --- |
| `TimeGenerated` | datetime | The `timestamp` or `createdAt` field of the event, read as epoch seconds, epoch milliseconds, ISO 8601 text or JavaScript Date text, or the time of receipt when neither field is readable |
| `EventId` | string | The event `id`, or a SHA-256 hash of the event prefixed `h-` when it has no `id`. Events with identical content share a hash |
| `Category`, `Subject`, `Event` | string | The audit event classification fields |
| `UserName`, `UserId` | string | The `user` and `userId` fields of the event |
| `FbTenantId` | string | The `tenantId` field of the event |
| `Synthetic` | boolean | `true` for rows sent by `tools/generate.py` |
| `Channel` | string | `webhook` for the receiver and processor, `poll` for the reconcile job and `synthetic` for the generator |
| `Raw` | dynamic | The complete event |

### Duplicate rows

The queue delivers each message at least once, so a message that is processed more than once writes the same event more than once. `FireblocksWebhookDedup` returns the earliest row for each `EventId` and adds `IngestedAt`, the ingestion time of that row. The analytics rules read the function. The `Channel` column records which path wrote each row, and its values are `webhook`, `poll` and `synthetic`. `EventId` is the event `id` when the payload has one and otherwise a hash prefixed `h-`. With `enableReconcile=true` the table also holds rows from the reconcile job.

## Detection rules

The files in `kql/` are queries for scheduled analytics rules. Create a rule in Sentinel from each rule file and use the run frequency and query period stated in the first comment of the file. The rules read the `FireblocksWebhookDedup` function that the template deploys.

| File | Detects | Run frequency | Query period |
| --- | --- | --- | --- |
| `kql/policy_change.kql` | Any event in the `Policies` category | 5 minutes | 1 day |
| `kql/off_hours_admin_change.kql` | A user, role or IP allowlist change outside 07:00 to 19:59 UTC | 15 minutes | 1 day |
| `kql/rejection_burst.kql` | 5 or more rejected or policy-blocked transactions by one user in 10 minutes | 5 minutes | 10 minutes |

The policy and off-hours rules select rows with `IngestedAt` and include 5 minutes of slack beyond the run frequency, so rows that arrive after their event time are still evaluated, and they need the 1 day query period for that reason. The slack lets consecutive runs see the same row, so group alerts into one incident per user. Adjust the business hours in the off-hours rule to your time zone.

Trigger each rule with `tools/generate.py scenario <name>` and confirm that an incident appears.

## Security

- The Function reaches Azure with a managed identity, so no Azure client secret exists. The webhook secret and the Fireblocks credentials are stored in Key Vault as secrets that the app settings reference, and the app settings hold no Fireblocks or webhook secret values.
- The receiver compares signatures in constant time, returns the same `unauthorized` response for every credential failure, and checks the body size before the credential.
- The `secret_header` report in a capture record never stores the header value or the signature. It stores the decoded JWT header and payload with values under sensitive key names redacted. For a request body that is not JSON, only values under key names that match the redaction list are removed.
- The receiver validates the HS256 signature against the configured secret and requires `exp` to be a number in the future. The token is not bound to the request body, so a valid token authorizes any body until its `exp`.
- With an empty `allowedSourceIps` the endpoint accepts requests from any address and the signed token is the only access control. Every request, including an unauthenticated one, invokes the Function (`maximumInstanceCount` is 2), and the platform buffers the body before the receiver's size check. `allowedSourceIps` takes single IPv4 addresses, and the template adds `/32` to each.
- Capture mode answers requests without authentication and stores a sanitized record of each one in `fbcapture`. A record holds the redacted event body, `x-forwarded-for` and `user-agent`, which can include user names, user IDs and client addresses. Any caller can add records until the 10 are used, and records older than 7 days are purged when the next capture request writes. Use it for short setup sessions with `allowedSourceIps` set, and run `python tools/show_capture.py --delete` to remove the table.
- The poison queue `fb-audit-webhook-poison` holds the complete envelope, which is the body and the selected headers, of every message that failed, until you delete it.
- The Function identity receives Monitoring Metrics Publisher on the data collection rule, Key Vault Secrets User on the vault, and Storage Blob Data Owner, Storage Table Data Contributor and Storage Queue Data Contributor on the storage account.
- The storage account disables shared-key access and public blob access and requires TLS 1.2. The Function app accepts HTTPS only, disables FTPS and requires TLS 1.2.
- No diagnostic settings are configured on Key Vault or on the storage account.
- Key Vault uses Azure RBAC with purge protection and a 7 day soft-delete retention, so the name of a deleted vault stays reserved for 7 days.
- `function/requirements.txt` pins every dependency and is resolved from `function/requirements.in`. Run `pip-audit -r function/requirements.txt` to check the pinned versions.
- Key Vault, the storage account and the data collection rule endpoint use public endpoints that are protected by Microsoft Entra authentication and role assignments. The template configures no storage or Key Vault firewall rules and no private endpoints. Application Insights writes to the same Log Analytics workspace as Sentinel.
- The Function identity can read every secret in the vault. The app settings reference the Fireblocks API key and the private key only when `enableReconcile` is `true`.
- Anyone who holds the webhook secret can create valid tokens and write arbitrary rows into the table.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

The tests use fakes and the Python standard library, so they need no network access and no Azure resources. They cover header validation, size limits, the capture sanitizer, the accepted payload shapes, the retry and poison logging of the processor, and the reconcile poller.

## Layout

| Path | Purpose |
| --- | --- |
| `infra/main.bicep` | Sentinel onboarding, table, data collection rule, saved function, Key Vault, storage and queue, Application Insights, Function App and role assignments |
| `function/function_app.py` | The three functions `audit_webhook`, `process_webhook_event` and `poll_audit_logs` |
| `function/webhook.py` | The receiver, the capture sanitizer, the event parser and the queue processor, all plain Python |
| `function/poller.py` | The reconcile poller, the row mapping and the Azure clients |
| `function/requirements.in`, `function/requirements.txt` | Direct dependencies and the pinned dependency set |
| `function/host.json`, `function/.funcignore`, `function/local.settings.json.example` | Function host settings, files excluded from publishing, and an example of local settings |
| `tools/generate.py` | Sends synthetic scenarios or replays a saved sample |
| `tools/show_capture.py` | Prints the capture records, or deletes the capture table |
| `tools/capture_sample.py` | Saves events from the API and prints the event vocabulary |
| `kql/` | The `FireblocksWebhookDedup` function and the three analytics rule queries |
| `tests/` | Unit tests for the poller and the webhook |
| `.env.example` | Environment variables used by the tools |
