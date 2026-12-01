// Fireblocks audit events to Microsoft Sentinel, delivered by webhook.
// This template turns on Sentinel for an existing Log Analytics workspace and adds a custom table,
// a Direct data collection rule, a Key Vault, a storage account with a queue, and a Flex Consumption
// Function App that writes to the rule with its managed identity.
// The resource prefix, table name and deployment name are distinct from the polling example, so
// both can be deployed into the same resource group and workspace.

targetScope = 'resourceGroup'

@description('Short lowercase prefix used to name resources. Use a different prefix for each deployment in the same resource group.')
@minLength(3)
@maxLength(10)
param namePrefix string = 'fbhook'

param location string = resourceGroup().location

@description('Fireblocks API base path for your workspace environment, for example https://api.fireblocks.io/v1.')
param fireblocksBasePath string

@description('Name of an existing Log Analytics workspace in this resource group. It must be in the same region as the resource group.')
param workspaceName string

@description('Object ID of the person deploying. Grants Key Vault Secrets Officer (to store the webhook secret) and Monitoring Metrics Publisher on the rule (to run the generator). Leave empty to skip.')
param adminPrincipalId string = ''

@description('How the webhook receiver checks deliveries. Use jwt, which accepts the HS256 token in the x-webhook-secret header. Use capture to store a sanitized record of each delivery for inspection; capture forwards nothing to Sentinel.')
@allowed([
  'capture'
  'jwt'
])
param webhookAuthMode string = 'jwt'

@description('Addresses allowed to reach the Function app, for example ["203.0.113.10"]. When the list is empty, no address restriction applies and the signed token in the x-webhook-secret header is the only access control.')
param allowedSourceIps array = []

@description('Number of always-ready instances for the receiver. Fireblocks waits up to 10 seconds for a response, so an always-ready instance answers without a cold start. Set 0 to let the app scale to zero.')
@minValue(0)
@maxValue(2)
param alwaysReadyReceivers int = 1

@description('Run the reconcile poller, which reads the Audit Logs API on a schedule and uploads the events it reads. It is off by default. Set true to enable it.')
param enableReconcile bool = false

@description('NCRONTAB schedule of the reconcile poller.')
param reconcileSchedule string = '0 */10 * * * *'

@description('Overlap, in milliseconds, that each reconcile run re-queries to catch late events.')
param reconcileOverlapMs int = 120000

var suffix = uniqueString(resourceGroup().id)
var tableName = 'FireblocksWebhook_CL'
var streamName = 'Custom-${tableName}'
var webhookQueueName = 'fb-audit-webhook'

var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'EventId', type: 'string' }
  { name: 'Category', type: 'string' }
  { name: 'Subject', type: 'string' }
  { name: 'Event', type: 'string' }
  { name: 'UserName', type: 'string' }
  { name: 'UserId', type: 'string' }
  { name: 'FbTenantId', type: 'string' }
  { name: 'Synthetic', type: 'boolean' }
  { name: 'Channel', type: 'string' }
  { name: 'Raw', type: 'dynamic' }
]

var roles = {
  monitoringMetricsPublisher: '3913510d-42f4-4e42-8a64-420c390055eb'
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  storageTableDataContributor: '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
  storageQueueDataContributor: '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
  keyVaultSecretsUser: '4633458b-17de-408a-b874-0445c86b69e6'
  keyVaultSecretsOfficer: 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'
}

// ---------------------------------------------------------------- Sentinel

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: workspace
  name: 'default'
  properties: {}
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    schema: {
      name: tableName
      columns: columns
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: '${namePrefix}-dcr'
  location: location
  kind: 'Direct'
  properties: {
    streamDeclarations: {
      '${streamName}': { columns: columns }
    }
    destinations: {
      logAnalytics: [
        { name: 'sentinel', workspaceResourceId: workspace.id }
      ]
    }
    dataFlows: [
      {
        streams: [streamName]
        destinations: ['sentinel']
        transformKql: 'source'
        outputStream: streamName
      }
    ]
  }
  dependsOn: [table]
}

// The rules in kql/ read this function so that an event processed more than once counts once.
resource dedupeFunction 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'FireblocksWebhookDedup'
  properties: {
    category: 'Fireblocks'
    displayName: 'FireblocksWebhookDedup'
    query: loadTextContent('../kql/FireblocksWebhookDedup.kql')
    functionAlias: 'FireblocksWebhookDedup'
    version: 2
  }
  dependsOn: [table]
}

// --------------------------------------------------------- Secrets and state

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: take('${namePrefix}-kv-${suffix}', 24)
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 7
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: take('${namePrefix}st${suffix}', 24)
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

resource deployContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'deploy'
}

resource queueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

// The Functions host creates the matching '-poison' queue when a message fails 5 times.
resource webhookQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueService
  name: webhookQueueName
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${namePrefix}-ai'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: workspace.id
  }
}

// ----------------------------------------------------------------- Function

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${namePrefix}-plan'
  location: location
  kind: 'functionapp'
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  properties: { reserved: true }
}

// The Fireblocks credentials are referenced only when the reconcile job is enabled.
var reconcileCredentialSettings = enableReconcile ? [
  { name: 'FIREBLOCKS_API_KEY', value: '@Microsoft.KeyVault(VaultName=${vault.name};SecretName=fireblocks-api-key)' }
  { name: 'FIREBLOCKS_SECRET_KEY', value: '@Microsoft.KeyVault(VaultName=${vault.name};SecretName=fireblocks-secret-key)' }
] : []

resource app 'Microsoft.Web/sites@2024-04-01' = {
  name: '${namePrefix}-func-${suffix}'
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    publicNetworkAccess: 'Enabled'
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${deployContainer.name}'
          authentication: { type: 'SystemAssignedIdentity' }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 2
        instanceMemoryMB: 2048
        alwaysReady: alwaysReadyReceivers > 0 ? [
          { name: 'http', instanceCount: alwaysReadyReceivers }
        ] : []
      }
      runtime: { name: 'python', version: '3.13' }
    }
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      // The webhook endpoint is anonymous. The receiver authenticates each request with
      // the signed token in the x-webhook-secret header, and allowedSourceIps adds an
      // optional address restriction. The deployment (scm) site is left open to
      // publishing from any address.
      ipSecurityRestrictionsDefaultAction: empty(allowedSourceIps) ? 'Allow' : 'Deny'
      ipSecurityRestrictions: [for (ip, i) in allowedSourceIps: {
        name: 'allow-${i}'
        description: 'Allowed source address'
        action: 'Allow'
        priority: 100 + i
        ipAddress: '${ip}/32'
      }]
      scmIpSecurityRestrictionsUseMain: false
      scmIpSecurityRestrictionsDefaultAction: 'Allow'
      appSettings: concat([
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
        { name: 'FIREBLOCKS_BASE_PATH', value: fireblocksBasePath }
        { name: 'DCR_ENDPOINT', value: dcr.properties.endpoints.logsIngestion }
        { name: 'DCR_IMMUTABLE_ID', value: dcr.properties.immutableId }
        { name: 'DCR_STREAM_NAME', value: streamName }
        { name: 'STATE_ACCOUNT_URL', value: storage.properties.primaryEndpoints.table }
        { name: 'AzureWebJobs.poll_audit_logs.Disabled', value: enableReconcile ? 'false' : 'true' }
        { name: 'RECONCILE_SCHEDULE', value: reconcileSchedule }
        { name: 'RECONCILE_OVERLAP_MS', value: string(reconcileOverlapMs) }
        { name: 'WEBHOOK_QUEUE_NAME', value: webhookQueue.name }
        { name: 'WEBHOOK_AUTH_MODE', value: webhookAuthMode }
        { name: 'WEBHOOK_MAX_DEQUEUE', value: '5' }
        { name: 'WEBHOOK_SECRET', value: '@Microsoft.KeyVault(VaultName=${vault.name};SecretName=fireblocks-webhook-secret)' }
      ], reconcileCredentialSettings)
    }
  }
}

// -------------------------------------------------------------- Permissions

resource ingestRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: dcr
  name: guid(dcr.id, app.id, roles.monitoringMetricsPublisher)
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.monitoringMetricsPublisher)
  }
}

resource vaultReadRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: vault
  name: guid(vault.id, app.id, roles.keyVaultSecretsUser)
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultSecretsUser)
  }
}

var storageRoleIds = [
  roles.storageBlobDataOwner
  roles.storageTableDataContributor
  roles.storageQueueDataContributor
]

resource storageRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for roleId in storageRoleIds: {
  scope: storage
  name: guid(storage.id, app.id, roleId)
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleId)
  }
}]

resource adminVaultRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(adminPrincipalId)) {
  scope: vault
  name: guid(vault.id, adminPrincipalId, roles.keyVaultSecretsOfficer)
  properties: {
    principalId: adminPrincipalId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultSecretsOfficer)
  }
}

resource adminIngestRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(adminPrincipalId)) {
  scope: dcr
  name: guid(dcr.id, adminPrincipalId, roles.monitoringMetricsPublisher)
  properties: {
    principalId: adminPrincipalId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.monitoringMetricsPublisher)
  }
}

// ------------------------------------------------------------------ Outputs

output functionAppName string = app.name
output keyVaultName string = vault.name
output workspaceName string = workspace.name
output dcrEndpoint string = dcr.properties.endpoints.logsIngestion
output dcrImmutableId string = dcr.properties.immutableId
output streamName string = streamName
output stateAccountUrl string = storage.properties.primaryEndpoints.table
output webhookUrl string = 'https://${app.properties.defaultHostName}/api/audit_webhook'
output webhookQueueName string = webhookQueueName
output webhookPoisonQueueName string = '${webhookQueueName}-poison'
