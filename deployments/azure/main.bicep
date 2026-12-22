// HAIDR-TIX on Microsoft Azure (deployment Option C).
//
// Resources: Log Analytics (Azure Monitor), user-assigned managed identity, Key Vault
// (RBAC), Azure Database for PostgreSQL Flexible Server, Container Apps environment,
// API container app (internal ingress only), scheduled Container Apps Jobs
// (indicators / rules / expire, parallelism 1) and a manual migration job.
//
// STATUS: NOT integration-tested and not compiled in CI (the Bicep CLI was not available
// when this template was written). Review, run `az bicep build`, and deploy to a
// non-production subscription first. Deploying creates PAID resources.
//
// Secrets: pass them as secure parameters once; they are stored in Key Vault and read by
// the apps through the managed identity. They never appear in app settings in clear text.

targetScope = 'resourceGroup'

@description('Azure region.')
param location string = resourceGroup().location

@description('Short prefix for resource names (lowercase letters and digits).')
@minLength(3)
@maxLength(12)
param prefix string = 'haidrtix'

@description('Container image, e.g. <registry>.azurecr.io/haidr-tix:0.1.0')
param image string

@description('Optional registry server for private images (uses the managed identity, AcrPull).')
param registryServer string = ''

@description('PostgreSQL administrator login.')
param postgresAdminLogin string = 'haidrtixadmin'

@secure()
@description('PostgreSQL administrator password.')
param postgresAdminPassword string

@secure()
@description('TAXII writer password used by the worker to publish (staging/production TAXII server).')
param taxiiWriterPassword string = ''

@secure()
@description('Dashboard session signing secret (at least 32 characters). Without it the dashboard is disabled in production.')
param sessionSecret string

@secure()
@description('Content of the API key digest file from `haidr-tix api-keys create --file` (SHA-256 digests only). Empty: no API keys.')
param apiKeysYaml string = ''

@description('TAXII discovery URL of your TAXII 2.1 server (leave empty to disable publication).')
param taxiiDiscoveryUrl string = ''

@description('Cron schedules (UTC) for the scheduled jobs.')
param schedules object = {
  indicators: '5 */4 * * *'
  rules: '20 3 * * *'
  expire: '35 1-23/4 * * *'
  rescore: '50 2 * * *'
  'audit-verify': '50 5 * * *'
}

var tags = {
  'app.kubernetes.io/part-of': 'haidr-tix'
  ecosystem: 'https://haidr.net'
}
var dbName = 'haidr_tix'
var kvName = take('${prefix}-kv-${uniqueString(resourceGroup().id)}', 24)
var pgName = '${prefix}-pg-${uniqueString(resourceGroup().id)}'
var databaseUrl = 'postgresql+psycopg://${postgresAdminLogin}:${postgresAdminPassword}@${pgName}.postgres.database.azure.com:5432/${dbName}?sslmode=require'

// ------------------------------------------------------------------ monitoring
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${prefix}-logs'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

// -------------------------------------------------------------------- identity
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${prefix}-id'
  location: location
  tags: tags
}

// ------------------------------------------------------------------- key vault
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: kvName
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 30
    enablePurgeProtection: true
    publicNetworkAccess: 'Enabled' // restrict with private endpoints in production
  }
}

resource secretDb 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'haidr-tix-database-url'
  properties: { value: databaseUrl }
}

resource secretTaxii 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'haidr-tix-taxii-password'
  properties: { value: empty(taxiiWriterPassword) ? 'unset' : taxiiWriterPassword }
}

resource secretSession 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'haidr-tix-session-secret'
  properties: { value: sessionSecret }
}

resource secretApiKeys 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'haidr-tix-api-keys'
  properties: { value: empty(apiKeysYaml) ? 'keys: []' : apiKeysYaml }
}

// Key Vault Secrets User (public built-in role definition ID, identical in every tenant)
resource kvRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, identity.id, '4633458b-17de-408a-b874-0445c86b69e6')
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ------------------------------------------------------------------ PostgreSQL
resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: pgName
  location: location
  tags: tags
  sku: { name: 'Standard_B1ms', tier: 'Burstable' }
  properties: {
    version: '16'
    administratorLogin: postgresAdminLogin
    administratorLoginPassword: postgresAdminPassword
    storage: { storageSizeGB: 32 }
    backup: { backupRetentionDays: 14, geoRedundantBackup: 'Disabled' }
    highAvailability: { mode: 'Disabled' }
    network: { publicNetworkAccess: 'Enabled' } // use VNet integration / private access in production
  }
}

resource pgDb 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: pg
  name: dbName
  properties: { charset: 'UTF8', collation: 'en_US.utf8' }
}

// Allows Azure-hosted services (incl. Container Apps) to connect. Replace with private
// networking for production.
resource pgFirewall 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2024-08-01' = {
  parent: pg
  name: 'AllowAzureServices'
  properties: { startIpAddress: '0.0.0.0', endIpAddress: '0.0.0.0' }
}

// --------------------------------------------------------- container platform
resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${prefix}-env'
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

var secrets = [
  {
    name: 'database-url'
    keyVaultUrl: secretDb.properties.secretUri
    identity: identity.id
  }
  {
    name: 'taxii-password'
    keyVaultUrl: secretTaxii.properties.secretUri
    identity: identity.id
  }
]
var registries = empty(registryServer) ? [] : [
  {
    server: registryServer
    identity: identity.id
  }
]
var commonEnv = [
  { name: 'HAIDR_TIX_ENVIRONMENT', value: 'production' }
  { name: 'HAIDR_TIX_DATABASE_URL', secretRef: 'database-url' }
  { name: 'HAIDR_TIX_DATA_DIR', value: '/var/lib/haidr-tix' }
  { name: 'HAIDR_TIX_LOG_JSON', value: 'true' }
  { name: 'HAIDR_TIX_TAXII_DISCOVERY_URL', value: taxiiDiscoveryUrl }
  { name: 'HAIDR_TIX_TAXII_USERNAME', value: 'haidr-publisher' }
  { name: 'HAIDR_TIX_TAXII_PASSWORD', secretRef: 'taxii-password' }
]

resource api 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${prefix}-api'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [ kvRole, pgDb ]
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      ingress: {
        external: false // internal only; publish through Front Door/App Gateway with WAF if needed
        targetPort: 8000
        transport: 'http'
        allowInsecure: false
      }
      secrets: concat(secrets, [
        {
          name: 'session-secret'
          keyVaultUrl: secretSession.properties.secretUri
          identity: identity.id
        }
        {
          name: 'api-keys'
          keyVaultUrl: secretApiKeys.properties.secretUri
          identity: identity.id
        }
      ])
      registries: registries
    }
    template: {
      // The API key digest file is mounted from the 'api-keys' secret (read-only).
      volumes: [
        {
          name: 'api-keys'
          storageType: 'Secret'
          secrets: [ { secretRef: 'api-keys', path: 'api-keys.yaml' } ]
        }
      ]
      containers: [
        {
          name: 'api'
          image: image
          args: [ 'serve', '--host', '0.0.0.0', '--port', '8000' ]
          env: concat(commonEnv, [
            { name: 'HAIDR_TIX_SESSION_SECRET', secretRef: 'session-secret' }
            { name: 'HAIDR_TIX_API_KEYS_FILE', value: '/etc/haidr-tix/api-keys.yaml' }
          ])
          volumeMounts: [ { volumeName: 'api-keys', mountPath: '/etc/haidr-tix' } ]
          resources: { cpu: json('0.5'), memory: '1Gi' }
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 30 }
            { type: 'Readiness', httpGet: { path: '/readyz', port: 8000 }, periodSeconds: 15 }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 3 }
    }
  }
}

// Exit code 75 = skipped because the single-writer lock is held -> report success.
// CLI arguments per job. rescore applies recency decay and policy/exclusion changes;
// audit verify checks the hash chain (read-only).
var jobCommands = {
  indicators: 'scheduler run-once --job indicators'
  rules: 'scheduler run-once --job rules'
  expire: 'scheduler run-once --job expire'
  rescore: 'rescore'
  'audit-verify': 'audit verify'
}
var jobNames = objectKeys(jobCommands)

resource jobs 'Microsoft.App/jobs@2024-03-01' = [for job in jobNames: {
  name: '${prefix}-job-${job}'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [ kvRole, pgDb ]
  properties: {
    environmentId: env.id
    configuration: {
      triggerType: 'Schedule'
      replicaTimeout: 3600
      replicaRetryLimit: 0
      scheduleTriggerConfig: {
        cronExpression: schedules[job]
        parallelism: 1
        replicaCompletionCount: 1
      }
      secrets: secrets
      registries: registries
    }
    template: {
      containers: [
        {
          name: 'job'
          image: image
          command: [ '/bin/sh', '-c' ]
          args: [ 'haidr-tix ${jobCommands[job]}; rc=$?; if [ $rc -eq 75 ]; then exit 0; fi; exit $rc' ]
          env: concat(commonEnv, [ { name: 'HAIDR_TIX_HEALTHCHECK_URL', value: 'none' } ])
          resources: { cpu: json('0.5'), memory: '1Gi' }
        }
      ]
    }
  }
}]

resource migrate 'Microsoft.App/jobs@2024-03-01' = {
  name: '${prefix}-job-migrate'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [ kvRole, pgDb ]
  properties: {
    environmentId: env.id
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 900
      replicaRetryLimit: 1
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      secrets: secrets
      registries: registries
    }
    template: {
      containers: [
        {
          name: 'migrate'
          image: image
          args: [ 'db', 'upgrade' ]
          env: commonEnv
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
        }
      ]
    }
  }
}

output apiInternalFqdn string = api.properties.configuration.ingress.fqdn
output keyVaultName string = kv.name
output postgresHost string = '${pgName}.postgres.database.azure.com'
output logAnalyticsWorkspaceId string = logs.id
