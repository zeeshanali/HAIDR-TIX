// HAIDR-TIX on Microsoft Azure (deployment Option C).
//
// Resources: virtual network, Log Analytics (Azure Monitor), user-assigned managed
// identity, Key Vault (RBAC), Azure Database for PostgreSQL Flexible Server with private
// access only (delegated subnet + private DNS zone, no public endpoint), VNet-integrated
// Container Apps environment, API container app (internal ingress only), scheduled
// Container Apps Jobs
// (indicators / rules / publish / expire / rescore / audit-verify, parallelism 1) and a
// manual migration job.
//
// STATUS: `az bicep build` and `az bicep lint` pass in CI; NOT integration-tested (never
// deployed by the project). Review it and deploy to a non-production subscription first.
// Deploying creates PAID resources.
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
@description('TAXII writer password. Only the hourly publish job receives it.')
param taxiiWriterPassword string = ''

@secure()
@description('Dashboard session signing secret (at least 32 characters). Without it the dashboard is disabled in production.')
param sessionSecret string

@secure()
@description('Content of the API key digest file from `haidr-tix api-keys create --file` (SHA-256 digests only). Empty: no API keys.')
param apiKeysYaml string = ''

@description('TAXII discovery URL of your TAXII 2.1 server (HTTPS), e.g. https://taxii.example.org/taxii2/.')
param taxiiDiscoveryUrl string = ''

@description('TAXII API root URL (HTTPS) the hourly publish job writes to, e.g. https://taxii.example.org/taxii2/<api-root-id>/. Empty: the job still auto-approves but skips publication.')
param taxiiApiRootUrl string = ''

@description('TAXII writer account name (the account with write access to the haidr-* collections).')
param taxiiWriterUsername string = 'haidr-publisher'

@description('Address space of the virtual network created for HAIDR-TIX.')
param vnetAddressPrefix string = '10.42.0.0/16'

@description('Container Apps environment infrastructure subnet (delegated to Microsoft.App/environments; /27 or larger).')
param appsSubnetPrefix string = '10.42.0.0/23'

@description('PostgreSQL Flexible Server subnet (delegated to Microsoft.DBforPostgreSQL/flexibleServers).')
param postgresSubnetPrefix string = '10.42.2.0/24'

@description('Cron schedules (UTC) for the scheduled jobs.')
param schedules object = {
  indicators: '5 */4 * * *'
  rules: '20 3 * * *'
  publish: '25 * * * *'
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
// verify-full: the server certificate chains to a public root (DigiCert Global Root G2 /
// Microsoft RSA Root CA 2017) present in the image's system CA bundle.
var databaseUrl = 'postgresql+psycopg://${postgresAdminLogin}:${postgresAdminPassword}@${pgName}.postgres.database.azure.com:5432/${dbName}?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt'

// --------------------------------------------------------------------- network
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${prefix}-vnet'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ vnetAddressPrefix ] }
    subnets: [
      {
        name: 'apps'
        properties: {
          addressPrefix: appsSubnetPrefix
          delegations: [
            { name: 'apps', properties: { serviceName: 'Microsoft.App/environments' } }
          ]
        }
      }
      {
        name: 'postgres'
        properties: {
          addressPrefix: postgresSubnetPrefix
          delegations: [
            { name: 'postgres', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }
          ]
        }
      }
    ]
  }
}

resource appsSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' existing = {
  parent: vnet
  name: 'apps'
}

resource pgSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' existing = {
  parent: vnet
  name: 'postgres'
}

// Private DNS for the server name; linked to the VNet so the apps resolve it privately.
resource pgDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: '${pgName}.private.postgres.database.azure.com'
  location: 'global'
  tags: tags
}

resource pgDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: pgDns
  name: '${prefix}-vnet-link'
  location: 'global'
  tags: tags
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnet.id }
  }
}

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
    // Private access only: no public endpoint, reachable from the VNet (the apps) only.
    network: {
      delegatedSubnetResourceId: pgSubnet.id
      privateDnsZoneArmResourceId: pgDns.id
      publicNetworkAccess: 'Disabled'
    }
  }
  dependsOn: [ pgDnsLink ]
}

resource pgDb 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: pg
  name: dbName
  properties: { charset: 'UTF8', collation: 'en_US.utf8' }
}

// --------------------------------------------------------- container platform
resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${prefix}-env'
  location: location
  tags: tags
  properties: {
    // VNet-integrated (workload profiles), so the apps reach PostgreSQL privately.
    vnetConfiguration: {
      infrastructureSubnetId: appsSubnet.id
      internal: false // the API's own ingress stays internal (see below)
    }
    workloadProfiles: [
      { name: 'Consumption', workloadProfileType: 'Consumption' }
    ]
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
]
// The TAXII writer password is declared on the publish job only (least privilege).
var taxiiSecrets = [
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
]
// TAXII writer settings: the publish job only.
var taxiiWriterEnv = [
  { name: 'HAIDR_TIX_TAXII_DISCOVERY_URL', value: taxiiDiscoveryUrl }
  { name: 'HAIDR_TIX_TAXII_API_ROOT_URL', value: taxiiApiRootUrl }
  { name: 'HAIDR_TIX_TAXII_USERNAME', value: taxiiWriterUsername }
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
    workloadProfileName: 'Consumption'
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
            // Trust X-Forwarded-For only from the environment's ingress proxies (they run in
            // the infrastructure subnet), so login throttling sees the real client.
            { name: 'FORWARDED_ALLOW_IPS', value: appsSubnetPrefix }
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
// Each job runs `haidr-tix scheduler run-once --job <name>`. The feed fills itself:
// indicators every 4 h; publish hourly (auto-approval, then publication of the four
// haidr-* collections to taxiiApiRootUrl); rescore applies recency decay and
// policy/exclusion changes; audit-verify checks the hash chain (read-only).
var jobNames = [
  'indicators'
  'rules'
  'publish'
  'expire'
  'rescore'
  'audit-verify'
]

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
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Schedule'
      replicaTimeout: 3600
      replicaRetryLimit: 0
      scheduleTriggerConfig: {
        cronExpression: schedules[job]
        parallelism: 1
        replicaCompletionCount: 1
      }
      secrets: job == 'publish' ? concat(secrets, taxiiSecrets) : secrets
      registries: registries
    }
    template: {
      containers: [
        {
          name: 'job'
          image: image
          command: [ '/bin/sh', '-c' ]
          args: [ 'haidr-tix scheduler run-once --job ${job}; rc=$?; if [ $rc -eq 75 ]; then exit 0; fi; exit $rc' ]
          env: concat(commonEnv, [ { name: 'HAIDR_TIX_HEALTHCHECK_URL', value: 'none' } ], job == 'publish' ? taxiiWriterEnv : [])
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
    workloadProfileName: 'Consumption'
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
