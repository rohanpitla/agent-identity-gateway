# One policy for every client. The client is NOT in the policy text: Vault
# fills it in at request time from the identity it verified at login (the
# `client` claim of the operator-signed session JWT, mapped to alias metadata).
#
# __JWT_ACCESSOR__ is replaced with the JWT auth mount accessor by bootstrap.

# Per-client API keys for the mock SMS provider and CRM.
path "secret/data/clients/{{identity.entity.aliases.__JWT_ACCESSOR__.metadata.client}}/*" {
  capabilities = ["read"]
}

# Short-lived Postgres users, one Vault database role per client.
path "database/creds/{{identity.entity.aliases.__JWT_ACCESSOR__.metadata.client}}" {
  capabilities = ["read"]
}
