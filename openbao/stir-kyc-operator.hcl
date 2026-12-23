# Whoever answers a STIR incident in OpenBao: rotates, retires, and cuts STIR off. Not an administrator: no policy can be
# written (that would be a way to everything else), no key exported, imported or deleted, and nothing outside STIR's two mounts.
path "transit-stir-kyc/keys" { capabilities = ["list"] }
path "transit-stir-kyc/keys/+" { capabilities = ["read"] }
path "transit-stir-kyc/keys/+/rotate" { capabilities = ["update"] }
path "transit-stir-kyc/keys/+/config" {
  capabilities       = ["update"]
  allowed_parameters = { "min_decryption_version" = [], "min_encryption_version" = [] }
}
path "transit-stir-kyc/keys/+/trim" { capabilities = ["update"] }

path "auth/approle-stir-kyc/role/stir-kyc-backend" { capabilities = ["read"] }
path "auth/approle-stir-kyc/role/stir-kyc-backend/role-id" { capabilities = ["read"] }
# The switches: only STIR's own three policies, in any combination, or none.
path "auth/approle-stir-kyc/role/stir-kyc-backend/policies" {
  capabilities       = ["update"]
  # Lists, because the parameter is one: written as text, every value would be refused.
  allowed_parameters = { "token_policies" = [
    ["stir-kyc-none"],
    ["stir-kyc-evidence"], ["stir-kyc-fingerprint"], ["stir-kyc-signing"],
    ["stir-kyc-evidence", "stir-kyc-fingerprint"], ["stir-kyc-evidence", "stir-kyc-signing"], ["stir-kyc-fingerprint", "stir-kyc-signing"],
    ["stir-kyc-evidence", "stir-kyc-fingerprint", "stir-kyc-signing"]] }
}
# A new SecretID leaves OpenBao only wrapped, readable once and for a few minutes.
path "auth/approle-stir-kyc/role/stir-kyc-backend/secret-id" {
  capabilities     = ["update"]
  min_wrapping_ttl = "1s"
  max_wrapping_ttl = "15m"
}
path "auth/approle-stir-kyc/role/stir-kyc-backend/secret-id/" { capabilities = ["list"] }  # accessors, not SecretIDs
path "auth/approle-stir-kyc/role/stir-kyc-backend/secret-id-accessor/lookup" { capabilities = ["update"] }
path "auth/approle-stir-kyc/role/stir-kyc-backend/secret-id-accessor/destroy" { capabilities = ["update"] }
# Every token STIR holds, at once, and nobody else's.
path "sys/leases/revoke-prefix/auth/approle-stir-kyc/login" { capabilities = ["update", "sudo"] }
