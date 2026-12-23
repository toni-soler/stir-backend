# STIR may sign with the active version and read the public keys. It cannot choose an older version, export or import.
path "transit-stir-kyc/sign/stir-kyc-credential-signing" {
  capabilities        = ["update"]
  required_parameters = ["input"]
  allowed_parameters  = { "input" = [] }
}
path "transit-stir-kyc/keys/stir-kyc-credential-signing" { capabilities = ["read"] }
