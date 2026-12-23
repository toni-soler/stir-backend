# STIR may wrap and unwrap the key of a picture. "update" without "create": encrypting under a key that does not exist
# must fail, not invent it. No batch: one key per request, so the rate limit counts keys.
path "transit-stir-kyc/encrypt/stir-kyc-evidence" {
  capabilities        = ["update"]
  required_parameters = ["plaintext", "associated_data"]
  allowed_parameters  = { "plaintext" = [], "associated_data" = [] }
}
path "transit-stir-kyc/decrypt/stir-kyc-evidence" {
  capabilities        = ["update"]
  required_parameters = ["ciphertext", "associated_data"]
  allowed_parameters  = { "ciphertext" = [], "associated_data" = [] }
}
path "transit-stir-kyc/keys/stir-kyc-evidence" { capabilities = ["read"] }
