# STIR may compute one keyed fingerprint per request. batch_input is not allowed: with it, one request could try thousands
# of document numbers and the rate limit would mean nothing.
path "transit-stir-kyc/hmac/stir-kyc-document-fingerprint" {
  capabilities        = ["update"]
  required_parameters = ["input", "algorithm"]
  allowed_parameters  = { "input" = [], "algorithm" = ["sha2-256"], "key_version" = [] }
}
path "transit-stir-kyc/keys/stir-kyc-document-fingerprint" { capabilities = ["read"] }
