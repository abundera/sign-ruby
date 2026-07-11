# frozen_string_literal: true

require_relative "lib/abundera_sign/version"

Gem::Specification.new do |spec|
  spec.name = "abundera-sign"
  spec.version = AbunderaSign::VERSION
  spec.authors = ["Abundera, Inc."]
  spec.email = ["hello@abundera.ai"]

  spec.summary = "Official Ruby SDK for Abundera Sign."
  spec.description = "Official Ruby SDK for Abundera Sign — e-signatures with " \
                     "cryptographic evidence, hash-chained audit trails, RFC 3161 " \
                     "timestamps, and Standard Webhooks verification."
  spec.homepage = "https://sign.abundera.ai"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/abundera/sign.abundera.ai"
  spec.metadata["documentation_uri"] = "https://sign.abundera.ai/docs/"
  spec.metadata["changelog_uri"] = "https://github.com/abundera/sign.abundera.ai/blob/main/sdks/ruby/CHANGELOG.md"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = Dir["lib/**/*.rb", "LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md"]
  spec.require_paths = ["lib"]

  # Zero runtime dependencies — net/http, json, openssl, and base64 are all in
  # the standard library. Ed25519 (v1a) uses OpenSSL 3's native support.
end
