# frozen_string_literal: true

require_relative "abundera_sign/version"
require_relative "abundera_sign/errors"
require_relative "abundera_sign/webhook"
require_relative "abundera_sign/client"

# Official Ruby SDK for the Abundera Sign e-signature API.
#
#   require "abundera_sign"
#   client = AbunderaSign::Client.new(api_key: ENV.fetch("ABUNDERA_SIGN_KEY"))
#
# See README.md for the full surface. Source of truth for the wire format is
# https://sign.abundera.ai/docs/openapi.json.
module AbunderaSign
end
