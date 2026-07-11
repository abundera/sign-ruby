# frozen_string_literal: true

require "base64"
require "openssl"
require_relative "errors"

module AbunderaSign
  # Standard Webhooks signature verification for Abundera Sign deliveries.
  #
  # Every delivery carries three headers:
  #   webhook-id        per-event idempotency key (msg_<uuid>)
  #   webhook-timestamp unix seconds
  #   webhook-signature space-separated "v1,<base64>" and/or "v1a,<base64>" tokens
  #
  # Signed content is "{webhook_id}.{webhook_timestamp}.{body}".
  #   v1  = HMAC-SHA256 over the whsec_ secret (constant-time compare)
  #   v1a = Ed25519 over the whpk_ public key (Business+, non-repudiation)
  #
  # Multiple tokens in one header let a secret rotate with zero downtime — pass
  # the old and new secret (or secret + public_key) and any one match verifies.
  module Webhook
    DEFAULT_TOLERANCE_SECONDS = 300
    SECRET_PREFIX = "whsec_"
    PUBKEY_PREFIX = "whpk_"

    module_function

    # Verify a delivery. Returns true on success; raises
    # WebhookVerificationError on any mismatch, timestamp skew, or missing key.
    #
    # @param webhook_id        [String]  the webhook-id header
    # @param webhook_timestamp [String]  the webhook-timestamp header (unix seconds)
    # @param webhook_signature [String]  the webhook-signature header
    # @param body              [String]  the exact raw request body (bytes as sent)
    # @param secret            [String, nil] whsec_ secret for v1
    # @param public_key        [String, nil] whpk_ public key for v1a
    # @param tolerance_seconds [Integer] max clock skew (default 300)
    # @param now               [Integer, nil] unix seconds override (testing)
    def verify(webhook_id:, webhook_timestamp:, webhook_signature:, body:,
               secret: nil, public_key: nil,
               tolerance_seconds: DEFAULT_TOLERANCE_SECONDS, now: nil)
      if (secret.nil? || secret.empty?) && (public_key.nil? || public_key.empty?)
        raise WebhookVerificationError, "verify requires secret and/or public_key"
      end

      ts = Integer(webhook_timestamp.to_s, 10)
      now_s = (now || Time.now.to_i).to_i
      if (now_s - ts).abs > tolerance_seconds
        raise WebhookVerificationError, "webhook-timestamp outside tolerance"
      end

      signed = "#{webhook_id}.#{webhook_timestamp}.#{body}"

      expected_hmac = nil
      unless secret.nil? || secret.empty?
        key = Base64.strict_decode64(strip_prefix(secret, SECRET_PREFIX))
        expected_hmac = OpenSSL::HMAC.digest("SHA256", key, signed)
      end

      ed_key = nil
      unless public_key.nil? || public_key.empty?
        raw = Base64.strict_decode64(strip_prefix(public_key, PUBKEY_PREFIX))
        ed_key = OpenSSL::PKey.new_raw_public_key("ED25519", raw)
      end

      webhook_signature.to_s.split(/\s+/).each do |token|
        ver, b64 = token.split(",", 2)
        next if b64.nil? || b64.empty?

        sig = begin
          Base64.strict_decode64(b64)
        rescue ArgumentError
          next # malformed base64 → not a valid token, keep trying
        end

        case ver
        when "v1"
          next if expected_hmac.nil?
          # Constant-time; guard the length so fixed_length_secure_compare
          # never raises on a truncated forgery.
          if sig.bytesize == expected_hmac.bytesize &&
             OpenSSL.fixed_length_secure_compare(sig, expected_hmac)
            return true
          end
        when "v1a"
          next if ed_key.nil?
          begin
            return true if ed_key.verify(nil, sig, signed)
          rescue OpenSSL::PKey::PKeyError
            next # malformed signature → not a match, keep trying
          end
        end
      end

      raise WebhookVerificationError, "webhook signature mismatch"
    rescue ArgumentError, TypeError => e
      raise WebhookVerificationError, "invalid webhook input: #{e.message}"
    end

    def strip_prefix(value, prefix)
      value.start_with?(prefix) ? value[prefix.length..] : value
    end
  end

  # Convenience top-level alias mirroring the other SDKs' verify_webhook_signature.
  def self.verify_webhook_signature(**kwargs)
    Webhook.verify(**kwargs)
  end
end
