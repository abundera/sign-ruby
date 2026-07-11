# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "abundera_sign"

# Cross-implementation contract: the shared fixtures in sdks/fixtures were signed
# by the REAL platform signer (functions/lib/webhook-delivery.js). This SDK's
# verifier must accept those exact bytes. If the wire format drifts on either
# side, this goes red before a customer's webhook does.
class TestContract < Minitest::Test
  FIXTURE = File.expand_path("../../fixtures/webhook-signatures.json", __dir__)

  def setup
    skip("fixtures not generated — run: node sdks/fixtures/generate.mjs") unless File.exist?(FIXTURE)
    @f = JSON.parse(File.read(FIXTURE))
    # Pin "now" to the fixture timestamp so the ±300s skew guard doesn't reject
    # a deliberately-fixed historical timestamp.
    @now = @f["webhook_timestamp"].to_i
  end

  def test_every_platform_fixture_matches_expectation
    @f["cases"].each do |c|
      body = c["body_override"] || @f["body"]
      kwargs = {
        webhook_id: @f["webhook_id"],
        webhook_timestamp: @f["webhook_timestamp"],
        webhook_signature: c["webhook_signature"],
        body: body,
        now: @now
      }
      # Provide whichever key material the case needs (rotation → both).
      # Prepend the canonical prefix so this also exercises prefix-stripping
      # against real platform-signed bytes.
      kwargs[:secret] = @f["secret_prefix"].to_s + @f["secret"] if c["verifies_with"].include?("secret")
      kwargs[:public_key] = @f["pubkey_prefix"].to_s + @f["public_key"] if c["verifies_with"].include?("public_key")

      if c["expect"]
        assert AbunderaSign.verify_webhook_signature(**kwargs),
               "expected #{c['name']} to verify"
      else
        assert_raises(AbunderaSign::WebhookVerificationError, "expected #{c['name']} to be rejected") do
          AbunderaSign.verify_webhook_signature(**kwargs)
        end
      end
    end
  end
end
