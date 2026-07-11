# frozen_string_literal: true

require "minitest/autorun"
require "base64"
require "openssl"
require "json"
require "abundera_sign"

# Unit tests for the webhook verifier, using an INDEPENDENT re-implementation of
# the signer (raw OpenSSL) so a bug in the SDK's verifier can't hide behind the
# same bug in a shared helper. The cross-language contract suite (test_contract)
# additionally pins these bytes to the real platform signer.
class TestWebhook < Minitest::Test
  BODY = JSON.generate(event: "envelope.completed", envelope_id: "env_1")
  ID = "msg_2f9b1c"

  def secret
    "whsec_#{Base64.strict_encode64(OpenSSL::Random.random_bytes(32))}"
  end

  def now_sec
    Time.now.to_i.to_s
  end

  def hmac_token(secret, id, ts, body)
    key = Base64.strict_decode64(secret.delete_prefix("whsec_"))
    sig = Base64.strict_encode64(OpenSSL::HMAC.digest("SHA256", key, "#{id}.#{ts}.#{body}"))
    "v1,#{sig}"
  end

  def verify(**kwargs)
    AbunderaSign.verify_webhook_signature(**kwargs)
  end

  # --- v1 HMAC --------------------------------------------------------------

  def test_accepts_a_valid_signature
    s = secret
    ts = now_sec
    assert verify(webhook_id: ID, webhook_timestamp: ts,
                  webhook_signature: hmac_token(s, ID, ts, BODY),
                  body: BODY, secret: s)
  end

  def test_rejects_a_tampered_body
    s = secret
    ts = now_sec
    err = assert_raises(AbunderaSign::WebhookVerificationError) do
      verify(webhook_id: ID, webhook_timestamp: ts,
             webhook_signature: hmac_token(s, ID, ts, BODY),
             body: "#{BODY} ", secret: s)
    end
    assert_match(/mismatch/, err.message)
  end

  def test_rejects_wrong_secret
    ts = now_sec
    token = hmac_token(secret, ID, ts, BODY)
    assert_raises(AbunderaSign::WebhookVerificationError) do
      verify(webhook_id: ID, webhook_timestamp: ts, webhook_signature: token,
             body: BODY, secret: secret)
    end
  end

  def test_rejects_timestamp_outside_tolerance
    s = secret
    old = (Time.now.to_i - 10_000).to_s
    err = assert_raises(AbunderaSign::WebhookVerificationError) do
      verify(webhook_id: ID, webhook_timestamp: old,
             webhook_signature: hmac_token(s, ID, old, BODY), body: BODY, secret: s)
    end
    assert_match(/tolerance/, err.message)
  end

  def test_accepts_old_timestamp_with_now_override
    s = secret
    ts = "1750000000"
    assert verify(webhook_id: ID, webhook_timestamp: ts,
                  webhook_signature: hmac_token(s, ID, ts, BODY),
                  body: BODY, secret: s, now: 1_750_000_010)
  end

  def test_requires_key_material
    assert_raises(AbunderaSign::WebhookVerificationError) do
      verify(webhook_id: ID, webhook_timestamp: now_sec,
             webhook_signature: "v1,AAAA", body: BODY)
    end
  end

  def test_rejects_malformed_timestamp
    assert_raises(AbunderaSign::WebhookVerificationError) do
      verify(webhook_id: ID, webhook_timestamp: "not-a-number",
             webhook_signature: "v1,AAAA", body: BODY, secret: secret)
    end
  end

  def test_ignores_garbage_tokens_but_accepts_a_good_one
    s = secret
    ts = now_sec
    header = "garbage v2,xxxx #{hmac_token(s, ID, ts, BODY)}"
    assert verify(webhook_id: ID, webhook_timestamp: ts,
                  webhook_signature: header, body: BODY, secret: s)
  end

  # --- v1a Ed25519 ----------------------------------------------------------

  def ed25519_token(key, id, ts, body)
    sig = key.sign(nil, "#{id}.#{ts}.#{body}")
    "v1a,#{Base64.strict_encode64(sig)}"
  end

  def test_accepts_valid_ed25519
    key = OpenSSL::PKey.generate_key("ED25519")
    pub = "whpk_#{Base64.strict_encode64(key.raw_public_key)}"
    ts = now_sec
    assert verify(webhook_id: ID, webhook_timestamp: ts,
                  webhook_signature: ed25519_token(key, ID, ts, BODY),
                  body: BODY, public_key: pub)
  end

  def test_rejects_tampered_ed25519
    key = OpenSSL::PKey.generate_key("ED25519")
    pub = "whpk_#{Base64.strict_encode64(key.raw_public_key)}"
    ts = now_sec
    assert_raises(AbunderaSign::WebhookVerificationError) do
      verify(webhook_id: ID, webhook_timestamp: ts,
             webhook_signature: ed25519_token(key, ID, ts, BODY),
             body: "#{BODY}x", public_key: pub)
    end
  end

  def test_rotation_header_with_both_schemes
    s = secret
    key = OpenSSL::PKey.generate_key("ED25519")
    pub = "whpk_#{Base64.strict_encode64(key.raw_public_key)}"
    ts = now_sec
    header = "#{hmac_token(s, ID, ts, BODY)} #{ed25519_token(key, ID, ts, BODY)}"
    assert verify(webhook_id: ID, webhook_timestamp: ts, webhook_signature: header,
                  body: BODY, secret: s, public_key: pub)
  end
end
