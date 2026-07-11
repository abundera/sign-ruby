# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "abundera_sign"

# Client tests via an injected transport — no network. The transport records
# each Net::HTTP request and returns queued fake responses, so we exercise URL
# building, the /api → /api/v1 rewrite, envelope unwrap, error mapping, retry
# with Retry-After, and query-param cleaning deterministically.
class TestClient < Minitest::Test
  FakeResponse = Struct.new(:code, :body, :headers) do
    def [](name)
      headers&.fetch(name.downcase, nil)
    end
  end

  # Queue of responses; each call pops the next one and records the request.
  class Transport
    attr_reader :requests

    def initialize(responses)
      @responses = responses
      @requests = []
    end

    def call(req, uri)
      @requests << { method: req.method, path: uri.path, query: uri.query, body: req.body,
                     headers: req.each_header.to_h }
      r = @responses.shift
      raise "no more queued responses" if r.nil?
      raise r if r.is_a?(Exception)

      r
    end
  end

  def ok(data, request_id: "req_1")
    FakeResponse.new("200", JSON.generate(ok: true, data: data, request_id: request_id), {})
  end

  def client(responses)
    t = Transport.new(responses)
    c = AbunderaSign::Client.new(api_key: "abnd_sign_test", transport: t, sleeper: ->(_) {})
    [c, t]
  end

  def test_unwraps_the_envelope_and_sets_auth
    c, t = client([ok({ "id" => "env_9" })])
    result = c.get_envelope("env_9")
    assert_equal "env_9", result["id"]
    assert_equal "Bearer abnd_sign_test", t.requests.first[:headers]["authorization"]
  end

  def test_rewrites_api_to_api_v1
    c, t = client([ok({ "id" => "env_9" })])
    c.get_envelope("env_9")
    assert_equal "/api/v1/envelopes/env_9", t.requests.first[:path]
  end

  def test_url_encodes_path_segments
    c, t = client([ok({})])
    c.get_template("a b/c")
    assert_equal "/api/v1/templates/a%20b%2Fc", t.requests.first[:path]
  end

  def test_drops_nil_query_params
    c, t = client([ok({ "envelopes" => [] })])
    c.list_envelopes(status: "sent", template: nil, limit: 10)
    q = t.requests.first[:query]
    assert_includes q, "status=sent"
    assert_includes q, "limit=10"
    refute_includes q, "template"
  end

  def test_post_serializes_json_body
    c, t = client([ok({ "id" => "env_new" })])
    c.create_envelope(template_id: "nda-mutual", signers: [{ email: "a@b.co" }])
    sent = JSON.parse(t.requests.first[:body])
    assert_equal "nda-mutual", sent["template_id"]
    assert_equal "application/json", t.requests.first[:headers]["content-type"]
  end

  def test_maps_error_envelope_to_api_error
    resp = FakeResponse.new("404",
                            JSON.generate(ok: false,
                                          error: { code: "not_found", message: "Envelope not found" },
                                          request_id: "req_err"), {})
    c, = client([resp])
    err = assert_raises(AbunderaSign::ApiError) { c.get_envelope("missing") }
    assert_equal 404, err.status
    assert_equal "not_found", err.code
    assert_equal "req_err", err.request_id
    assert_match(/Envelope not found/, err.message)
  end

  def test_retries_on_429_then_succeeds
    retry_resp = FakeResponse.new("429", JSON.generate(ok: false, error: { code: "rate_limited", message: "slow down" }),
                                  { "retry-after" => "0" })
    c, t = client([retry_resp, ok({ "id" => "env_ok" })])
    result = c.get_envelope("env_ok")
    assert_equal "env_ok", result["id"]
    assert_equal 2, t.requests.length
  end

  def test_gives_up_after_max_retries
    resp = -> { FakeResponse.new("503", JSON.generate(ok: false, error: { code: "unavailable", message: "down" }), {}) }
    c, = client([resp.call, resp.call, resp.call, resp.call])
    err = assert_raises(AbunderaSign::ApiError) { c.get_envelope("x") }
    assert_equal 503, err.status
  end

  def test_retries_network_errors
    c, t = client([IOError.new("connection reset"), ok({ "id" => "env_net" })])
    result = c.get_envelope("env_net")
    assert_equal "env_net", result["id"]
    assert_equal 2, t.requests.length
  end

  def test_void_and_archive_use_action_endpoints
    c, t = client([ok({ "status" => "voided" }), ok({ "status" => "archived" })])
    c.void_envelope("env_1")
    c.archive_envelope("env_1", "archive")
    assert_equal "/api/v1/void-envelope", t.requests[0][:path]
    assert_equal "archive", JSON.parse(t.requests[1][:body])["action"]
  end

  def test_verify_document_requires_id_or_hash
    c, = client([])
    assert_raises(ArgumentError) { c.verify_document }
  end

  def test_binary_accept_returns_raw_bytes
    pdf = FakeResponse.new("200", "%PDF-1.7\nbytes", {})
    c, t = client([pdf])
    result = c.get_declaration_pdf("env_1")
    assert_equal "%PDF-1.7\nbytes", result
    assert_equal "application/pdf", t.requests.first[:headers]["accept"]
  end

  def test_missing_api_key_raises
    assert_raises(ArgumentError) { AbunderaSign::Client.new(api_key: "") }
  end

  # --- idempotency ----------------------------------------------------------

  def test_post_auto_generates_idempotency_key
    c, t = client([ok({ "id" => "env_1" })])
    c.create_envelope(template_id: "nda-mutual")
    key = t.requests.first[:headers]["idempotency-key"]
    refute_nil key
    assert key.start_with?("abnd-"), "expected an auto key, got #{key.inspect}"
  end

  def test_get_sends_no_idempotency_key
    c, t = client([ok({ "id" => "env_1" })])
    c.get_envelope("env_1")
    assert_nil t.requests.first[:headers]["idempotency-key"]
  end

  def test_idempotency_key_is_stable_across_retries
    retry_resp = FakeResponse.new("503", JSON.generate(ok: false, error: { code: "x", message: "y" }), {})
    c, t = client([retry_resp, ok({ "id" => "env_1" })])
    c.create_envelope(template_id: "nda-mutual")
    keys = t.requests.map { |r| r[:headers]["idempotency-key"] }
    assert_equal 2, keys.length
    assert_equal keys[0], keys[1], "retry must reuse the same idempotency key"
  end

  def test_distinct_calls_get_distinct_keys
    c, t = client([ok({ "id" => "a" }), ok({ "id" => "b" })])
    c.create_envelope(template_id: "t")
    c.create_envelope(template_id: "t")
    refute_equal t.requests[0][:headers]["idempotency-key"],
                 t.requests[1][:headers]["idempotency-key"]
  end

  def test_caller_can_override_idempotency_key
    c, t = client([ok({ "id" => "env_1" })])
    c.create_envelope({ template_id: "t" }, { idempotency_key: "my-key-123" })
    assert_equal "my-key-123", t.requests.first[:headers]["idempotency-key"]
  end

  # --- retry-after ----------------------------------------------------------

  def test_retry_after_wins_when_larger_than_backoff
    slept = []
    t = Transport.new([
      FakeResponse.new("429", JSON.generate(ok: false, error: { code: "r", message: "m" }),
                       { "retry-after" => "5" }),
      ok({ "id" => "env_1" })
    ])
    c = AbunderaSign::Client.new(api_key: "k", transport: t, sleeper: ->(s) { slept << s })
    c.get_envelope("env_1")
    # attempt-0 jittered backoff is <= 0.25; Retry-After 5 must win (STANDARD §2 max).
    assert_equal 1, slept.length
    assert_in_delta 5.0, slept.first, 0.001
  end

  # --- backoff jitter -------------------------------------------------------

  def test_backoff_is_jittered_and_capped
    c, = client([])
    b = c.send(:backoff, 0)
    assert b >= 0 && b <= 0.25, "attempt 0 within [0, base]"
    # Large attempt is capped; sample many draws, all within [0, cap], and varied.
    draws = Array.new(50) { c.send(:backoff, 30) }
    assert(draws.all? { |d| d >= 0 && d <= AbunderaSign::Client::BACKOFF_CAP })
    assert draws.uniq.length > 1, "jitter must randomize the delay"
  end
end
