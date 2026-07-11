# frozen_string_literal: true

require "json"
require "net/http"
require "securerandom"
require "uri"
require_relative "errors"
require_relative "version"

module AbunderaSign
  # Synchronous client for the Abundera Sign REST API (v1).
  #
  #   client = AbunderaSign::Client.new(api_key: "abnd_sign_...")
  #   env = client.create_envelope(template_id: "nda-mutual",
  #                                signers: [{ email: "a@b.co", name: "Ana" }])
  #   env["id"]  # => "env_3f9a2c10"
  #
  # Every method returns the unwrapped `data` payload as plain Ruby hashes/arrays
  # (String keys). Non-2xx responses raise AbunderaSign::ApiError.
  class Client
    DEFAULT_BASE_URL = "https://sign.abundera.ai"
    DEFAULT_TIMEOUT = 30.0
    DEFAULT_MAX_RETRIES = 3
    # 429 + 5xx + 409 (a retryable write conflict) — never other 4xx.
    RETRY_STATUS = [409, 429, 500, 502, 503, 504].freeze
    # Full-jitter backoff: delay = rand(0, min(CAP, BASE * 2**attempt)).
    BACKOFF_BASE = 0.25
    BACKOFF_CAP = 20.0

    attr_reader :base_url

    def initialize(api_key:, base_url: DEFAULT_BASE_URL, timeout: DEFAULT_TIMEOUT,
                   max_retries: DEFAULT_MAX_RETRIES,
                   user_agent: "abundera-sign-ruby/#{VERSION}", sleeper: nil,
                   transport: nil)
      raise ArgumentError, "api_key is required" if api_key.nil? || api_key.empty?

      @api_key = api_key
      @base_url = base_url.chomp("/")
      @timeout = timeout
      @max_retries = max_retries
      @user_agent = user_agent
      # Injectable so tests don't actually sleep through the backoff schedule.
      @sleeper = sleeper || ->(seconds) { sleep(seconds) }
      # Injectable HTTP transport for tests: a callable (req, uri) -> Net::HTTPResponse.
      # Defaults to real Net::HTTP over TLS.
      @transport = transport
    end

    # --- Envelopes ---------------------------------------------------------

    # opts may carry :idempotency_key (Stripe-style options hash). Passing an
    # explicit key makes retries idempotent across process restarts; omit it and
    # one is auto-generated (stable across this call's internal retries).
    def create_envelope(body, opts = {})
      request(:post, "/api/envelopes", json: body, idempotency_key: opts[:idempotency_key])
    end

    def list_envelopes(**params)
      request(:get, "/api/envelopes", params: params)
    end

    def get_envelope(envelope_id)
      request(:get, "/api/envelopes/#{escape(envelope_id)}")
    end

    def update_envelope(envelope_id, patch)
      request(:patch, "/api/envelopes/#{escape(envelope_id)}", json: patch)
    end

    def void_envelope(envelope_id)
      request(:post, "/api/void-envelope", json: { envelope_id: envelope_id })
    end

    # action is "archive" or "unarchive".
    def archive_envelope(envelope_id, action)
      request(:post, "/api/archive-envelope",
              json: { envelope_id: envelope_id, action: action })
    end

    # Re-send the signing email to all pending signers (or one, if signer_id given).
    def remind(envelope_id, signer_id: nil)
      body = { envelope_id: envelope_id }
      body[:signer_id] = signer_id unless signer_id.nil?
      request(:post, "/api/remind", json: body)
    end

    def get_audit_trail(envelope_id)
      request(:get, "/api/envelopes/#{escape(envelope_id)}/audit")
    end

    def get_evidence_checklist(envelope_id)
      request(:get, "/api/envelopes/#{escape(envelope_id)}/evidence")
    end

    # Court-ready declaration PDF (Professional+). Returns the raw PDF bytes.
    def get_declaration_pdf(envelope_id)
      request(:get, "/api/envelopes/#{escape(envelope_id)}/declaration",
              accept: "application/pdf")
    end

    # --- Templates ---------------------------------------------------------

    def list_templates(**params)
      request(:get, "/api/templates", params: params)
    end

    def get_template(template_id)
      request(:get, "/api/templates/#{escape(template_id)}")
    end

    def list_template_categories
      request(:get, "/api/templates/categories")
    end

    def create_template(body, opts = {})
      request(:post, "/api/templates", json: body, idempotency_key: opts[:idempotency_key])
    end

    def update_template(template_id, body)
      request(:put, "/api/templates/#{escape(template_id)}", json: body)
    end

    def delete_template(template_id)
      request(:delete, "/api/templates/#{escape(template_id)}")
    end

    # --- Webhooks (account-level) -----------------------------------------

    def list_webhooks
      request(:get, "/api/webhooks/manage")
    end

    # The returned secret (whsec_...) is shown in full only once — store it.
    def create_webhook(url, events: nil, secret: nil, idempotency_key: nil)
      body = { url: url }
      body[:events] = events unless events.nil?
      body[:secret] = secret unless secret.nil?
      request(:post, "/api/webhooks/manage", json: body, idempotency_key: idempotency_key)
    end

    # (create_webhook keeps a keyword idempotency_key: since its other args are
    #  already keywords, so there is no braceless-hash ambiguity to protect.)

    def delete_webhook(webhook_id)
      request(:delete, "/api/webhooks/manage", json: { webhook_id: webhook_id })
    end

    def ping_webhook(webhook_id)
      request(:post, "/api/webhooks/manage/ping", json: { webhook_id: webhook_id })
    end

    def list_webhook_deliveries(**params)
      request(:get, "/api/webhooks/manage/deliveries", params: params)
    end

    def get_webhook_delivery(delivery_id)
      request(:get, "/api/webhooks/manage/deliveries/#{escape(delivery_id)}")
    end

    # --- Public verification ----------------------------------------------

    # Public document verification by verification id (vrf_...) or SHA-256 hash.
    def verify_document(id: nil, hash: nil)
      raise ArgumentError, "verify_document requires id or hash" if id.nil? && hash.nil?

      request(:get, "/api/verify", params: { id: id, hash: hash })
    end

    private

    METHODS = {
      get: Net::HTTP::Get, post: Net::HTTP::Post, put: Net::HTTP::Put,
      patch: Net::HTTP::Patch, delete: Net::HTTP::Delete
    }.freeze

    def request(method, path, json: nil, params: nil, accept: "application/json",
                idempotency_key: nil)
      uri = build_uri(path, params)
      binary = accept != "application/json"
      last_err = nil

      # Auto-generate a stable idempotency key for mutating POSTs so an internal
      # retry (network blip / 5xx) replays the server's cached response instead
      # of creating a second resource. Generated ONCE, outside the retry loop,
      # so every attempt of this logical call carries the same key. Callers may
      # override to make retries idempotent across process restarts.
      if method == :post
        idempotency_key ||= "abnd-#{SecureRandom.uuid}"
      else
        idempotency_key = nil
      end

      (0..@max_retries).each do |attempt|
        begin
          res = perform(method, uri, json, accept, idempotency_key)
        rescue StandardError => e # network/timeout — retryable
          last_err = e
          raise if attempt >= @max_retries

          @sleeper.call(backoff(attempt))
          next
        end

        code = res.code.to_i
        return parse_success(res, binary) if code >= 200 && code < 300

        if RETRY_STATUS.include?(code) && attempt < @max_retries
          # STANDARD §2: wait = max(computed_backoff, Retry-After) — the server's
          # requested delay wins only when it exceeds our jittered backoff.
          ra = retry_after(res)
          @sleeper.call(ra ? [ra, backoff(attempt)].max : backoff(attempt))
          next
        end

        raise build_error(res, code)
      end

      raise last_err if last_err

      raise Error, "unreachable"
    end

    def perform(method, uri, json, accept, idempotency_key = nil)
      klass = METHODS.fetch(method) { raise ArgumentError, "bad method #{method}" }
      req = klass.new(uri)
      req["Authorization"] = "Bearer #{@api_key}"
      req["User-Agent"] = @user_agent
      req["Accept"] = accept
      req["Idempotency-Key"] = idempotency_key unless idempotency_key.nil?
      unless json.nil?
        req["Content-Type"] = "application/json"
        req.body = JSON.generate(json)
      end

      return @transport.call(req, uri) if @transport

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = @timeout
      http.read_timeout = @timeout
      http.request(req)
    end

    def parse_success(res, binary)
      return res.body || "".b if binary

      body = res.body
      return nil if body.nil? || body.empty?

      parsed = JSON.parse(body)
      # v1 envelope: { ok, data, request_id } → return the inner payload.
      if parsed.is_a?(Hash) && parsed.key?("ok")
        parsed["data"]
      else
        parsed
      end
    end

    def build_error(res, code)
      request_id = res["x-request-id"]
      err_code = "http_error"
      message = "HTTP #{code}"
      begin
        j = JSON.parse(res.body.to_s)
        e = j.is_a?(Hash) && j["error"].is_a?(Hash) ? j["error"] : j
        if e.is_a?(Hash)
          err_code = e["code"] || err_code
          message = e["message"] || message
        end
        request_id = j["request_id"] if j.is_a?(Hash) && j.key?("request_id")
      rescue JSON::ParserError
        # non-JSON error body → keep the HTTP-status defaults
      end
      ApiError.new(code, err_code, message, request_id)
    end

    def build_uri(path, params)
      # Every product endpoint lives under /api/v1/*. Callers pass /api/*;
      # rewrite centrally so the per-method paths stay readable.
      v1 = if path.start_with?("/api/") && !path.start_with?("/api/v1/")
             path.sub("/api/", "/api/v1/")
           else
             path
           end
      uri = URI.parse(@base_url + v1)
      query = clean_params(params)
      uri.query = URI.encode_www_form(query) unless query.empty?
      uri
    end

    # Drop nil values so they never become query-string entries.
    def clean_params(params)
      return {} if params.nil?

      params.reject { |_, v| v.nil? }
    end

    def retry_after(res)
      raw = res["retry-after"]
      return nil if raw.nil?

      value = Float(raw, exception: false)
      value && value > 0 ? value : nil
    end

    # Full jitter (AWS Architecture Blog canonical): spread retries randomly
    # across [0, capped-exponential] so many clients don't retry in lockstep.
    def backoff(attempt)
      ceiling = [BACKOFF_CAP, BACKOFF_BASE * (2**attempt)].min
      rand * ceiling
    end

    def escape(value)
      # encodeURIComponent-equivalent for a single path segment.
      URI.encode_www_form_component(value.to_s).gsub("+", "%20")
    end
  end
end
