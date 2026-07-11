# frozen_string_literal: true

module AbunderaSign
  # Base class for every error this SDK raises.
  class Error < StandardError; end

  # Raised on any non-2xx API response. Carries the v1 error envelope
  # ({ ok:false, error:{ code, message }, request_id }) so callers can branch on
  # a stable machine code and quote the request_id in a support ticket.
  class ApiError < Error
    attr_reader :status, :code, :request_id

    def initialize(status, code, message, request_id = nil)
      @status = status
      @code = code
      @request_id = request_id
      super("[#{status} #{code}] #{message}")
    end
  end

  # Raised when a Standard Webhooks signature cannot be verified (tampered body,
  # unknown key, timestamp skew, or missing key material).
  class WebhookVerificationError < Error; end
end
