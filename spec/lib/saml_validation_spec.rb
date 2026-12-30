require "rails_helper"

# Usa uma resposta SAML REAL, assinada pelo IdP de teste (spec/fixtures/saml),
# validada com as opções de segurança da app (SamlSettings). O relógio é
# congelado dentro da janela de validade da asserção (ela dura 5 minutos).
RSpec.describe "Validação da resposta SAML" do
  include ActiveSupport::Testing::TimeHelpers

  let(:raw)      { Base64.decode64(File.read(Rails.root.join("spec/fixtures/saml/idp_response.b64"))) }
  let(:idp_cert) { File.read(Rails.root.join("spec/fixtures/saml/idp_cert.b64")).strip }
  let(:issued_at) { Time.iso8601(raw[/<saml:Assertion[^>]*IssueInstant="([^"]+)"/, 1]) }

  let(:app_settings) { SamlSettings.to_h(idp_cert) }

  def settings(cert: idp_cert, sp_entity_id: app_settings[:sp_entity_id])
    s = OneLogin::RubySaml::Settings.new
    s.sp_entity_id = sp_entity_id
    s.assertion_consumer_service_url = app_settings[:assertion_consumer_service_url]
    s.idp_cert = cert
    s.security.merge!(app_settings[:security])
    s
  end

  def validate(xml = raw, **opts)
    response = OneLogin::RubySaml::Response.new(Base64.strict_encode64(xml), settings: settings(**opts))
    [ response.is_valid?, response.errors.join("; "), response ]
  end

  around { |ex| travel_to(issued_at + 10.seconds) { ex.run } }

  it "aceita a resposta assinada pelo IdP confiável" do
    valid, errors, response = validate
    expect(valid).to be(true), errors
    expect(response.attributes["email"]).to eq("user1@example.com")
    expect(response.attributes["uid"]).to eq("1")
  end

  it "rejeita quando o e-mail é alterado depois de assinado" do
    valid, errors = validate(raw.gsub("user1@example.com", "admin@example.com"))
    expect(valid).to be(false)
    expect(errors).to match(/digest|signature/i)
  end

  it "rejeita quando o IdP confiável é outro (certificado diferente)" do
    other = OpenSSL::X509::Certificate.new
    key = OpenSSL::PKey::RSA.new(2048)
    other.version = 2
    other.serial = 1
    other.subject = other.issuer = OpenSSL::X509::Name.parse("/CN=atacante")
    other.public_key = key.public_key
    other.not_before = Time.now - 60
    other.not_after = Time.now + 3600
    other.sign(key, OpenSSL::Digest.new("SHA256"))

    valid, errors = validate(cert: Base64.strict_encode64(other.to_der))
    expect(valid).to be(false)
    expect(errors).to match(/fingerprint|signature|certificate/i)
  end

  it "rejeita resposta sem nenhuma assinatura" do
    unsigned = raw.gsub(%r{<ds:Signature.*?</ds:Signature>}m, "")
    valid, errors = validate(unsigned)
    expect(valid).to be(false)
    expect(errors).to match(/signed|signature/i)
  end

  it "rejeita a asserção depois que ela expira" do
    travel_to(issued_at + 10.minutes)
    valid, errors = validate
    expect(valid).to be(false)
    expect(errors).to match(/expired|NotOnOrAfter|not on or after/i)
  end

  it "rejeita asserção emitida para outro SP (audiência diferente)" do
    valid, errors = validate(sp_entity_id: "http://outro-sp.example.com/metadata")
    expect(valid).to be(false)
    expect(errors).to match(/audience/i)
  end
end
