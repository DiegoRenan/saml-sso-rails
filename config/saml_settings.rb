require "onelogin/ruby-saml"

# Configuração do SP (esta app) e do IdP para o omniauth-saml.
# O IdP de teste sobe com `docker compose up -d` (ver README).
module SamlSettings
  APP_URL  = ENV.fetch("APP_URL", "http://localhost:3000")
  IDP_BASE = ENV.fetch("IDP_URL", "http://localhost:8080/simplesaml/saml2/idp")

  # Certificado público do IdP (lido dos metadados ou de IDP_CERT, em base64).
  # Com o certificado completo dá para validar a assinatura e a validade (expiração).
  def self.idp_cert
    return ENV["IDP_CERT"] if ENV["IDP_CERT"]

    OneLogin::RubySaml::IdpMetadataParser.new.parse_remote_to_hash("#{IDP_BASE}/metadata.php")[:idp_cert]
  rescue StandardError => e
    Rails.logger.warn("SAML: não consegui ler o certificado do IdP (#{e.class}). Defina IDP_CERT.")
    nil
  end

  def self.to_h(cert = idp_cert)
    {
      sp_entity_id: "#{APP_URL}/users/auth/saml/metadata",
      assertion_consumer_service_url: "#{APP_URL}/users/auth/saml/callback",
      idp_sso_service_url: "#{IDP_BASE.sub('/saml2/idp', '')}/saml2/idp/SSOService.php",
      idp_cert: cert,
      name_identifier_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      # NameID transitório muda a cada login; o vínculo da conta usa um atributo estável.
      uid_attribute: "uid",
      attribute_statements: { email: [ "email" ], name: [ "displayName", "cn" ] },
      security: { want_assertions_signed: true, check_idp_cert_expiration: true }
    }
  end
end
