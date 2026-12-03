require "rails_helper"

RSpec.describe "Login SAML", type: :request do
  before do
    OmniAuth.config.test_mode = true
    OmniAuth.config.logger = Logger.new(nil)
  end
  after { OmniAuth.config.mock_auth[:saml] = nil }

  def mock_saml(email: "ana@example.com")
    OmniAuth.config.mock_auth[:saml] = OmniAuth::AuthHash.new(
      provider: "saml", uid: "abc-123", info: { email: email, name: "Ana" }
    )
  end

  it "exige autenticação na área restrita" do
    get root_path
    expect(response).to redirect_to(new_user_session_path)
  end

  it "autentica pelo callback SAML e libera a área restrita" do
    mock_saml
    post user_saml_omniauth_authorize_path
    follow_redirect!
    expect(response).to redirect_to(root_path)
    follow_redirect!
    expect(response.body).to include("Ana")
  end

  it "volta ao login quando o IdP devolve falha" do
    OmniAuth.config.mock_auth[:saml] = :invalid_credentials
    post user_saml_omniauth_authorize_path
    follow_redirect!
    expect(response).to redirect_to(new_user_session_path)
  end
end
