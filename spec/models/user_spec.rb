require "rails_helper"

RSpec.describe User do
  def auth(uid: "abc-123", email: "ana@example.com", name: "Ana")
    OmniAuth::AuthHash.new(provider: "saml", uid: uid, info: { email: email, name: name })
  end

  describe ".from_omniauth" do
    it "cria o usuário SSO sem senha local" do
      user = described_class.from_omniauth(auth)
      expect(user).to be_persisted
      expect(user.provider).to eq("saml")
    end

    it "reaproveita o mesmo usuário no segundo login" do
      first = described_class.from_omniauth(auth)
      expect(described_class.from_omniauth(auth(name: "Ana Maria")).id).to eq(first.id)
      expect(described_class.count).to eq(1)
    end

    it "não sequestra conta local existente com o mesmo e-mail" do
      described_class.create!(email: "ana@example.com", password: "senha-local-123")
      expect(described_class.from_omniauth(auth)).to be_nil
    end
  end
end
