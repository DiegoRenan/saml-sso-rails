class User < ApplicationRecord
  devise :database_authenticatable, :registerable, :recoverable,
         :rememberable, :validatable,
         :omniauthable, omniauth_providers: [ :saml ]

  # Usuários que entram por SSO não têm senha local.
  def password_required?
    provider.blank? && super
  end

  # Cria ou atualiza o usuário a partir da asserção SAML validada.
  # Vincula pelo par (provider, uid) e nunca por e-mail sozinho,
  # para que um IdP não consiga assumir uma conta local existente.
  def self.from_omniauth(auth)
    user = find_or_initialize_by(provider: auth.provider, uid: auth.uid)
    user.email = auth.info.email.presence || user.email
    user.name = auth.info.name.presence || auth.info.email
    user.save ? user : nil
  end
end
