module Users
  class OmniauthCallbacksController < Devise::OmniauthCallbacksController
    # O IdP envia a asserção por POST vindo de outro site (HTTP-POST binding),
    # então não há token CSRF. A proteção aqui é a validação da assinatura
    # da asserção, feita pelo omniauth-saml antes desta ação.
    skip_before_action :verify_authenticity_token, only: %i[saml failure]

    def saml
      user = User.from_omniauth(request.env["omniauth.auth"])
      if user&.persisted?
        sign_in_and_redirect user, event: :authentication
        set_flash_message(:notice, :success, kind: "SAML") if is_navigational_format?
      else
        redirect_to new_user_session_path, alert: "Não foi possível entrar com o SSO."
      end
    end

    def failure
      Rails.logger.warn("SAML failure: #{failure_message} (#{request.env["omniauth.error"]&.message})")
      redirect_to new_user_session_path, alert: "Falha na autenticação SSO: #{failure_message}"
    end
  end
end
