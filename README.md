# saml-sso-rails

Estudo: login com **SAML 2.0 SSO** em Rails 8.1, com Devise + `omniauth-saml` (ruby-saml), contra um IdP de teste local.

## O que mostra
- App Rails atuando como **Service Provider** (SP) e um IdP externo (SimpleSAMLphp em Docker).
- Fluxo SP-initiated: `POST /users/auth/saml` -> IdP -> `POST /users/auth/saml/callback`.
- Asserção validada pela **impressão digital do certificado do IdP** (SHA-256) e exigência de asserção assinada (`want_assertions_signed`).
- Vínculo da conta por `(provider, uid)` com índice único. Nunca por e-mail: um IdP não assume conta local existente.
- Usuário SSO sem senha local (`password_required?`).
- `uid` vem do atributo `uid` do IdP, e não do NameID: o IdP de teste usa NameID transitório, que muda a cada login.
- Testes RSpec (12): modelo, request (callback com `OmniAuth.test_mode`) e `spec/lib/saml_validation_spec.rb`, que valida uma **resposta real do IdP** (fixture) e confere que a app rejeita: conteúdo alterado, outro certificado, sem assinatura, asserção expirada e audiência errada.

## Rodando
```bash
docker compose up -d          # IdP em http://localhost:8080 (user1 / user1pass)
bundle install && bin/rails db:setup
bin/rails s                   # http://localhost:3000
bundle exec rspec
```
Se o IdP não estiver no ar na hora do boot, defina `IDP_CERT` (a app lê os metadados em `/simplesaml/saml2/idp/metadata.php`).

## Fora do escopo
SLO (logout único), criptografia da asserção, múltiplos IdPs por tenant e mapeamento de papéis por atributo SAML.
