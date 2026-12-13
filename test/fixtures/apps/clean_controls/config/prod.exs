import Config

config :controls, ControlsWeb.Endpoint,
  https: [port: 443],
  force_ssl: [hsts: true],
  secret_key_base: System.fetch_env!("APP_KEY")
