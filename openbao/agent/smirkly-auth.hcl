auto_auth {
  method "approle" {
    mount_path = "auth/approle"
    config = {
      role_id_file_path                   = "/openbao/approle/role-id"
      secret_id_file_path                 = "/openbao/approle/secret-id"
      remove_secret_id_file_after_reading = false
    }
  }
}

template_config {
  exit_on_retry_failure = true
}

template {
  source               = "/openbao/templates/secdist.json.ctmpl"
  destination          = "/run/secrets/smirkly-auth/secdist.json"
  perms                = "0440"
  backup               = false
  error_on_missing_key = true
}

template {
  source               = "/openbao/templates/jwt_private_key.ctmpl"
  destination          = "/run/secrets/smirkly-auth/jwt_private_key.pem"
  perms                = "0440"
  backup               = false
  error_on_missing_key = true
}
