cp /lab/tls.crt /lab/tls.key "$PGDATA"/ && chmod 600 "$PGDATA"/tls.key
printf "ssl = on\nssl_cert_file = 'tls.crt'\nssl_key_file = 'tls.key'\n" >> "$PGDATA"/postgresql.conf
[ -z "$LAB_GROUPS" ] || echo "ssl_groups = '$LAB_GROUPS'" >> "$PGDATA"/postgresql.conf
