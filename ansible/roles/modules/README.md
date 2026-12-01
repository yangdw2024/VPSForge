# Pluggable Business Modules

Place additional Ansible roles under `ansible/roles/modules/<module_name>/` (or as dedicated roles wired in `ansible/site.yml` via `enabled_modules`).

Planned examples:
- `caddy_tls`: Automated HTTPS reverse proxy with ACME TLS
- `proxy_stack`: Proxy core + upstream residential IP outbound chaining + exit verification
- `monitor`: Node exporter / lightweight health telemetry
