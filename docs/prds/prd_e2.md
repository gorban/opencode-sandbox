# prd_e2: Per-instance leaf certificates

Parent: [prd_e](prd_e.md)

- [ ] Issue a leaf for `feat-a.<suffix>` on the host, on instance start, in a host-only directory
      (EC P-256, `CN=feat-a.<suffix>`, `keyUsage digitalSignature`, `extendedKeyUsage serverAuth`,
      never `CN=<IP>`). Reuse it while its SANs match and it isn't near expiry; short validity
      (30 days) with automatic renewal.
      - **Name constraints and SAN validation:** `localhost` cannot be included in a leaf under a
        name-constrained CA unless [prd_e1](prd_e1.md) selects fallback variant D; under the
        recommended variant E (all IPs excluded), issue DNS SANs only (`DNS:feat-a.<suffix>`,
        dropping `localhost`, `127.0.0.1`, and `::1` — in-pod tools use the instance name via
        `--add-host`). Leaves carry loopback IP SANs (`127.0.0.1`, `::1`) only if a loopback-permitting
        CA variant (`prd_e1` C/D or `prd_f` variant L) is selected. Validate every requested name
        against the CA's constraints before issuing and run `openssl verify` after (every tested
        client rejects the entire certificate if any single SAN violates the CA constraint).
- [ ] Deliver it to the pod read-only at a fixed path (`/run/oc-tls/{cert.pem,key.pem,ca.pem}`),
      with env vars `OC_TLS_CERT`/`OC_TLS_KEY`/`OC_TLS_CA`, and also mount `/run/oc-tls` read-only
      into the opt-in Docker-in-Docker sidecar (`-D`) so nested DinD databases and web apps can serve
      host-trusted TLS on `<instance>.oc-sandbox.internal:<port>`. Document examples for Vite, Next,
      Node, Python, Caddy, and DinD.
- [ ] The key in the pod is readable by the agent (it serves the app). Under **selected variant E**
      ([prd_e1](prd_e1.md), 2026-12-04), the leaf is valid solely for `feat-a.<suffix>` (DNS-only,
      all IPv4/IPv6 SANs excluded, no `localhost`/`127.0.0.1`/`::1` SANs).
- [ ] Remove the leaf with `-d -i NAME -a`.
