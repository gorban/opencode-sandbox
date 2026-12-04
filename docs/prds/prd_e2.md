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
- [ ] Deliver it to the pod read-only at a fixed path, e.g. `/run/oc-tls/{cert.pem,key.pem,ca.pem}`,
      with env vars `OC_TLS_CERT`/`OC_TLS_KEY`. Document examples for Vite, Next, Node, Python and Caddy.
- [ ] The key in the pod is readable by the agent (it serves the app). Accepted scope depends on the
      CA profile selected in [prd_e1](prd_e1.md):
      - **Variant E (recommended):** valid solely for `feat-a.<suffix>` (DNS-only, all IPs excluded).
      - **Variant C (or `prd_f` variant L):** valid for `feat-a.<suffix>` plus any issued loopback IP
        SANs (`127.0.0.1`, `::1`), which lets an in-pod agent holding the leaf key impersonate
        loopback IP-literal HTTPS endpoints on the host.
      - **Variant D (fallback):** valid for `feat-a.<suffix>`, `localhost`, and loopback IP SANs
        (`127.0.0.1`, `::1`), which lets an in-pod agent holding the leaf key impersonate
        `https://localhost` and loopback IP HTTPS services on the host (see [prd_e1](prd_e1.md)
        finding 4).
- [ ] Remove the leaf with `-d -i NAME -a`.
