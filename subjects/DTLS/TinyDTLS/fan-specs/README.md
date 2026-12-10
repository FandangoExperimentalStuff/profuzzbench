# DTLS grammar for tinydtls

| File | Content |
|---|---|
| `dtls.fan` | Grammar as produced by the mining pipeline |
| `dtls-adapted.fan` | Same grammar with the changes below |
| `dtls.env` | Settings for tinydtls |

Changed lines in `dtls-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-DTLS-C1 | Correction | - | The ClientHello after a HelloVerifyRequest repeats the first ClientHello exactly (no added empty extensions block). | - | RFC 6347, 4.2.1 | "When responding to a HelloVerifyRequest, the client MUST use the same parameter values (version, random, session_id, cipher_suites, compression_method) as it did in the original ClientHello. The server SHOULD use those values to generate its cookie and verify that they are correct upon cookie receipt." | Servers compute the cookie over the ClientHello and rejected the altered one. |
| PFB-DTLS-C2 | Correction | - | ServerHello extensions are parsed only if the handshake length leaves room for them. | - | RFC 5246, 7.4.1.3 | "The presence of extensions can be detected by determining whether there are bytes following the compression_method field at the end of the ServerHello." | A ServerHello without extensions failed to parse. |
| PFB-DTLS-C3 | Correction | - | A ClientHello with record version {254,255} is sent only in its own exchange, which also accepts silence; all other requests use {254,253}. | - | RFC 6347, 4.1 and 4.1.2.7 | "This document describes DTLS version 1.2, which uses the version { 254, 253 }."; "Unlike TLS, DTLS is resilient in the face of invalid records (e.g., invalid formatting, length, MAC, etc.).  In general, invalid records SHOULD be silently discarded, thus preserving the association" | The grammar waited for an answer that the server may legitimately withhold; sessions hung. |
| PFB-DTLS-T1 | Tolerance | [x] | Any record sequence number in the HelloVerifyRequest. | `hvr_record_seq_own` | RFC 6347, 4.2.1 | "In order to avoid sequence number duplication in case of multiple HelloVerifyRequests, the server MUST use the record sequence number in the ClientHello as the record sequence number in the HelloVerifyRequest." | tinydtls uses its own number (open TODO in `dtls.c`). |
| PFB-DTLS-T2 | Tolerance | [x] | Any record sequence number in the first ServerHello. | `sh_record_seq_own` | RFC 6347, 4.2.1 | "In order to avoid sequence number duplication in case of multiple cookie exchanges, the server MUST use the record sequence number in the ClientHello as the record sequence number in its initial ServerHello." | tinydtls uses its own number (open TODO in `dtls.c`). |
| PFB-DTLS-T3 | Tolerance | [ ] | ServerHello without `extended_master_secret` although offered. | `no_extended_master_secret` | RFC 9325, 3.5 and 1 | "To address this attack, TLS 1.2 implementations MUST support the extended_master_secret extension defined in [RFC7627]."; section 1: "Unless it is explicitly called out that a recommendation applies to TLS alone or to DTLS alone, each recommendation applies to both TLS and DTLS." | tinydtls does not implement the extension; RFC 9325 makes it mandatory, so RFC 7627 5.2 applies. |
| PFB-DTLS-T4 | Tolerance | [ ] | ServerHello without `renegotiation_info` although signalled. | `no_renegotiation_info` | RFC 9325, 3.5 and 1 | "TLS 1.2 clients and servers MUST implement the renegotiation_info extension, as defined in [RFC5746]."; section 1: "Unless it is explicitly called out that a recommendation applies to TLS alone or to DTLS alone, each recommendation applies to both TLS and DTLS." | tinydtls does not implement the extension; RFC 9325 makes it mandatory, so RFC 5746 3.6 applies. |
