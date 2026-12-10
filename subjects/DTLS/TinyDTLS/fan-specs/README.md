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
| PFB-DTLS-C1 | Correction | - | The ClientHello after a HelloVerifyRequest repeats the first one exactly. | - | RFC 6347, 4.2.1 | "The client MUST retransmit the ClientHello with the cookie added."; "When responding to a HelloVerifyRequest, the client MUST use the same parameter values (version, random, session_id, cipher_suites, compression_method) as it did in the original ClientHello." | The grammar added an empty extensions block; cookie checks failed. |
| PFB-DTLS-C2 | Correction | - | ServerHello extensions are parsed only if the handshake length leaves room for them. | - | RFC 5246, 7.4.1.3 | "The presence of extensions can be detected by determining whether there are bytes following the compression_method field at the end of the ServerHello." | A ServerHello without extensions failed to parse. |
| PFB-DTLS-C3 | Correction | - | ServerHello without `extended_master_secret` is accepted. | - | RFC 7627, 5.2 | "If a server implementing this document receives the "extended_master_secret" extension, it MUST include the extension in its ServerHello message." | The MUST binds only servers implementing RFC 7627; RFC 9846, which obsoletes it, does not require it either. RFC 9325 requires it from all; however, RFC 9325 was out of scope for the pipeline. |
| PFB-DTLS-C4 | Correction | - | ServerHello without `renegotiation_info` is accepted. | - | RFC 5746, 3.4 | "If the extension is not present, the server does not support secure renegotiation; set secure_renegotiation flag to FALSE." | RFC 5746 allows servers without the extension. RFC 9325 requires it from all; however, RFC 9325 was out of scope for the pipeline. |
| PFB-DTLS-T1 | Tolerance | [x] | Any record sequence number in the HelloVerifyRequest. | `hvr_record_seq_own` | RFC 6347, 4.2.1 | "In order to avoid sequence number duplication in case of multiple HelloVerifyRequests, the server MUST use the record sequence number in the ClientHello as the record sequence number in the HelloVerifyRequest." | tinydtls uses its own number (open TODO in tinydtls). |
| PFB-DTLS-T2 | Tolerance | [x] | Any record sequence number in the first ServerHello. | `sh_record_seq_own` | RFC 6347, 4.2.1 | "In order to avoid sequence number duplication in case of multiple cookie exchanges, the server MUST use the record sequence number in the ClientHello as the record sequence number in its initial ServerHello." | tinydtls uses its own number (open TODO in tinydtls). |
| PFB-DTLS-T3 | Tolerance | [x] | A ClientHello with record version {254,255} also accepts silence; other requests use {254,253}. | `record_version_10_dropped` | RFC 6347, 1; RFC 5246, E.1 | "just as TLS 1.2 implementations can interoperate with previous versions of TLS (see Appendix E.1 of [TLS12] for details)"; "TLS servers compliant with this specification MUST accept any value {03,XX} as the record layer version number for ClientHello." | tinydtls silently discards records with any version other than {254,253}. |
