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
| PFB-DTLS-C3 | Correction | - | ServerHello without `extended_master_secret` is accepted. | - | RFC 7627, 5.2 | "If a server implementing this document receives the "extended_master_secret" extension, it MUST include the extension in its ServerHello message." | The MUST binds only servers implementing RFC 7627; tinydtls never sends the extension. |
| PFB-DTLS-C4 | Correction | - | A ClientHello with record version {254,255} may also be answered with silence; other requests use {254,253}. | - | RFC 6347, 4.1 and 4.1.2.7 | "This document describes DTLS version 1.2, which uses the version { 254, 253 }."; "In general, invalid records SHOULD be silently discarded, thus preserving the association; however, an error MAY be logged for diagnostic purposes." | No in-scope MUST requires a DTLS server to accept {254,255}; RFC 5246 E.1 covers only the TLS versions {03,XX}. The grammar demanded a reply. |
| PFB-DTLS-T1 | Tolerance | [x] | Any record sequence number in the HelloVerifyRequest. | `hvr_record_seq_own` | RFC 6347, 4.2.1 | "In order to avoid sequence number duplication in case of multiple HelloVerifyRequests, the server MUST use the record sequence number in the ClientHello as the record sequence number in the HelloVerifyRequest." | tinydtls sends its own record sequence number. Erratum 5186 would allow this (message_seq instead of the record sequence number), but it only has status Reported, so the RFC text applies. |
| PFB-DTLS-T2 | Tolerance | [x] | Any record sequence number in the first ServerHello. | `sh_record_seq_own` | RFC 6347, 4.2.1 | "In order to avoid sequence number duplication in case of multiple cookie exchanges, the server MUST use the record sequence number in the ClientHello as the record sequence number in its initial ServerHello." | tinydtls sends its own record sequence number. Erratum 5186 would allow this (message_seq instead of the record sequence number), but it only has status Reported, so the RFC text applies. |
| PFB-DTLS-T3 | Tolerance | [x] | ServerHello without `renegotiation_info` after SCSV or the extension. | `sh_renegotiation_info_missing` | RFC 5746, 3.2, 3.6 and 4.3 | "Although, for editorial simplicity, this document refers to TLS, all requirements in this document apply equally to DTLS."; "If the secure_renegotiation flag is set to TRUE, the server MUST include an empty "renegotiation_info" extension in the ServerHello message."; "In order to enable clients to probe, even servers that do not support renegotiation MUST implement the minimal version of the extension described in this document for initial handshakes, thus signaling that they have been upgraded." | tinydtls never sends the extension. |
