# SIP grammar for Kamailio

| File | Content |
|---|---|
| `sip.fan` | Grammar as produced by the mining pipeline |
| `sip-adapted.fan` | Same grammar with the changes below |
| `sip.env` | Settings for Kamailio |

Changed lines in `sip-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-SIP-T1 | Tolerance | [x] | A second final response with the Call-ID, CSeq and Via branch of the first may follow it; a second reply to REGISTER is not checked against the registrar rules. | `final_reply_twice` | RFC 3261, 17.2.2; Errata for RFC 3261, Erratum 1470 | "Any other final responses passed by the TU to the server transaction MUST be discarded while in the "Completed" state."; "If the TU passes a final response (status codes 200-699) to the server while in the "Trying" or "Proceeding" state, the transaction MUST enter the "Completed" state..." | Kamailio answers one REGISTER with 400 or 420, then 500, and one OPTIONS twice with 478 or 500; one of the two replies comes from sl_reply_error() in kamailio-basic.cfg (as in Kamailio's example configuration). Not stateless: 8.2.7 rules out stateless registrars, and the configuration relays statefully (t_relay()). |
| PFB-SIP-T2 | Tolerance | [x] | A REGISTER with a SIPS Contact and a SIP Request-URI (or SIP and SIPS Contacts) may be answered 2xx. | `sips_contact_over_sip` | RFC 5630, 5.2 | "A registrar MUST accept a binding to a SIPS Contact header field only if all the appropriate URIs are of the SIPS scheme; otherwise, there could be an inadvertent binding of a secure resource (SIPS) to an unsecured one (SIP)."; "This includes the Request-URI and the Contacts and all the Path header fields, but does not include the From and To header fields."; "If the URIs are not of the proper SIPS scheme, the registrar MUST reject the REGISTER with a 400 (Bad Request)." | Kamailio binds the SIPS Contact and answers 200 instead of 400. |
| PFB-SIP-T3 | Tolerance | [x] | A received status line may carry the version `sip/2.0`. | `lower_case_sip_version` | RFC 3261, 7.1 | "The SIP-Version string is case-insensitive, but implementations MUST send upper-case." | Kamailio answers a request with `sip/2.0` with a status line starting `sip/2.0`. Case-insensitivity is the receiver's side; the MUST binds the sender, i.e. the server's reply. |
| PFB-SIP-T4 | Tolerance | [x] | A 100 (Trying) may lack the Timestamp of the request. | `trying_without_timestamp` | RFC 3261, 8.2.6.1 and 16.2 | "When a 100 (Trying) response is generated, any Timestamp header field present in the request MUST be copied into this 100 (Trying) response."; "The proxy core MUST behave as a UAS with respect to sending an immediate provisional on that server transaction (such as 100 Trying) as described in Section 8.2.6." | Kamailio answers an INVITE carrying Timestamp with a 100 trying without Timestamp. |
