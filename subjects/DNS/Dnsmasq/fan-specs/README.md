# DNS grammar for dnsmasq

| File | Content |
|---|---|
| `dns.fan` | Grammar as produced by the mining pipeline |
| `dns-adapted.fan` | Same grammar with the changes below |
| `dns.env` | Settings for dnsmasq |

Changed lines in `dns-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-DNS-T1 | Tolerance | [x] | Z may be set in the response if it was set in the request. | `z_copied` | RFC 1035, 4.1.1 | "Z Reserved for future use. Must be zero in all queries and responses." | dnsmasq copies Z from the request. |
| PFB-DNS-T2 | Tolerance | [ ] | A response that does not parse (e.g. bad pointer, name over 255 octets) may repeat the request after the header, with its QDCOUNT; the other counts and any further bytes are not checked. | `question_echoed_malformed` | RFC 1035, 3.1 and 4.1.4; RFC 2181, 11 | "To simplify implementations, the total length of a domain name (i.e., label octets and label length octets) is restricted to 255 octets or less."; "In this scheme, an entire domain name or a list of labels at the end of a domain name is replaced with a pointer to a prior occurance of the same name."; "A full domain name is limited to 255 octets (including the separators)." | dnsmasq has no upstream server in this setup (`no-resolv`), so it answers such a query itself with REFUSED and copies the question bytes. |
| PFB-DNS-T3 | Tolerance | [x] | A response to a request with OPT may lack OPT and need not be FORMERR, also for two or malformed OPTs. | `opt_ignored` | RFC 6891, 6.1.1 and 7 | "If an OPT record is present in a received request, compliant responders MUST include an OPT record in their respective responses."; "If a query message with more than one OPT RR is received, a FORMERR (RCODE=1) MUST be returned."; "Responders that choose not to implement the protocol extensions defined in this document MUST respond with a return code (RCODE) of FORMERR to messages containing an OPT record in the additional section and MUST NOT include an OPT record in the response."; "If there is a problem with processing the OPT record itself, such as an option value that is badly formatted or that includes out-of-range values, a FORMERR MUST be returned." | dnsmasq ignores OPT in requests it answers itself. |
| PFB-DNS-T4 | Tolerance | [x] | A query with QDCOUNT 2 may be answered REFUSED; a REFUSED reply with more than one question repeats the request after the header unchanged. | `qdcount_two_refused` | RFC 9619, 4 | "A DNS message with OPCODE = 0 MUST NOT include a QDCOUNT parameter whose value is greater than 1."; "A DNS message with OPCODE = 0 and QDCOUNT > 1 MUST be treated as an incorrectly formatted message. The value of the RCODE parameter in the response message MUST be set to 1 (FORMERR)." | dnsmasq answers REFUSED and repeats both questions. |
