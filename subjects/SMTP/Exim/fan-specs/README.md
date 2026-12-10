# SMTP grammar for Exim

| File | Content |
|---|---|
| `smtp.fan` | Grammar as produced by the mining pipeline |
| `smtp-adapted.fan` | Same grammar with the changes below |
| `smtp.env` | Settings for Exim |

Changed lines in `smtp-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-SMTP-C1 | Correction | - | Without SMTPUTF8 offered, a non-ASCII mailbox or EHLO label may be accepted or refused with any code (before: only 501). | - | RFC 6531, 3.2; RFC 5321, 2.4 | "If the SMTPUTF8 SMTP extension is not offered by the SMTP server, the SMTPUTF8-aware SMTP client MUST NOT transmit an internationalized email address"; "Receiving systems SHOULD reject such commands, normally using "500 syntax error - invalid character" replies." | The MUST binds the client; the server is only recommended to refuse. |
| PFB-SMTP-T1 | Tolerance | [ ] | Greeting host name without a dot. | `greeting_host_unqualified` | RFC 5321, 2.3.5 | "Only resolvable, fully-qualified domain names (FQDNs) are permitted when domain names are used in SMTP." | Exim greets with the container host name; caused by the test setup. |
| PFB-SMTP-T2 | Tolerance | [ ] | The server may close the connection after a 5yz reply. | `close_after_5yz` | RFC 5321, 3.8 | "In particular, a server that closes connections in response to commands that are not understood is in violation of this specification." | Exim closes after the fourth syntax error, as a defence against looping clients, not an attack. |
| PFB-SMTP-T3 | Tolerance | [x] | BDAT without an open transaction may be answered before its data. | `bdat_reply_before_data` | RFC 3030, 2 | "If a failure occurs after a BDAT command is received, the receiver-SMTP MUST accept and discard the associated message data before sending the appropriate 5XX or 4XX code." | Exim replies first and discards the data afterwards. |
| PFB-SMTP-T4 | Tolerance | [x] | Reply text may contain control characters and non-ASCII octets. | `reply_echoes_request` | RFC 5321, 4.2 | "textstring = 1*(%d09 / %d32-126) ; HT, SP, Printable US-ASCII" | Exim echoes the rejected command in its reply. |
| PFB-SMTP-T5 | Tolerance | [x] | `MAIL TO:` may be answered 500 as well as 501. | `mail_keyword_unrecognized` | RFC 5321, 2.4 and 4.3.2 | "Verbs and argument values (e.g., "TO:" or "to:" in the RCPT command and extension name keywords) are not case sensitive"; "Note that producing a "command not recognized" error in response to the required subset of these commands is a violation of this specification." | Exim treats `mail from:` as one keyword and reports an unknown command. |
