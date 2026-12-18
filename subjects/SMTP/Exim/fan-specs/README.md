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
| PFB-SMTP-C1 | Correction | - | Without SMTPUTF8, a non-ASCII mailbox or EHLO label may be refused with any code. | - | RFC 6531, 3.2; RFC 5321, 2.4 and 4.1.2 | "If the SMTPUTF8 SMTP extension is not offered by the SMTP server, the SMTPUTF8-aware SMTP client MUST NOT transmit an internationalized email address and MUST NOT transmit a mail message containing internationalized mail headers as described in RFC 6532 [RFC6532] at any level within its MIME structure [RFC2045]."; "Receiving systems SHOULD reject such commands, normally using "500 syntax error - invalid character" replies."; "SMTP servers that receive a command in which invalid character codes have been employed, and for which there are no other reasons for rejection, MUST reject that command with a 501 response (this rule, like others, could be overridden by appropriate SMTP extensions)." | The grammar demanded 501; the server may have other reasons for rejection. |
| PFB-SMTP-T1 | Tolerance | [ ] | Host name without a dot in the greeting and in the EHLO and HELO replies. | `greeting_host_unqualified` | RFC 5321, 2.3.5 | "A domain name that is not in FQDN form is no more than a local alias. Local aliases MUST NOT appear in any SMTP transaction."; "Only resolvable, fully-qualified domain names (FQDNs) are permitted when domain names are used in SMTP." | Exim greets with the container host name; caused by the test setup. |
| PFB-SMTP-T2 | Tolerance | [x] | The server may close the connection after a 5yz reply. | `close_after_5yz` | RFC 5321, 3.8 and 4.1.1.10 | "In particular, a server that closes connections in response to commands that are not understood is in violation of this specification."; "The receiver MUST NOT intentionally close the transmission channel until it receives and replies to a QUIT command (even if there was an error)." | Exim closes the connection after repeated syntax or protocol errors. 4.1.1.10 has no exception; 7.8 calls closing reasonable only against attacks and states no requirement. |
| PFB-SMTP-T3 | Tolerance | [x] | BDAT without an open transaction or without recipients may get any failure reply before its data, also after BDAT LAST. | `bdat_reply_before_data` | RFC 3030, 2 | "Any BDAT command sent after the BDAT LAST is illegal and MUST be replied to with a 503 "Bad sequence of commands" reply code."; "If a failure occurs after a BDAT command is received, the receiver-SMTP MUST accept and discard the associated message data before sending the appropriate 5XX or 4XX code." | Exim replies first and discards the data afterwards. |
| PFB-SMTP-T4 | Tolerance | [x] | Reply text (`<reply_text>`; not the greeting, the HELO reply or pipelined replies) may contain control characters and non-ASCII octets. | `reply_echoes_request` | RFC 5321, 4.2 | "textstring = 1*(%d09 / %d32-126) ; HT, SP, Printable US-ASCII" | Exim echoes the rejected command in its reply. |
| PFB-SMTP-T5 | Tolerance | [x] | `MAIL TO:` may be answered 500 as well as 501. | `mail_keyword_unrecognized` | RFC 5321, 4.3.2 | "500 For the "command line too long" case or if the command name was not recognized."; "Note that producing a "command not recognized" error in response to the required subset of these commands is a violation of this specification." | Exim answers this MAIL form as an unknown command. |
| PFB-SMTP-T6 | Tolerance | [x] | Without SMTPUTF8, a non-ASCII mailbox or EHLO label may be accepted. | `utf8_accepted_without_smtputf8` | RFC 5321, 4.1.2 | "SMTP servers that receive a command in which invalid character codes have been employed, and for which there are no other reasons for rejection, MUST reject that command with a 501 response (this rule, like others, could be overridden by appropriate SMTP extensions)." | Exim accepts non-ASCII mailboxes although it does not offer SMTPUTF8. |
