# SMTP grammar for Exim

| File | Content |
|---|---|
| `smtp.fan` | Grammar as produced by the mining pipeline |
| `smtp-adapted.fan` | Same grammar with the changes below |
| `smtp.env` | Settings for Exim |

Changed lines in `smtp-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Change | `TOLERATED` name | Lines | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-SMTP-T1 | Tolerance | The host name in the 220 greeting may be a name without a dot | `greeting_host_unqualified` | 1 | RFC 5321, 2.3.5 | "Only resolvable, fully-qualified domain names (FQDNs) are permitted when domain names are used in SMTP." | Exim greets with its primary host name, which is the host name of the Docker container (e.g. `74115d978a21`). The cause is the test setup, not Exim. Without the tolerance every session ended at the greeting. |
| PFB-SMTP-T2 | Tolerance | The server may close the connection after a 5yz reply | `close_after_5yz` | 3 | RFC 5321, 3.8 | "In particular, a server that closes connections in response to commands that are not understood is in violation of this specification." | After three syntax or protocol errors (`smtp_max_synprot_errors`, default 3) Exim answers 5yz "Too many syntax or protocol errors" and closes the connection. Pipelined command groups are not covered: there the close still ends the session. |
| PFB-SMTP-T3 | Tolerance | A BDAT command with no transaction open (no MAIL, or MAIL without accepted RCPT) may be answered between the command and its data; the data follows the reply and the state stays as before | `bdat_reply_before_data` | 6 | RFC 3030, 2 | "If a failure occurs after a BDAT command is received, the receiver-SMTP MUST accept and discard the associated message data before sending the appropriate 5XX or 4XX code." | Exim answers such a BDAT at once with `503 valid RCPT command must precede BDAT` and reads and discards the data only afterwards (`smtp_in.c`: `synprot_error(...)`, then `bdat_flush_data()`). |
| PFB-SMTP-T4 | Tolerance | Reply text may contain control characters and non-ASCII octets | `reply_echoes_request` | 3 | RFC 5321, 4.2 | "textstring = 1*(%d09 / %d32-126) ; HT, SP, Printable US-ASCII" | Exim quotes the rejected command in its 5yz reply, including control characters and UTF-8 octets of the request. |
| PFB-SMTP-K1 | Correction | A success reply to MAIL or RCPT with a non-ASCII mailbox is accepted even if the server does not offer SMTPUTF8 | - | 1 | RFC 6531, 3.2 | "If the SMTPUTF8 SMTP extension is not offered by the SMTP server, the SMTPUTF8-aware SMTP client MUST NOT transmit an internationalized email address" | The requirement binds the client. No RFC requires the server to reject such a mailbox; the grammar demanded a failure reply. All three mining servers offer SMTPUTF8, so the check never applied there. |
| PFB-SMTP-K2 | Correction | `MAIL TO:` (wrong keyword) may be answered 500 as well as 501 | - | 1 | RFC 5321, 4.1.1.2 and 4.3.2 | "mail = "MAIL FROM:" Reverse-path [SP Mail-parameters] CRLF"; "500 For the "command line too long" case or if the command name was not recognized." | The command name is `MAIL FROM:`; a server may treat `MAIL TO:` as an unrecognized command. The grammar accepted only 501. |
