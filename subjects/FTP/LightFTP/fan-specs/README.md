# FTP grammar for all FTP subjects

| File | Content |
|---|---|
| `ftp.fan` | Grammar as produced by the mining pipeline |
| `ftp-adapted.fan` | Same grammar with the changes below |
| `ftp.env` | Settings per subject |

Changed lines in `ftp-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-FTP-C1 | Correction | - | 503 wherever the reply rule `<r530>` is accepted, also in OPTS replies; not in the replies to PORT, PASV with an argument and EPRT, whose codes a separate check lists. | - | RFC 1123, 4.1.2.11 | "A Server-FTP SHOULD use the reply codes defined in RFC-959 whenever they apply. However, a server-FTP MAY use a different reply code when needed, as long as the general rules of Section 4.2 are followed." | The grammar accepted 530 but not 503 in these replies; Bftpd answers commands before login with 503. |
| PFB-FTP-C2 | Correction | - | 451 or 553 wherever the reply rule `<r550>` is accepted; not in the reply to PASV with an argument, whose codes a separate check lists. | - | RFC 1123, 4.1.2.11 | "A Server-FTP SHOULD use the reply codes defined in RFC-959 whenever they apply. However, a server-FTP MAY use a different reply code when needed, as long as the general rules of Section 4.2 are followed." | The grammar accepted 550 but not 451 or 553 in these replies; Bftpd answers missing paths with 451 or 553. |
| PFB-FTP-T1 | Tolerance | [x] | Unpadded intermediate lines (`220-...`) wherever the grammar uses its generic intermediate line (`<reply_mid>`), e.g. in the greeting. | `mid_line_unpadded` | RFC 959, 4.2 | "The user-process then simply needs to search for the second occurrence of the same reply code, followed by <SP> (Space), at the beginning of a line, and ignore all intermediary lines. If an intermediary line begins with a 3-digit number, the Server must pad the front to avoid confusion." | Pure-FTPd's greeting; reported upstream. |
| PFB-FTP-T2 | Tolerance | [x] | Text after `211 End` in FEAT. | `feat_end_text` | RFC 2389, 3.2 | "Replies to the FEAT command MUST comply with the following syntax."; "The syntax of other reply lines is precisely defined, and if present, MUST be exactly as specified."; "feature-listing = "211-" *TCHAR CRLF 1*( SP feature CRLF ) "211 End" CRLF" | Pure-FTPd and LightFTP send `211 End.`. |
| PFB-FTP-T3 | Tolerance | [x] | MLSx fact names without `x.` prefix. | `fact_unprefixed` | RFC 3659, 7.5 | "Implementations may define keywords for experimental, or private use. All such keywords MUST begin with the two character sequence "x."." | Pure-FTPd and LightFTP send `sizd`. |
| PFB-FTP-T4 | Tolerance | [x] | OPTS answered 504. | `opts_reply_504` | RFC 2389, 2 and 4 | "Syntax required is defined using the Augmented BNF defined in [3]."; "opts-response = opts-good / opts-bad"; "opts-good = "200" SP response-message CRLF"; "opts-bad = "451" SP response-message CRLF / "501" SP response-message CRLF"; "An "opts-bad" response is sent in other cases."; "If the OPTS command itself is not recognized, a 500 or 502 reply will, of course, result." | Pure-FTPd answers `OPTS UTF8 ON` with 504. 504 is not among the OPTS replies RFC 2389 4 lists. |
| PFB-FTP-T5 | Tolerance | [x] | 257 whose text does not start with a quoted pathname, in the reply to MKD or XMKD. | `reply_257_no_path` | RFC 959, Appendix II; RFC 1123, 4.1.2.11 | "The 257 reply to the MKD command must always contain the absolute pathname of the created directory."; "A Server-FTP MUST send only correctly formatted replies on the control connection." | LightFTP answers MKD with `257 Directory created.`. |
