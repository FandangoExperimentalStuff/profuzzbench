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
| PFB-FTP-C1 | Correction | - | After an accepted REST, the next transfer command may fail with any error code. | - | RFC 3659, 5.3 | "The server-PI may react to a badly positioned REST command by issuing an error response to the following command, not being a restartable data transfer command, or it may save the restart value and apply it to the next data transfer command, or it may silently ignore the inappropriate restart attempt."; "Any other errors, including such problems as restart marker out of range, should be reported when the following transfer command is issued.  Such errors will cause that transfer request to be rejected with an error indicating the invalid restart attempt." | The grammar applied REST only to the command directly after it. |
| PFB-FTP-T1 | Tolerance | [x] | Unpadded intermediate lines (`220-...`) in multi-line replies. | `mid_line_unpadded` | RFC 959, 4.2 | "The user-process then simply needs to search for the second occurrence of the same reply code, followed by <SP> (Space), at the beginning of a line, and ignore all intermediary lines. If an intermediary line begins with a 3-digit number, the Server must pad the front to avoid confusion." | Pure-FTPd's greeting; reported upstream. |
| PFB-FTP-T2 | Tolerance | [x] | Text after `211 End` in FEAT. | `feat_end_text` | RFC 2389, 3.2 | "The syntax of other reply lines is precisely defined, and if present, MUST be exactly as specified. [...] feature-listing = "211-" *TCHAR CRLF 1*( SP feature CRLF ) "211 End" CRLF" | Pure-FTPd and LightFTP send `211 End.`. |
| PFB-FTP-T3 | Tolerance | [x] | MLSx fact names without `x.` prefix. | `fact_unprefixed` | RFC 3659, 7.5 | "Implementations may define keywords for experimental, or private use. All such keywords MUST begin with the two character sequence "x."." | Pure-FTPd and LightFTP send `sizd`. |
| PFB-FTP-T4 | Tolerance | [x] | OPTS answered 504. | `opts_reply_504` | RFC 2389, 4 | "opts-response = opts-good / opts-bad; opts-good = "200" SP response-message CRLF; opts-bad = "451" SP response-message CRLF / "501" SP response-message CRLF [...] An "opts-bad" response is sent in other cases. [...] If the OPTS command itself is not recognized, a 500 or 502 reply will, of course, result." | Pure-FTPd answers `OPTS UTF8 ON` with 504. |
| PFB-FTP-T5 | Tolerance | [x] | CWD answered 553. | `cwd_reply_553` | RFC 959, 5.4 | "The table below lists alternative success and failure replies for each command. These must be strictly adhered to; a server may substitute text in the replies, but the meaning and action implied by the code numbers and by the specific command reply sequence cannot be altered." Table: "CWD 250 / 500, 501, 502, 421, 530, 550" | Pure-FTPd answers invalid names with 553. |
| PFB-FTP-T6 | Tolerance | [x] | 503 instead of 530. | `reply_503_for_530` | RFC 959, 5.4 | "CWD 250 500, 501, 502, 421, 530, 550" (the replies of the commands that need a login list 530; 503 is listed only for the commands of a sequence: PASS, ACCT, RNTO) | Bftpd answers commands before login with 503. |
| PFB-FTP-T7 | Tolerance | [x] | 451 or 553 instead of 550. | `reply_451_553_for_550` | RFC 959, 5.4 | "CWD 250 500, 501, 502, 421, 530, 550" (a missing file or directory is answered 550; 451 and 553 are not listed for CWD, MKD, RMD, RNFR; 553 is not listed for RETR) | Bftpd answers missing paths with 451 or 553. |
| PFB-FTP-T8 | Tolerance | [x] | C1 also after later transfer commands. | `rest_value_kept` | RFC 959, 5.4; RFC 3659, 5.3 | "The table below lists alternative success and failure replies for each command.  These must be strictly adhered to; a server may substitute text in the replies, but the meaning and action implied by the code numbers and by the specific command reply sequence cannot be altered."; "[...] or it may save the restart value and apply it to the next data transfer command [...]" | Pure-FTPd keeps the REST value and answers later transfers with 503. |
| PFB-FTP-T9 | Tolerance | [x] | 257 without pathname. | `reply_257_no_path` | RFC 959, Appendix II and 4.1.3 | "The 257 reply to the MKD command must always contain the absolute pathname of the created directory."; PWD: "This command causes the name of the current working directory to be returned in the reply." | LightFTP answers MKD with `257 Directory created.`. |
