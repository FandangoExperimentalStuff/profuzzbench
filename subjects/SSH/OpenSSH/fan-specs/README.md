# SSH grammar for OpenSSH

| File | Content |
|---|---|
| `ssh.fan` | Grammar as produced by the mining pipeline |
| `ssh-adapted.fan` | Same grammar with the changes below |
| `ssh.env` | Settings for OpenSSH |
| `keys/` | Client keys (not read by the current grammar) |

Changed lines in `ssh-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-SSH-T1 | Tolerance | [ ] | A fixed-group DH reply (KEXDH_REPLY) with f = 0 is accepted, and after it any server packet (NEWKEYS, packets encrypted with keys the client cannot derive); the client then ends the key exchange. | `dh_f_zero` | RFC 4253, 8; RFC 8268, 4 | "Values of 'e' or 'f' that are not in the range [1, p-1] MUST NOT be sent or accepted by either side."; "If this condition is violated, the key exchange fails."; "Values not within these bounds MUST NOT be sent or accepted by either side." | The PFB build of sshd skips DH key generation and sends f = 0. |
| PFB-SSH-T2 | Tolerance | [x] | After an invalid curve25519/448 public key, the server may close the connection without DISCONNECT. | `c25519_abort_close` | RFC 8731, 3 | "When they do so, implementations MUST check whether the computed Diffie-Hellman shared secret is the all-zero value and abort if so, as described in Section 6 of [RFC7748]."; "Clients and servers MUST also abort if the length of the received public keys are not the expected lengths."; "An abort for these purposes is defined as a disconnect (SSH_MSG_DISCONNECT) of the session and SHOULD use the SSH_DISCONNECT_KEY_EXCHANGE_FAILED reason for the message [IANA-REASON]." | sshd closes the connection on a failed curve25519 key exchange without sending DISCONNECT. RFC 8731 3, as the method-specific definition of the abort, prevails over RFC 4253 11.1, which only says implementations SHOULD be able to send DISCONNECT. |
