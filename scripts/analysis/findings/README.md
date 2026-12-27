# Faults found in a campaign

```bash
python3 scripts/analysis/findings/crashes.py RESULTS_DIR FINDINGS_DIR               # needs Docker and the images of the campaign
python3 scripts/analysis/findings/deviations.py RESULTS_DIR FINDINGS_DIR --review   # --review needs the setup of the spec-generator
python3 scripts/analysis/findings/faults.py FINDINGS_DIR                            # prints the numbers for the paper
```

Needs Python 3.11 or newer. When more archives arrive, run the same again: known faults keep everything you entered, only new ones are added.

| In `FINDINGS_DIR` | Content |
|---|---|
| `faults.csv` | One row per fault. **This is the file you edit** |
| `observations.csv` | Everything the fuzzers saw and the fault it belongs to, or why it is none: `grammar error` (the server is right), `test setup`, `undecided` (the documents do not settle it), `no answer` (never checked), `to review` |
| `evidence/<id>/` | An example of each observation, see below |
| `reports/<id>/` | What is sent to the maintainers |
| `cache/` | Can be deleted, but then all crashes are replayed again |

An id is the target, `C` for a crash or `D` for a deviation (a reply that breaks the specification), and a number.

| In `evidence/<id>/` | Content |
|---|---|
| `session.txt` | The session of a deviation as text. It ends with the wrong reply. The first line names the archive and the file in it |
| `session.raw` | The bytes sent to the server, as AFLNet and the driver replay them |
| `session.tree.json.gz` | The same session as derivation trees of Fandango. Only if the driver saved the session, which it does for new coverage, hangs and crashes |
| `asan.txt` | The report of a crash |
| `review.txt` | Why a deviation is a fault or a grammar error |

To replay the trees, `fandango-driver replay --corpus in --spec <spec>` expects them next to the session: `session.raw` as `in/session` and `session.tree.json.gz` as `in-trees/session.json.gz`.

## Status of a fault

| Status | Meaning | Fill in |
|---|---|---|
| `to check` | New and already counted. Nobody has decided yet whether to report it | |
| `to report` | Still there in `checked_version` | `disclosure`: `private` or `public` |
| `reported` | Sent | `reported` (date), `link` |
| `acknowledged`, `rejected` | The answer of the maintainers | |
| `fixed` | Fixed after our report | `fix` (commit or version) |
| `already fixed` | Fixed before we reported it | `fix` |
| `will not report` | Our decision | `note` |
| `same as exim-D7`, or `grammar error`, `test setup`, `undecided` | A duplicate, or no fault. The next run moves the row to `observations.csv` | `note` |

`faults.py` compares the faults of the servers with the errors in the grammar. Both are counted once per cause and server. It leaves out `test setup`, `undecided`, `no answer` and `to review`, as they say nothing about the grammar. The model only decides between a fault and a `grammar error`. If something else is right, correct it in the column `fault` of `observations.csv`.

## Reporting a fault

1. Is `checked_version` still the newest release? If not, run `reports/<id>/reproduce.py` against the newest one.
2. Look whether the maintainers know the fault. Do not search the web for details of a `private` one.
3. Write `reports/<id>/`, starting from a copy of another one: `REPORT.md`, a `Dockerfile` that builds the unmodified release, `reproduce.py` and its `output.txt`.
4. Add your name, send it, and set the status, the date and the link.

| Target | Contact | For private reports |
|---|---|---|
| bftpd | jessefrgsmith@yahoo.ca (the tracker on SourceForge is not used) | |
| dnsmasq | dnsmasq-discuss@lists.thekelleys.org.uk (subscribers only) | |
| Exim | https://code.exim.org/exim/exim/issues | security@exim.org, see https://wiki.exim.org/EximSecurity |
| Kamailio | https://github.com/kamailio/kamailio/issues | |
| LightFTP | https://github.com/hfiref0x/LightFTP/issues (needs a real client and an effect on users) | |
| LIVE555 | live-devel@lists.live555.com (public) | Ask there for a contact, without details |
| OpenSSH | https://bugzilla.mindrot.org | openssh@openssh.com |
| ProFTPD | https://github.com/proftpd/proftpd/issues | |
| Pure-FTPd | j@pureftpd.org (issues are switched off) | |

## Duplicates

Crashes with the same top three frames are one observation, and so are deviations with the same kind of violation, violated constraint and expected syntax. Observations are joined to one fault if the crashes are on the same memory, or if the model finds the same cause in the server for the deviations (only with `--review`). The model joins `grammar error`s in the same way, their `note` then starts with `same as <id>`. Both scripts also join new observations to the faults of earlier runs. The column `note` of `observations.csv` says why. If a duplicate is left, set its status to `same as <id>`.

A crash whose report has no stack trace is replayed again, and is in no list if that does not help.
