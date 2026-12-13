# Credits

## Original work

The proofs of concept in this repository, and the research behind them, are the work of
**Mohammed al-Ramadany** (`me@subjective.work`):

- Source: <https://git.sr.ht/~paravoid/mtpoc> (commit `7db9974`, 2026-12-12)
- Write-up: <https://subjective.work/blog/saenguine/en.html>
- Public report: <https://www.openwall.com/lists/oss-security/2026/12/12/5>

Every numbered script (`01` to `09`), `sae_state_search.py`, `sae_pmk_from_capture.py`,
`inject.c`, `run.py`, the `mtkpoc` package and the original `README.md` come from that work.

## Changes in this repository

By **Uzair Mughal** ([@uzairdeveloper223](https://github.com/uzairdeveloper223)):

- `tui.py` — full-screen terminal interface for the same scripts. It adds:
  interface check with driver notes, live beacon scan, a proof list filtered by the
  selected network, form prompts with input checks, a typed confirmation for the two
  crash proofs, a live output pane with scroll and cancel, child processes in their own
  session (cancel ends the whole group), automatic dry run when the interface is not in
  monitor mode, `--demo` and `--selfcheck`.
- `README.md` — a short section about the text interface.

## License

The original repository has no license file, so the original code stays under the
copyright of its author. Nothing here changes that. If you want to reuse the original
code, ask the author.

This repository does not work around that. It is a copy for study and for use against
equipment you own. Use it only where you have permission.
