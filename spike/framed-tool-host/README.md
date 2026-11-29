# Throwaway: a tool host framed by a stand-in workspace

Not for merge. The harness and results behind the framed-tool-host spike.

- `standin_test.go.txt` + `standin.html`: drop into a copy of the e2e repo (as
  `spike_standin_test.go` / `spike_standin.html`). It opens a marimo session
  through the workspace API, mints sign-in codes server-side, and serves the
  stand-in workspace at https://ws-standin.localhost:8443 (mkcert cert in
  `$SPIKE_CERTS`).
- `driver.py`: Selenium, one real browser per run (chrome, chrome-3pc-blocked,
  firefox, firefox-strict, safari). `run-browser.sh.txt` ties the two together.
- `results/v1-all-partitioned/`: every tool cookie SameSite=None; Partitioned
  (`e4aed5a`). Safari's kernel popup fails here.
- `results/v2-framed-only/`: only the framed sign-in's cookie partitioned, the
  popup and identity host Lax (`9f1929f`). Every browser passes.

The gateway patch on this branch (frame-ancestors, cookie, frame sign-in, the
refusal page) has to be deployed to the kind stack first.
