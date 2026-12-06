# Contributing to StealthScan

Issues and pull requests are welcome. A few ground rules keep the tool small and honest.

## Reporting bugs

Open an issue with:

1. The command you ran (mask the target if it is private).
2. The full output, or at least the error message.
3. Your Python version (`python3 --version`) and OS.

## Suggesting features

Open an issue describing the feature and why it helps authorized recon. Keep the scope small: one feature per issue.

## Submitting a pull request

1. Fork the repo and create a branch for your change.
2. Keep the code **Python standard library only**. No new dependencies.
3. Keep requests sequential and polite. No threads, no bursts.
4. Test locally before submitting: run the default scan and the feature you changed against a local test server (`python3 -m http.server`), and check `python3 stealthscan.py --help` and `--version` still work.
5. Update `README.md` (and `CHANGELOG.md` under an "Unreleased" heading) when you add or change a feature.
6. Keep the authorized-use notice intact. Nothing in this tool should help attack a target without permission.

## Style

Short functions, plain comments, no clever tricks. If a line needs a long explanation, it probably needs a rewrite.
