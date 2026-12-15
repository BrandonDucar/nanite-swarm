# Contributing

Thanks for helping harden Nanite Swarm. This is a security-sensitive
library: correctness and fail-closed behavior beat features.

## Ground rules

- **Fail closed.** Any ambiguous, malformed, or over-limit input must be
  refused, never partially accepted. There is no best-effort mode.
- **No new dependencies.** Standard library only, Python 3.10+.
- **Every fix ships with an adversarial test** that names the attack it
  blocks (see `test_hardening.py` for the style).
- **Validators never raise on hostile input** — they return violation
  lists. Public entry points raise the documented error types only.
- **Constant-time comparisons** for signatures and hashes
  (`hmac.compare_digest`).
- Breaking changes need a CHANGELOG entry under "Changed (breaking)".

## Development

```sh
python3 -m unittest -v        # full suite
python3 -O -m unittest -q     # must also pass optimized (no assert reliance)
python3 nanite.py             # demo composition
```

## Pull requests

1. Describe the weakness or feature and the threat model it touches.
2. Include tests first where practical; show them failing before the fix.
3. Keep the diff scoped. Refactors that touch validation, signing, or the
   composer need extra review.
4. Update README/CHANGELOG when behavior or the public API changes.

## Security issues

Do not open a public issue for a vulnerability. See `SECURITY.md`.
