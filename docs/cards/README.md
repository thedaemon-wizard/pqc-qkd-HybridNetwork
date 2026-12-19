# Verification cards

A verification card is a dated record of how one release of one implementation agreed with this repository's labs
in the repository's own CI, and where it differed. Each card gives:

- **the implementation**: the release, the commit or tarball the CI pins, and its licence;
- **the CI jobs and checklist rows that check it**: the jobs of [`ci.yml`](../../.github/workflows/ci.yml) and
  [`ci-interop.yml`](../../.github/workflows/ci-interop.yml) whose steps run the comparison, and the rows of
  [`VERIFICATION_CHECKLIST.md`](../../VERIFICATION_CHECKLIST.md) that say what each step must print;
- **the known differences**, each with the upstream issue or fix where the repository names one;
- **the date checked**, with the commit and the CI run it was checked at.

A card states only what those jobs and rows state, in fewer words; the rows are the full account, and the same
comparisons are rows of the `/interop` page
([`interopMatrix.json`](../../services/webui-frontend/src/lib/interop/interopMatrix.json)). It is the repository's
record of its own tests, not a certification, a rating or a recommendation of anything, and it ranks nothing. A card
says what was true at the commit and on the date it gives.

## Cards

| Card | Implementation | Checked |
|---|---|---|
| [`bouncycastle-1.87.md`](bouncycastle-1.87.md) | Bouncy Castle for Java 1.87 | 2026-12-19 |

## Licence

The cards in this directory are licensed under the
[Creative Commons Attribution 4.0 International licence (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/):
reuse them with credit to this repository, a link to the card and to the licence, and a note of what you
changed. The code they describe, this repository's own, stays under the Apache License 2.0 in
[`LICENSE`](../../LICENSE), and each implementation a card names keeps its own licence. [`NOTICE`](../../NOTICE)
lists the cards among the repository's non-software content.
