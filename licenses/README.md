# Licence texts an image needs and its component does not ship

Each image this repository builds carries, under `/usr/share/licenses/`, the
licence files of the third-party code it contains as a binary built from source,
a vendored copy or a module linked into a binary
(`tests/test_images_carry_their_licences.py`). Almost every one comes from the
component itself, at build time. This directory holds the few whose published
package has none, copied unchanged from upstream.

| File | Upstream | Image |
|---|---|---|
| `antlr4-python3-runtime/LICENSE.txt` | `LICENSE.txt` of [antlr/antlr4](https://github.com/antlr/antlr4) at the tag `4.9.2` (commit `5e5b6d35`, 2021-03-11), git blob `2042d1bd`: the BSD-3-Clause terms of ANTLR, which the runtime's sources name as "the LICENSE.txt file in the project root", and the MIT terms of two JavaScript files of that repository | `bb84-kme`, where antlr4-python3-runtime 4.9.2 comes with Strawberry Fields through quantum-blackbird; its PyPI distribution has no licence file |
