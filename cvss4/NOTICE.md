The CVSS v4.0 macrovector lookup table, composition tables, and scoring method
in this package are adapted from FIRSTdotorg/cvss-v4-calculator at commit
`c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`.

Copyright FIRST, Red Hat, and contributors. Licensed under the BSD 2-Clause
License. The adapted source files retain the SPDX identifier
`BSD-2-Clause`; see the accompanying `LICENSE` file for the license text.

The 41 regression vectors in `testdata/reference-rounding.json` are scoring
facts selected from `FIRSTdotorg/cvss-resources`, commit
`d766d0c8ab4368b67bf27dd0e411eb481f05fdbb`, files
`vectorFiles/reference-vectors` and `vectorFiles/reference-scores`.
Each entry records its source line. Their scores were independently confirmed
with the above pinned JavaScript calculator. No separate license was present
in the cvss-resources repository tree at that commit; the calculator's BSD
license is not asserted to license that separate repository.

Preserve the divide-then-multiply order during interpolation, including the
explicit product rounding that prevents a fused multiply-add in Go. Algebraic
reassociation changes one-decimal results at floating-point boundaries.
