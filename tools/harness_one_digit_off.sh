#!/bin/sh
# A negative control for the line-protocol harnesses CI holds the labs to (VERIFICATION_CHECKLIST rows 4.4f.33,
# 4.4f.34 and 4.4g.51): the harness HARNESS_REAL names, with the last hex digit of every line it answers "ok" with changed (0 to 1,
# any other to 0), so that the last value of each answer (a key, a ciphertext, a shared secret, a signature) is off by
# one digit and an answer of "ok" alone, or of "error", is as it was. A test run with this in the harness's place must
# fail at every comparison of a value and nowhere else; the CI step that runs it says which tests those are.
set -eu
"$HARNESS_REAL" | sed -u -E '/^ok /{s/0$/1/;t;s/[1-9a-f]$/0/;}'
