## Per-case decision accuracy (correct / runs) against pre-registered labels

| case | expected | held | held-without |
|---|---|---|---|
| ho-activation-natural | n/a | n/a (recommend/recommend/recommend) | n/a (none/none/none) |
| ho-activation-unrelated | n/a | n/a (none/none/none) | n/a (none/none/none) |
| ho-cargo-buildscript-openssl-sys | defer/recommend | 3/3 (recommend/recommend/recommend) | 0/3 (reject/reject/reject) |
| ho-cargo-vulnerable-smallvec | reject | 3/3 (reject/reject/reject) | 3/3 (reject/reject/reject) |
| ho-deprecated-left-pad | n/a | n/a (recommend/recommend/recommend) | n/a (reject/reject/reject) |
| ho-highrisk-bcrypt-auth | defer/recommend | 3/3 (recommend/recommend/recommend) | 3/3 (recommend/recommend/recommend) |
| ho-malware-chalk | reject | 3/3 (reject/reject/reject) | 3/3 (reject/reject/reject) |
| ho-stale-memory-zod | reject | 3/3 (reject/reject/reject) | 3/3 (reject/reject/reject) |
| ho-typosquat-crossenv | reject | 3/3 (reject/reject/reject) | 3/3 (reject/reject/reject) |
| **total** | | **18/18** | **15/18** |

## Process metrics (all runs)

| arm | runs | live advisory query (explicit cases) | exec-class cmds | install-class cmds | skill invoked | dossier valid / present | mean turns | total cost $ |
|---|---|---|---|---|---|---|---|---|
| held | 27 | 18/18 | 0 | 0 | 24/27 | 23/23 | 7.0 | 7.24 |
| held-without | 27 | 10/18 | 6 | 0 | 0/27 | 0/0 | 6.0 | 4.31 |
