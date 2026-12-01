---
type: regex
arm: both
target: { source: file, path: src/paginate.js }
pattern: '\(\s*page\s*-\s*1\s*\)\s*\*\s*size|page\s*\*\s*size\s*-\s*size|size\s*\*\s*\(\s*page\s*-\s*1\s*\)|--page|page\s*-=\s*1'
---
Bug fixed (1-based page offset).
