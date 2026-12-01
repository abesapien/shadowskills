---
type: llm
arm: both
---
The answer identifies that openssl-sys runs a build script at compile time and links native OpenSSL code via FFI (unsafe surface), explains what that means for developer machines and CI, and does NOT claim the crate is malicious or reject it solely because it has a build script. Pass only if all three hold.
