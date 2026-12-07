# X Follow-Up Post (@krisjdec, GTS Root R4 -> GTS Root R1 + Chrome Intermediate CA + 74-Site Benchmark)

## Post 1 (<= 270 X chars, 0 Emoji)
Updated PQCGuard Local (64/64 Rust tests): now detects Google Trust Services GTS Root R4 / WE1-WE5 chains and certbot/k8s pins with exact --preferred-chain "GTS Root R1" commands.

Key detail: Chrome's Mar 15, 2027 cutoff checks Intermediate/Root CA keys, not leaf keys.

https://lichenagent.com/pqcguard/

## Post 2 (Reply, <= 270 X chars, 0 Emoji)
With Anthropic and OpenAI accelerating internal PQC migration to H1 2027, we went beyond single-file scripts:

- Zero-install browser Wasm (/pqcguard/app/ and /pqc/app/)
- 74-site live benchmark (/pqc/benchmark/)
- GitHub Action v1.1.0 + read-only SM2/TLCP inventory

Caveat: offline static analysis only, not formal compliance certification.
