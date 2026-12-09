# qukey

**Open-source, AI-free crypto-agility engine for the post-quantum transition.**

qukey is aimed at banks, critical infrastructure, government and defense organizations. It is being designed to:

1. **Discover** where cryptography is used (TLS, SSH, VPN, e-mail, certificate chains, HSMs, code).
2. **Inventory** it as a CycloneDX CBOM, with an evidence type for every asset (observed / declared / unknown).
3. **Prioritize** migration using Mosca's inequality, the Europol QSFF two-axis method and a readiness score.
4. **Migrate** the data it manages to hybrid post-quantum encryption (X25519 + ML-KEM, ML-DSA, LMS/XMSS), rotating keys and algorithms by signed policy.
5. **Verify** every step in a tamper-evident evidence ledger.

Quantum hardware is used honestly: qubit measurements from a cloud QPU may be mixed into key generation only as additional input with zero entropy credit, because the provider can see them. Keys must stay secure if the QPU is unavailable or its output is known to an attacker. The security of the data comes from post-quantum cryptography, not from the qubits.

> Status: research phase. No production code yet.

## Repository layout

```
docs/research/   research reports (Turkish)
tools/           small helper scripts
tests/           tests for the helper scripts
```

## Research

- `docs/research/qukey-Arastirma-01.pdf`: landscape of existing tools, academic literature, financial/government migration frameworks, and what qubits can and cannot do in such a system.
- `docs/research/Kuantum-Kriptografi-Arastirma-Raporu.pdf`: broad research report on quantum threats, PQC, QKD, timelines and the Turkish ecosystem (December 2026).

## Tools

- `tools/zincir_kontrol.py`: classifies the key types in a server's certificate chain and flags ECDSA P-256 CA keys. Chrome plans to stop trusting certificates that chain to a Chrome Root Store root through any P-256 CA key (root, intermediate or cross-certificate) from 15 March 2027. Subscriber (leaf) keys are not affected.

```
pip install -r requirements.txt
openssl s_client -connect host:443 -servername host -showcerts </dev/null > chain.txt
python3 tools/zincir_kontrol.py chain.txt --kokler /etc/ssl/cert.pem
```

Exit codes: `0` no P-256 CA found · `1` P-256 CA found · `2` input error (e.g. no certificates, so the connection probably failed) · `3` incomplete check (the root was not sent by the server and was not found in `--kokler`).

Limits: only the chain the server sends is checked; Chrome may build a different path through cross-certificates. The Chrome rule applies only to chains that end in the Chrome Root Store, so private enterprise PKI chains are flagged but not affected by it.

Run the tests with `pip install -r requirements-dev.txt && pytest`.

## License

Apache-2.0. See [LICENSE](LICENSE).
