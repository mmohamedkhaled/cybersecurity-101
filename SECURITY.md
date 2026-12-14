# Security Policy

## ⚠️ Educational software — not for production use

This repository is a **learning lab**. The implementations (textbook RSA with
no padding, single-iteration SHA-256 password hashing, ECB mode, toy key sizes,
fixed Caesar shifts, etc.) are written to be **read and understood**, not to
protect real data. Several files deliberately demonstrate known weaknesses, and
their docstrings say so.

**Do not use any code here to secure real systems, data, or communications.**

For production cryptography use vetted libraries such as
[`cryptography`](https://cryptography.io/) or
[`pycryptodome`](https://www.pycryptodome.org/) (this repo already uses both
for its *demos*), and follow current best practices (e.g. AEAD modes like
AES-GCM, Argon2/bcrypt/scrypt for passwords, RSA-OAEP/PSS).

## Reporting problems

**Incorrect results, crashes and logic errors** are ordinary bugs. Nobody runs
this code in production, so please open a public
[issue](https://github.com/mmohamedkhaled/cybersecurity-101/issues) using the
Bug Report template.

**Report privately** only if something could harm people who clone or
contribute to the repo, e.g. a compromised dependency, a malicious change to
the CI workflow, or a leaked credential. Use GitHub's
[**private vulnerability reporting**](https://github.com/mmohamedkhaled/cybersecurity-101/security/advisories/new)
(Security → Advisories → New draft advisory) and include:

- What you found and where (file, commit, or workflow).
- How to reproduce it or why it is a risk.
- Your Python version and installed dependencies, if relevant.

You should get an acknowledgement within a few days.

## Scope

Out of scope (these are **intentional** teaching demonstrations, not bugs):
- Use of textbook/unpadded RSA, ECB mode, small key sizes, single-iteration
  hashes, deterministic signatures, MITM-vulnerable Diffie–Hellman, etc. — these
  weaknesses are the lesson and are documented in each module's docstring.

## Supported versions

Only the latest `main` branch is supported.
