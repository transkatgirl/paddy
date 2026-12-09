# Paddy

Paddy implements [information-theoretically secure](https://en.wikipedia.org/wiki/Information-theoretic_security) encryption and authentication through the use of [one-time pads](https://en.wikipedia.org/wiki/One-time_pad) + [Wegman-Carter tags](https://www.lysator.liu.se/~jc/mthesis/5_Unconditionally_secure_au.html).

Paddy has not yet undergone an independent human audit.

## Usage

Paddy consists of two parts:
1. A minimal human-written Rust binary which implements key generation and message encryption/decryption.
2. A Python3 wrapper which implements key and contact management through a user-friendly CLI inferface.

You can install Paddy with the following commands:
```bash
cargo install --path .
pip install -e 'python/[selftest]'
```

After installing, read the [wrapper's README](./python/README.md).

---

> [!IMPORTANT]
> This application has recently been rewritten, at the cost of backwards compatibility.
>
> Keys from legacy versions are backwards compatible, but any existing message and contacts will require manual migration.