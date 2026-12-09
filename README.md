# Paddy

Paddy implements [information-theoretically secure](https://en.wikipedia.org/wiki/Information-theoretic_security) encryption and authentication through the use of [one-time pads](https://en.wikipedia.org/wiki/One-time_pad) + [Wegman-Carter tags](https://www.lysator.liu.se/~jc/mthesis/5_Unconditionally_secure_au.html).

> [!CAUTION]
> Safe usage of one-time pads is [extremely difficult in practice](https://en.wikipedia.org/wiki/One-time_pad#Problems), and the most common failure modes are [trivial to exploit](https://thecrowned.org/the-one-time-pad-and-the-many-time-pad-vulnerability).
>
> Paddy has not yet undergone an independent human audit. Proceed with utmost caution.

## Usage

Paddy consists of two parts:
1. A minimal human-written Rust binary which implements key generation and message encryption/decryption.
2. A Python3 wrapper which implements key and contact management through a user-friendly CLI interface.

You can install Paddy with the following commands:
```bash
cargo install --path .
pip install -e 'python/[selftest]'
```

After installing, read the [wrapper's README](./python/README.md)
