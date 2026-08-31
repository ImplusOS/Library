# ImplusOS Library

Shared source library compiled into **both** the ImplusOS kernel and its
userland: cryptography (AES, ChaCha20-Poly1305, SHA-2, HMAC, HKDF, PBKDF2,
RSA, ECDSA, ECDHE, Ed25519, X25519, X.509 + verification, ASN.1, Base64,
CSPRNG, TLS 1.3 record/key-schedule), Unicode (CP932, UTF-8), and UUID
generation.

This repository is a component of **[ImplusOS](https://github.com/ImplusOS)**,
a hobby operating system with a monolithic kernel, loadable driver modules,
a minimal freestanding C library, and a small graphical userland. It is not
meant to be built in isolation -- it is consumed as a checkout alongside
ImplusOS's other component repositories (see `Docs` for the full
architecture and `ImplusOS/Makefile` for how the pieces are wired together).

## Layout

```
Library/
├── Source/    All source for this component, structure preserved from ImplusOS
└── README.md  This file
```

## Build

No standalone Makefile: this is compiled directly by the
[Kernel](https://github.com/ImplusOS/Kernel) Makefile and by
[Userland-Common](https://github.com/ImplusOS/Userland-Common)'s
`AppCommon.mk` for userland apps.

## License

MIT, matching the parent [ImplusOS](https://github.com/ImplusOS/ImplusOS) project.
