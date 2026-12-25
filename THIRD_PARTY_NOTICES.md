# Third-Party Notices

`frontmux-relay` (https://github.com/onmux/frontmux-relay) is licensed under the **Apache License 2.0**.
It uses the following third-party open-source components:

## 1. cJSON (Bundled in `third_party/cjson/`)
- **License:** MIT License
- **Copyright:** Copyright (c) 2009-2017 Dave Gamble and cJSON contributors
- **Repository:** https://github.com/DaveGamble/cJSON
- **Notice:** Bundled for lightweight JSON config and HTTP relay serialization.

## 2. OpenSSL (`libssl` / `libcrypto`, Linked Dynamically or Statically)
- **License:** Apache License 2.0
- **Copyright:** Copyright (c) 1998-2026 The OpenSSL Project Authors
- **Repository:** https://www.openssl.org/
- **Notice:** Used for TLS 1.2/1.3 client handshakes, SNI fronting, and local Root CA / leaf certificate generation.
