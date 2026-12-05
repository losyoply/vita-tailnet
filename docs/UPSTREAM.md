# Upstream provenance

- Vita Turbo VPN: https://github.com/juanjsebgarcia/vita-turbo-vpn.git — commit daa3741574a997ec22845f6372d21f390142e9fc. MIT license and original third-party notices retained under build-baseline/turbo; OpenBSD and CRYPTOGAMS notices retained.
- tailscale-vita: https://github.com/koalabuttz/tailscale-vita — commit 88a992c28a7a904b100d62f54877654bf973862a. Upstream README and Cargo manifests declare MIT; the copied/modified crate manifests retain their license metadata. Upstream has no standalone LICENSE in that checkout.
- BoringTun 0.7.1: https://github.com/cloudflare/boringtun — BSD-3-Clause; license retained with the vendored source.
- Rust transitive dependencies use their respective upstream licenses; no toolchain redistributions.

This snapshot preserves upstream attribution; no new overall project license is selected by this commit. Distribution review of all combined binary components remains necessary.
