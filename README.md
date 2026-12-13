# Krypto (`mcxross-crypto`)

Lean, modular Rust + Kotlin Multiplatform (KMP) cryptography library (`xyz.mcxross.crypto`) built for mobile (Android & iOS) and JVM applications via [Gobley](https://gobley.dev/) + Mozilla UniFFI.

## Modules

Each module compiles its own independent Rust crate and UniFFI C ABI surface, allowing applications to depend only on the primitives they actually use:

| Maven Coordinate (`xyz.mcxross.crypto`) | Kotlin Namespace | Scope | Android `arm64-v8a` `.so` | iOS `arm64` `.a` (localized) | macOS `arm64` `.dylib` | Multi-ABI `.aar` (4 ABIs) |
| --- | --- | --- | --- | --- | --- | --- |
| `krypto-core` | `xyz.mcxross.crypto.core` | Ed25519, secp256k1 (EIP-712/Keccak & SHA-256/SHA3 recovery), secp256r1 (low-S normalized & recovery), SHA-256/512, SHA3-256/512, BLAKE2b-256, Keccak-256, HMAC/HKDF-SHA3-256, BIP-39 / SLIP-0010 / BIP-32, CSPRNG | 1.1M | 1.2M | 876K | 2.0M |
| `krypto-pq` | `xyz.mcxross.crypto.pq` | Post-quantum FIPS 204 **ML-DSA-65** (`mldsa-native` SIMD on `aarch64`/`x86_64`, portable C on 32-bit), `MlDsa65Signer`, Sui SLIP-0010 & address derivation | 861K | 1.0M | 658K | 1.4M |
| `krypto-seal` | `xyz.mcxross.crypto.seal` | Sui Seal Identity-Based Encryption (BLS12-381 via `blst`), ElGamal, AES-256-GCM | 412K | 613K | 400K | 1.0M |
| `krypto-zkp` | `xyz.mcxross.crypto.zkp` | BN254 Poseidon hash (`neptune`, GPU features disabled) & Groth16 verification (zero HTTP/TLS bloat) | 1.7M | 2.7M | 1.6M | 3.4M |
| `krypto-aptos` | `xyz.mcxross.crypto.aptos` | Aptos Batch Encryption (patched `aptos-labs/algebra` Arkworks 0.5) & Confidential Assets (Twisted ElGamal, Bulletproofs range proofs, sigma protocols) | 695K | 868K | 663K | 1.9M |

## Gradle Usage

Add only the modules your app needs in `commonMain.dependencies`:

```kotlin
dependencies {
  implementation("xyz.mcxross.crypto:krypto-core:0.1.0-SNAPSHOT")
  implementation("xyz.mcxross.crypto:krypto-pq:0.1.0-SNAPSHOT")
}
```

### ML-DSA-65 Example

```kotlin
import xyz.mcxross.crypto.pq.MlDsa65Signer
import xyz.mcxross.crypto.pq.mldsa65GenerateKeypair
import xyz.mcxross.crypto.pq.mldsa65Sign
import xyz.mcxross.crypto.pq.mldsa65SuiAddressBytes
import xyz.mcxross.crypto.pq.mldsa65Verify

val keypair = mldsa65GenerateKeypair()
val message = "post-quantum sui tx".encodeToByteArray()
val signature = mldsa65Sign(keypair.privateKey, message)
check(mldsa65Verify(keypair.publicKey, message, signature))

// Or cache the expanded 4,032-byte key in memory across repeated signs:
val signer = MlDsa65Signer.fromSeed(keypair.privateKey)
val cachedSig = signer.sign(message)
val suiAddress = mldsa65SuiAddressBytes(signer.publicKey())
```

## Mobile Optimizations

- **Zero networking / async-runtime bloat:** No `reqwest`, `hyper`, `tokio`, or `rustls` dependencies anywhere in the workspace.
- **Size-first release profile (`Cargo.toml`):** `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = "symbols"`, with `opt-level = 3` overrides on hot cryptographic crates (`blst`, `mysten-mldsa-native-rs`, `ark-*`, `bulletproofs`, `curve25519-dalek-ng`, `k256`, `p256`).
- **Android 15+ 16 KB ELF page alignment (`.cargo/config.toml`):** Both `aarch64-linux-android` and `x86_64-linux-android` link with `-Wl,-z,max-page-size=16384`, verified with `llvm-readelf -l` (`LOAD ... Align 0x4000`).
- **Composable Apple static linking (`AppleStaticLibLocalizer`):**
  - Each module's Apple `.a` is relinked with `ld -r -S -exported_symbols_list ... -u ...` so only that module's `_(uniffi|ffi)_<crate>_*` entrypoints remain global, eliminating Rust `std`/`alloc`/`compiler_builtins` duplicate symbols across modules.
  - Dead `panic = "abort"` unwind sections (`__TEXT,__eh_frame`, `__LD,__compact_unwind`, `__TEXT,__gcc_except_tab`) are stripped from the relinked Rust object via `rust-objcopy`, keeping Kotlin/Native's C++ exception unwind info intact while allowing any combination of 1–5 modules to link into a single Apple framework or executable with **zero custom linker flags**.

## Building & Testing

```bash
# Rust tests & lints
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Kotlin Multiplatform JVM + macOS tests & 5-module Apple framework link smoke test
cd kotlin
./gradlew jvmTest macosArm64Test \
  :samples:ios-multimodule-test:linkDebugFrameworkMacosArm64 \
  :samples:ios-multimodule-test:linkDebugFrameworkIosSimulatorArm64 \
  :samples:ios-multimodule-test:linkDebugFrameworkIosArm64 \
  :samples:ios-multimodule-test:linkDebugTestIosSimulatorArm64
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
