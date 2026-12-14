# Krypto (`mcxross-crypto`)

Lean, modular Rust + Kotlin Multiplatform (KMP) cryptography library (`xyz.mcxross.krypto`) built for mobile (Android & iOS), desktop/server (JVM, macOS, Linux), and Web (`wasmJs` & `js`) applications via [Gobley](https://gobley.dev/) + Mozilla UniFFI + `wasm-bindgen`.

## Modules

Each module compiles its own independent Rust crate and UniFFI C ABI surface, allowing applications to depend only on the primitives they actually use:

| Maven Coordinate (`xyz.mcxross.krypto`) | Kotlin Namespace | Scope | Android `arm64-v8a` `.so` | iOS `arm64` `.a` (localized) | macOS `arm64` `.dylib` | WASM (`_bg.wasm`) |
| --- | --- | --- | --- | --- | --- | --- |
| `krypto-core` | `xyz.mcxross.krypto.core` | Ed25519 (strict ZIP-215 + batch verify), secp256k1 (EIP-712/Keccak & SHA-256/SHA3 recovery), secp256r1 (low-S normalized & recovery), **AES-256-GCM**, SHA-256/512, SHA3-256/512, BLAKE2b-256, Keccak-256, HMAC/HKDF-SHA3-256, zero-reloc English BIP-39 / SLIP-0010 / BIP-32, CSPRNG | 790K | 911K | 747K | 520K |
| `krypto-pq` | `xyz.mcxross.krypto.pq` | Post-quantum FIPS 204 **ML-DSA-65** (`mldsa-native` SIMD on `aarch64`/`x86_64`, portable C on 32-bit), `MlDsa65Signer`, `mldsa65VerifyBatch`, Sui SLIP-0010 & address derivation | 557K | 674K | 530K | 243K |
| `krypto-ibe` | `xyz.mcxross.krypto.ibe` | BLS12-381 Boneh–Franklin **IBE** (`IbeScheme` handle with `SuiSeal` preset & custom DST configs), key-server PoP verification, and BLS12-381 G1/G2 ElGamal (`blst`) | 402K | 613K | 401K | 158K |
| `krypto-zkp` | `xyz.mcxross.krypto.zkp` | Pure `ark-bn254` Grain-LFSR/Cauchy **Poseidon** hash (+ `bn254PoseidonHashBatch`) & stateful `Bn254Groth16Verifier` (no `neptune`/`rayon`/HTTP bloat) | 418K | 540K | 416K | 211K |
| `krypto-confidential` | `xyz.mcxross.krypto.confidential` | Pairing-based threshold **Batch Encryption** (`BatchEncryptor` with `Aptos` preset & custom configs) and **Confidential Assets** (`ConfidentialAssetScheme`: Twisted Ed25519/ElGamal, BSGS DLog, Bulletproofs range proofs, Sigma protocols) | 730K | 911K | 684K | 502K |

## Gradle Usage

Add only the modules your app needs in `commonMain.dependencies`:

```kotlin
dependencies {
  implementation("xyz.mcxross.krypto:krypto-core:0.1.0-SNAPSHOT")
  implementation("xyz.mcxross.krypto:krypto-pq:0.1.0-SNAPSHOT")
}
```

### ML-DSA-65 Example

```kotlin
import xyz.mcxross.krypto.pq.MlDsa65Signer
import xyz.mcxross.krypto.pq.mldsa65GenerateKeypair
import xyz.mcxross.krypto.pq.mldsa65Sign
import xyz.mcxross.krypto.pq.mldsa65SuiAddressBytes
import xyz.mcxross.krypto.pq.mldsa65Verify

val keypair = mldsa65GenerateKeypair()
val message = "post-quantum sui tx".encodeToByteArray()
val signature = mldsa65Sign(keypair.privateKey, message)
check(mldsa65Verify(keypair.publicKey, message, signature))

// Or cache the expanded 4,032-byte key in memory across repeated signs:
val signer = MlDsa65Signer.fromSeed(keypair.privateKey)
val cachedSig = signer.sign(message)
val suiAddress = mldsa65SuiAddressBytes(signer.publicKey())
```

### Preset & Custom Domain-Separation Profiles (`krypto-ibe`, `krypto-confidential`)

Parameterized schemes use reusable `uniffi::Object` handles so preset lookup is lock-free cached and custom configurations validate and precompute hashers/generators once:

```kotlin
import xyz.mcxross.krypto.ibe.IbePreset
import xyz.mcxross.krypto.ibe.IbeScheme
import xyz.mcxross.krypto.ibe.ibePresetConfig
import xyz.mcxross.krypto.confidential.BatchEncryptionPreset
import xyz.mcxross.krypto.confidential.BatchEncryptor
import xyz.mcxross.krypto.confidential.ConfidentialAssetPreset
import xyz.mcxross.krypto.confidential.ConfidentialAssetScheme
import xyz.mcxross.krypto.confidential.confidentialAssetPresetConfig

// Built-in presets (zero-allocation cached handles)
val sealIbe = IbeScheme.fromPreset(IbePreset.SUI_SEAL)
val aptosBatch = BatchEncryptor.fromPreset(BatchEncryptionPreset.APTOS)
val aptosConfidential = ConfidentialAssetScheme.fromPreset(ConfidentialAssetPreset.APTOS)

// Custom domain separation by tweaking a preset config
val customIbe = IbeScheme.fromConfig(
  ibePresetConfig(IbePreset.SUI_SEAL).copy(
    idDst = "MY-APP-IBE-ID-01".encodeToByteArray(),
    objectIdLen = null,
  )
)

val customConfidential = ConfidentialAssetScheme.fromConfig(
  confidentialAssetPresetConfig(ConfidentialAssetPreset.APTOS).copy(
    rangeProofDomain = "MyChain/BulletproofRangeProof".encodeToByteArray(),
    rangeBitWidth = 32u.toUByte(),
  )
)
```

## Mobile Optimizations

- **Zero networking / async-runtime bloat:** No `reqwest`, `hyper`, `tokio`, `rayon`, or `rustls` dependencies, and `uniffi` disables default `cargo-metadata` tooling.
- **ARMv8 hardware crypto extensions:** Enables `--cfg aes_armv8`, `--cfg polyval_armv8`, and `sha2` `asm` intrinsics on `aarch64` targets with safe runtime `cpufeatures` detection and software fallback.
- **Size-first release profile (`Cargo.toml`):** `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = "symbols"`, with `opt-level = 3` overrides on hot math/cipher/hash crates (`aes`, `ghash`, `polyval`, `sha2`, `sha3`, `blake2`, `blst`, `mysten-mldsa-native-rs`, `ark-*`, `bulletproofs`, `curve25519-dalek-ng`, `k256`, `p256`).
- **Lean, relocation-free cryptography:**
  - `krypto-core` uses a flat `.rodata` English BIP-39 wordlist with compile-time `u16` offsets (**zero** dynamic pointer relocations) and feature-gates internal dependencies so `krypto-pq` and `krypto-confidential` compile only the primitives they use.
  - `krypto-zkp` implements Grain-LFSR/Cauchy BN254 Poseidon purely on `ark-bn254` (eliminating `neptune` / `bellpepper` / `ff` / `pasta_curves`) and caches parsed Groth16 precomputations in `Bn254Groth16Verifier`.
  - Batch FFI helpers (`ed25519VerifyBatch`, `mldsa65VerifyBatch`, `bn254PoseidonHashBatch`) amortize JVM/Android JNA crossings.
- **Android 15+ 16 KB ELF alignment & LLD tuning (`.cargo/config.toml` + `ffi/uniffi-exports.map`):** Links with `-Wl,-z,max-page-size=16384` (verified via `llvm-readelf -l` at `Align 0x4000`), `-Wl,--gc-sections`, `-Wl,--icf=safe`, `-Wl,--pack-dyn-relocs=android` (`minSdk >= 24`), `useLegacyPackaging = false` in Android AARs, and a `cdylib` `--version-script` exporting only `uniffi_*` and `ffi_*` symbols.
- **Composable Apple static linking (`AppleStaticLibLocalizer`):**
  - Each module's Apple `.a` is relinked with `ld -r -S -exported_symbols_list ... -u ...` so only that module's `_(uniffi|ffi)_<crate>_*` entrypoints remain global, eliminating Rust `std`/`alloc`/`compiler_builtins` duplicate symbols across modules.
  - Dead `panic = "abort"` unwind sections (`__TEXT,__eh_frame`, `__LD,__compact_unwind`, `__TEXT,__gcc_except_tab`) are stripped from the relinked Rust object via `rust-objcopy`, keeping Kotlin/Native's C++ exception unwind info intact while allowing any combination of 1–5 modules to link into a single Apple framework or executable with **zero custom linker flags**.
- **Composable Linux static linking (`LinuxStaticLibLocalizer`):** Each Linux Kotlin/Native `.a` (`linuxArm64`, `linuxX64`) is relinked with `rust-lld -flavor gnu -r --gc-sections -u ...` and localized via `rust-objcopy --keep-global-symbols --strip-debug` so all 5 modules link together statically without Rust `std`/`compiler_builtins` duplicate symbols.
- **Self-contained Web (`wasmJs` & `js`) via shared `webMain`:** Thin manual Kotlin `webMain` `external` wrappers implement UniFFI's `commonMain` `expect` APIs for both `wasmJs` and `js`, backed by dedicated `wasm32-unknown-unknown` `wasm-bindgen` crates (`wasm/krypto-*-wasm`) compiled via Zig C (`wasm32-freestanding`) and embedded directly in each target `.klib` (zero external `.mjs` files, zero `eval`/`new Function`).

## Building & Testing

```bash
# Rust tests & lints
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Kotlin Multiplatform JVM, macOS, Web (`wasmJs` & `js`) tests & 5-module Apple framework link smoke test
cd kotlin
./gradlew jvmTest macosArm64Test wasmJsNodeTest jsNodeTest \
  :samples:ios-multimodule-test:linkDebugFrameworkMacosArm64 \
  :samples:ios-multimodule-test:linkDebugFrameworkIosSimulatorArm64 \
  :samples:ios-multimodule-test:linkDebugFrameworkIosArm64 \
  :samples:ios-multimodule-test:linkDebugTestIosSimulatorArm64
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
