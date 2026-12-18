# Krypto

A modular, Rust-backed Kotlin Multiplatform cryptography library (`xyz.mcxross.krypto`) targeting Android, iOS, JVM, macOS, Linux, WebAssembly (`wasmJs`), and JS.

## Modules

Each module is published independently so your application only pulls in the primitives it needs:

| Module | Package | Primitives | Android arm64 | iOS arm64 | macOS arm64 | WASM |
| --- | --- | --- | --- | --- | --- | --- |
| `krypto-core` | `xyz.mcxross.krypto.core` | Ed25519 (strict ZIP-215 + batch verify), secp256k1 (EIP-712/Keccak & SHA-256/SHA3 recovery), secp256r1 (low-S normalized & recovery), AES-256-GCM, SHA-256/512, SHA3-256/512, BLAKE2b-256, Keccak-256, HMAC/HKDF-SHA3-256, English BIP-39 / SLIP-0010 / BIP-32, CSPRNG | 790K | 911K | 747K | 520K |
| `krypto-pq` | `xyz.mcxross.krypto.pq` | Post-quantum FIPS 204 ML-DSA-65 (`MlDsa65Signer`, `mldsa65VerifyBatch`), Sui SLIP-0010 & address derivation | 557K | 674K | 530K | 243K |
| `krypto-ibe` | `xyz.mcxross.krypto.ibe` | BLS12-381 Boneh–Franklin IBE (`IbeScheme` with `SuiSeal` preset & custom DST configs), key-server PoP verification, BLS12-381 G1/G2 ElGamal | 402K | 613K | 401K | 158K |
| `krypto-zkp` | `xyz.mcxross.krypto.zkp` | BN254 Poseidon hash (+ `bn254PoseidonHashBatch`) & `Bn254Groth16Verifier` | 418K | 540K | 416K | 211K |
| `krypto-confidential` | `xyz.mcxross.krypto.confidential` | Pairing-based threshold Batch Encryption (`BatchEncryptor` with `Aptos` preset & custom configs) and Confidential Assets (`ConfidentialAssetScheme`: Twisted Ed25519/ElGamal, BSGS DLog, Bulletproofs range proofs, Sigma protocols) | 730K | 911K | 684K | 502K |

## Gradle Usage

Add the Central Portal snapshot repository when consuming `-SNAPSHOT` builds, and include only the modules your app needs in `commonMain.dependencies`:

```kotlin
repositories {
  mavenCentral()
  maven("https://central.sonatype.com/repository/maven-snapshots/")
}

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

// Or reuse a signer instance across repeated signatures:
val signer = MlDsa65Signer.fromSeed(keypair.privateKey)
val cachedSig = signer.sign(message)
val suiAddress = mldsa65SuiAddressBytes(signer.publicKey())
```

### Presets & Custom Configurations (`krypto-ibe`, `krypto-confidential`)

Use built-in presets or customize domain separation and parameters with reusable scheme instances:

```kotlin
import xyz.mcxross.krypto.ibe.IbePreset
import xyz.mcxross.krypto.ibe.IbeScheme
import xyz.mcxross.krypto.ibe.ibePresetConfig
import xyz.mcxross.krypto.confidential.BatchEncryptionPreset
import xyz.mcxross.krypto.confidential.BatchEncryptor
import xyz.mcxross.krypto.confidential.ConfidentialAssetPreset
import xyz.mcxross.krypto.confidential.ConfidentialAssetScheme
import xyz.mcxross.krypto.confidential.confidentialAssetPresetConfig

// Built-in presets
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

## Building & Testing

```bash
# Rust tests & lints
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Kotlin Multiplatform tests (JVM, macOS, wasmJs, js) and Apple framework link check
cd kotlin
./gradlew jvmTest macosArm64Test wasmJsNodeTest jsNodeTest \
  :samples:ios-multimodule-test:linkDebugFrameworkMacosArm64 \
  :samples:ios-multimodule-test:linkDebugFrameworkIosSimulatorArm64 \
  :samples:ios-multimodule-test:linkDebugFrameworkIosArm64 \
  :samples:ios-multimodule-test:linkDebugTestIosSimulatorArm64
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
