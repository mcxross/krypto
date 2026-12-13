package xyz.mcxross.crypto.smoke

import xyz.mcxross.crypto.confidential.ConfidentialAssetPreset
import xyz.mcxross.crypto.confidential.ConfidentialAssetScheme
import xyz.mcxross.crypto.core.aes256GcmDecrypt
import xyz.mcxross.crypto.core.aes256GcmEncrypt
import xyz.mcxross.crypto.core.blake2b256
import xyz.mcxross.crypto.ibe.IbePreset
import xyz.mcxross.crypto.ibe.IbeScheme
import xyz.mcxross.crypto.ibe.bls12381DerivePublicKeyG2
import xyz.mcxross.crypto.pq.mldsa65GenerateKeypair
import xyz.mcxross.crypto.pq.mldsa65Sign
import xyz.mcxross.crypto.pq.mldsa65Verify
import xyz.mcxross.crypto.zkp.bn254PoseidonHash

object MultiModuleSmoke {
  fun verifyAllModulesWorkTogether(): Boolean {
    val msg = "krypto-multimodule-smoke".encodeToByteArray()

    // 1. krypto-core (hash + AES-256-GCM)
    val digest = blake2b256(msg)
    if (digest.size != 32) return false
    val aesKey = ByteArray(32) { 0x33 }
    val nonce = ByteArray(12) { 0x44 }
    val ct = aes256GcmEncrypt(aesKey, nonce, digest, ByteArray(0))
    val pt = aes256GcmDecrypt(aesKey, nonce, ct, ByteArray(0))
    if (!pt.contentEquals(digest)) return false

    // 2. krypto-pq
    val pqKp = mldsa65GenerateKeypair()
    val pqSig = mldsa65Sign(pqKp.privateKey, digest)
    if (!mldsa65Verify(pqKp.publicKey, digest, pqSig)) return false

    // 3. krypto-ibe
    val ibe = IbeScheme.fromPreset(IbePreset.SUI_SEAL)
    val ibeSk = ByteArray(32).also { it[31] = 7 }
    val ibePk = bls12381DerivePublicKeyG2(ibeSk)
    val usk = ibe.extractUserSecretKey(ibeSk, msg)
    if (!ibe.verifyUserSecretKey(usk, msg, ibePk)) return false

    // 4. krypto-zkp
    val zkpInput = ByteArray(32).also { it[0] = 1 }
    val poseidon = bn254PoseidonHash(listOf(zkpInput))
    if (poseidon.size != 32) return false

    // 5. krypto-confidential
    val confidential = ConfidentialAssetScheme.fromPreset(ConfidentialAssetPreset.APTOS)
    val confidentialKp = confidential.generateKeypair()
    if (confidentialKp.publicKey.size != 32) return false

    return true
  }
}
