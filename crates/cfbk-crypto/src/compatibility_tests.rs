// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::hash::Sha256State;

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn hashes_macs_and_hkdf_keep_the_pre_migration_bytes() {
    // Independent hashlib/hmac + RFC 5869 transcript, also checked before the upgrade.
    let mut transcript = Sha256State::new();
    for length in [
        0usize, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 255, 256, 257, 1024,
    ] {
        let message: Vec<u8> = (0..length)
            .map(|i| (i * 73 + 19).to_le_bytes()[0])
            .collect();
        transcript.update(&sha1(&message));
        transcript.update(&sha256(&message));
        transcript.update(&sha384(&message));
        transcript.update(&sha512(&message));
        for key_length in [0usize, 1, 63, 64, 65, 127, 128, 129, 256] {
            let key: Vec<u8> = (0..key_length)
                .map(|i| (i * 37 + 11).to_le_bytes()[0])
                .collect();
            transcript.update(&hmac_sha1(&key, &message));
            transcript.update(&hmac_sha256(&key, &message));
            transcript.update(&hmac_sha512(&key, &message));
            let mut output = [0; 97];
            hkdf_sha256(&key, &message, b"compat-before-digest-0.11", &mut output).unwrap();
            transcript.update(&output);
            hkdf_sha512(&key, &message, b"compat-before-digest-0.11", &mut output).unwrap();
            transcript.update(&output);
        }
    }
    assert_eq!(
        transcript.finish(),
        unhex("76b2ee85fe22b88596e2bb71342be67c35b8773a89ebd2ed5e38fe6ee39cfe38")
    );
}

#[test]
fn drbg_keeps_empty_partial_block_and_reseed_draws() {
    // Independent SP 800-90A update/generate reference using Python hmac.
    let seed = core::array::from_fn::<_, 48, _>(|i| u8::try_from(i).unwrap());
    let mut generator = HmacDrbg::new(&seed);
    let mut transcript = Sha256State::new();
    for length in [0, 1, 31, 32, 33, 63, 64, 65, 255] {
        let mut output = vec![0; length];
        generator.fill(&mut output);
        transcript.update(&output);
    }
    let mut reseed = seed;
    reseed.reverse();
    generator.reseed(&reseed);
    let mut output = [0; 128];
    generator.fill(&mut output);
    transcript.update(&output);
    assert_eq!(
        transcript.finish(),
        unhex("4feffb57d2324dfa3a03fb37f68dc253da4b45c055d6f8bd22b26c3d08b3567b")
    );
}

#[test]
fn old_pin_verifiers_and_v1_v2_seals_still_open() {
    // Python HKDF/HMAC and OpenSSL AES-GCM fixtures, checked on the old implementation.
    for (otp_key, root, verifier, records) in [
        (
            None,
            "28fb80a26ee7f1afb9ec3611110d259fe0b664d1c4835be2379a66417b4d6528",
            "53f611177eb3bf345558b73853aaad1664d76ba2dd243535b8a5420a3c05397e",
            [
                "22222222222222222222222259caa9703abcf9cc544af4514f517c1d2b0ba98ded3b3e4ede3fb7d62ef2626b76b8138936a4100f5e35fff72e67d662bfa3",
                "222222222222222222222222ebf898aece106d371d310173903d9fbf6414d72d8e0cade26559b23ddfc0de7fed1aefe8dcd21fda05d7dc66c8ce5e329f48",
            ],
        ),
        (
            Some(&[0x5A; 32]),
            "d38307a2b9f0d4ef44e8013d954a894ae0903caaacfd68fa61c1468a1f0bcda7",
            "2db1cd961cd0f8ba2916c3361899930fab9ce6e43fc1517eecdec70d42ed3c6c",
            [
                "22222222222222222222222259caa9703abcf9cc544af4514f517c1d2b0ba98ded3b3e4ede3fb7d62ef2626b76b8138936a4100f5e35fff72e67d662bfa3",
                "22222222222222222222222219161f3bd79b2eba77367fa672481fb8d2eebbd86c5d8c4d8e0b0dc52b5bb506aaef7c8a5637a87e952a6a43aa9b8b8fb58f",
            ],
        ),
    ] {
        let device = Device {
            serial_hash: &[0xAB; 32],
            serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
            otp_key,
            latched: false,
        };
        assert_eq!(*device.derive_kbase().expose(), unhex::<32>(root));
        assert_eq!(
            *device.pin_derive_verifier(b"123456").expose(),
            unhex::<32>(verifier)
        );
        for (version, record) in [PinKdf::V1, PinKdf::V2].into_iter().zip(records) {
            let record = unhex::<62>(record);
            let mut plaintext = [0; 34];
            assert_eq!(
                device.decrypt_with_aad(&[0x77; 32], &record, version, &mut plaintext),
                Ok(34)
            );
            assert_eq!(&plaintext, b"legacy dependency migration record");
            let mut output = [0; 62];
            assert_eq!(
                device.encrypt_with_aad(&[0x77; 32], &plaintext, version, &[0x22; 12], &mut output),
                Ok(62)
            );
            assert_eq!(output, record);
        }
    }
}

#[test]
fn symmetric_modes_keep_the_pre_migration_bytes_and_authentication() {
    // Independent OpenSSL transcript, checked before the cipher/AEAD upgrade.
    let lengths = [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257];
    let message = |length| -> Vec<u8> {
        (0..length)
            .map(|i| (i * 73usize + 19).to_le_bytes()[0])
            .collect()
    };
    let mut transcript = Sha256State::new();
    for key_length in [16usize, 24, 32] {
        let key: Vec<u8> = (0..key_length)
            .map(|i| (i * 37 + 11).to_le_bytes()[0])
            .collect();
        let iv = core::array::from_fn(|i| u8::try_from(i).unwrap());
        for length in lengths {
            let plain = message(length);
            for mode in [Mode::Cfb, Mode::Cbc] {
                if mode == Mode::Cbc && length % 16 != 0 {
                    continue;
                }
                let mut encrypted = plain.clone();
                aes_encrypt(&key, &iv, mode, &mut encrypted).unwrap();
                transcript.update(&encrypted);
                aes_decrypt(&key, &iv, mode, &mut encrypted).unwrap();
                assert_eq!(encrypted, plain);
            }
        }
    }
    let key = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let nonce = core::array::from_fn(|i| u8::try_from(i).unwrap());
    for length in lengths {
        let plain = message(length);
        for aad_length in [0usize, 1, 15, 16, 17, 63, 64, 65] {
            let aad: Vec<u8> = (0..aad_length)
                .map(|i| (i * 37 + 11).to_le_bytes()[0])
                .collect();
            for (encrypt, decrypt) in [
                (
                    aes256gcm_encrypt as fn(&[u8; 32], &[u8; 12], &[u8], &mut [u8]) -> [u8; 16],
                    aes256gcm_decrypt
                        as fn(&[u8; 32], &[u8; 12], &[u8], &mut [u8], &[u8; 16]) -> Result<()>,
                ),
                (chacha20poly1305_encrypt, chacha20poly1305_decrypt),
            ] {
                let mut encrypted = plain.clone();
                let tag = encrypt(&key, &nonce, &aad, &mut encrypted);
                transcript.update(&encrypted);
                transcript.update(&tag);
                let mut bad_tag = tag;
                bad_tag[15] ^= 1;
                let mut rejected = encrypted.clone();
                assert_eq!(
                    decrypt(&key, &nonce, &aad, &mut rejected, &bad_tag),
                    Err(Error::Decrypt)
                );
                assert_eq!(
                    rejected, encrypted,
                    "authentication must precede decryption"
                );
                let mut bad_nonce = nonce;
                bad_nonce[11] ^= 1;
                assert_eq!(
                    decrypt(&key, &bad_nonce, &aad, &mut rejected, &tag),
                    Err(Error::Decrypt)
                );
                assert_eq!(rejected, encrypted);
                let mut bad_aad = aad.clone();
                bad_aad.push(0);
                assert_eq!(
                    decrypt(&key, &nonce, &bad_aad, &mut rejected, &tag),
                    Err(Error::Decrypt)
                );
                assert_eq!(rejected, encrypted);
                decrypt(&key, &nonce, &aad, &mut encrypted, &tag).unwrap();
                assert_eq!(encrypted, plain);
            }
        }
    }
    assert_eq!(
        transcript.finish(),
        unhex("4399a5585ecdf32b84e95ade22d63a25bda24afbef30693db8ac3ecf831841c8")
    );
}
