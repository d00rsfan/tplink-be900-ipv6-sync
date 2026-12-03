use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::{
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Public},
    rand::rand_bytes,
    rsa::{Padding, Rsa},
    sign::Signer,
    symm::{Cipher, decrypt, encrypt},
};

use super::{Error, Result};

pub struct Encryption {
    key: [u8; 16],
    iv: [u8; 16],
    pub sequence: u64,
    pub password_hash: String,
    pub replace_hash: bool,
    pub oaep: bool,
}

impl Encryption {
    pub fn new(sequence: u64, password: &str, replace_hash: bool, oaep: bool) -> Result<Self> {
        Ok(Self {
            key: digits()?,
            iv: digits()?,
            sequence,
            password_hash: sha256(format!("admin{password}").as_bytes()),
            replace_hash,
            oaep,
        })
    }

    pub fn seal(
        &self,
        plaintext: &[u8],
        login_key: Option<&Rsa<Public>>,
    ) -> Result<(String, String)> {
        let ciphertext = encrypt(Cipher::aes_128_cbc(), &self.key, Some(&self.iv), plaintext)
            .map_err(|_| Error::Permanent("could not encrypt the router request"))?;
        let data = STANDARD.encode(ciphertext);
        let sequence = self
            .sequence
            .checked_add(data.len() as u64)
            .ok_or(Error::Permanent("invalid router sequence number"))?;
        let hash = if self.replace_hash && login_key.is_none() {
            sha256(data.as_bytes())
        } else {
            self.password_hash.clone()
        };
        let check = format!("h={hash}&s={sequence}");
        let material = format!(
            "k={}&i={}",
            String::from_utf8_lossy(&self.key),
            String::from_utf8_lossy(&self.iv),
        );

        // The firmware signs independent chunks of up to 53 ASCII bytes.
        let mut signature = String::new();
        if let Some(public_key) = login_key {
            let padding = if self.oaep {
                Padding::PKCS1_OAEP
            } else {
                Padding::PKCS1
            };
            for chunk in format!("{material}&{check}").as_bytes().chunks(53) {
                signature.push_str(&rsa_encrypt(public_key, chunk, padding)?);
            }
        } else {
            let key = PKey::hmac(material.as_bytes())
                .map_err(|_| Error::Permanent("could not prepare request signature"))?;
            for chunk in check.as_bytes().chunks(53) {
                let digest = Signer::new(MessageDigest::sha256(), &key)
                    .and_then(|mut signer| {
                        signer.update(chunk)?;
                        signer.sign_to_vec()
                    })
                    .map_err(|_| Error::Permanent("could not sign the router request"))?;
                signature.push_str(&hex::encode(digest));
            }
        }
        Ok((signature, data))
    }

    pub fn open(&self, data: &str) -> Result<Vec<u8>> {
        let ciphertext = STANDARD
            .decode(data)
            .map_err(|_| Error::Permanent("invalid Base64 in the router response"))?;
        decrypt(
            Cipher::aes_128_cbc(),
            &self.key,
            Some(&self.iv),
            &ciphertext,
        )
        .map_err(|_| Error::Permanent("could not decrypt the router response"))
    }
}

pub fn public_key(parts: &[String; 2]) -> Result<Rsa<Public>> {
    let [modulus, exponent] = parts;
    if !(128..=1024).contains(&modulus.len())
        || !(1..=8).contains(&exponent.len())
        || !modulus.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !exponent.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(Error::Permanent("invalid public key from the router"));
    }
    BigNum::from_hex_str(modulus)
        .and_then(|modulus| Rsa::from_public_components(modulus, BigNum::from_hex_str(exponent)?))
        .map_err(|_| Error::Permanent("invalid public key from the router"))
}

pub fn rsa_encrypt(key: &Rsa<Public>, plaintext: &[u8], padding: Padding) -> Result<String> {
    let mut buffer = vec![0; key.size() as usize];
    let size = key
        .public_encrypt(plaintext, &mut buffer, padding)
        .map_err(|_| Error::Permanent("could not RSA-encrypt the router request"))?;
    Ok(hex::encode(&buffer[..size]))
}

fn sha256(input: &[u8]) -> String {
    hex::encode(openssl::sha::sha256(input))
}

fn digits() -> Result<[u8; 16]> {
    let mut digits = [0; 16];
    for digit in &mut digits {
        let mut byte = [0; 1];
        loop {
            rand_bytes(&mut byte)
                .map_err(|_| Error::Permanent("secure random data unavailable"))?;
            if byte[0] < 250 {
                *digit = b'0' + byte[0] % 10;
                break;
            }
        }
    }
    Ok(digits)
}
