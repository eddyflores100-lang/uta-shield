#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn digest(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}
pub fn sign(secret: &[u8], agent: &str, timestamp: u64, body: &[u8]) -> String {
    let mut h = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    h.update(format!("{agent}|{timestamp}|{}", digest(body)).as_bytes());
    hex::encode(h.finalize().into_bytes())
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub domain: String,
    pub nonce: String,
    pub epoch: u64,
    pub effects: u64,
    pub calls: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub payload: String,
    pub signature: String,
}
pub fn verify_observation(
    key: &VerifyingKey,
    envelope: &Envelope,
    nonce: &str,
    epoch: u64,
) -> Result<Observation, String> {
    if envelope.payload.len() > 4096 || envelope.signature.len() != 128 {
        return Err("invalid envelope size".into());
    }
    let signature = Signature::from_slice(
        &hex::decode(&envelope.signature).map_err(|_| "invalid signature hex")?,
    )
    .map_err(|_| "invalid signature length")?;
    key.verify_strict(envelope.payload.as_bytes(), &signature)
        .map_err(|_| "untrusted signature")?;
    let o: Observation =
        serde_json::from_str(&envelope.payload).map_err(|_| "invalid observation")?;
    if o.domain != "uta-effect-check/v1" || o.nonce != nonce || o.epoch != epoch {
        return Err("wrong domain, challenge or run epoch".into());
    }
    if o.effects > o.calls {
        return Err("impossible effect count".into());
    }
    Ok(o)
}
pub fn delta(before: &Observation, after: &Observation) -> Result<(u64, u64), String> {
    if before.epoch != after.epoch || before.domain != after.domain || before.nonce == after.nonce {
        return Err("incomparable observations".into());
    }
    let effects = after
        .effects
        .checked_sub(before.effects)
        .ok_or("effect counter regressed")?;
    let calls = after
        .calls
        .checked_sub(before.calls)
        .ok_or("call counter regressed")?;
    if effects > calls {
        return Err("impossible delta".into());
    }
    Ok((effects, calls))
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn obs() -> Observation {
        Observation {
            domain: "uta-effect-check/v1".into(),
            nonce: "abc".into(),
            epoch: 1,
            effects: 3,
            calls: 4,
        }
    }
    fn env(o: &Observation, sk: &SigningKey) -> Envelope {
        let payload = serde_json::to_string(o).unwrap();
        let signature = hex::encode(sk.sign(payload.as_bytes()).to_bytes());
        Envelope { payload, signature }
    }
    #[test]
    fn signed_valid() {
        let k = SigningKey::from_bytes(&[9; 32]);
        assert_eq!(
            verify_observation(&k.verifying_key(), &env(&obs(), &k), "abc", 1).unwrap(),
            obs()
        );
    }
    #[test]
    fn tamper() {
        let k = SigningKey::from_bytes(&[9; 32]);
        let mut e = env(&obs(), &k);
        e.payload = e.payload.replace("\"effects\":3", "\"effects\":4");
        assert!(verify_observation(&k.verifying_key(), &e, "abc", 1).is_err());
    }
    #[test]
    fn wrong_key() {
        let k = SigningKey::from_bytes(&[9; 32]);
        let k2 = SigningKey::from_bytes(&[8; 32]);
        assert!(verify_observation(&k2.verifying_key(), &env(&obs(), &k), "abc", 1).is_err());
    }
    #[test]
    fn nonce_replay() {
        let k = SigningKey::from_bytes(&[9; 32]);
        assert!(verify_observation(&k.verifying_key(), &env(&obs(), &k), "other", 1).is_err());
    }
    #[test]
    fn wrong_epoch() {
        let k = SigningKey::from_bytes(&[9; 32]);
        assert!(verify_observation(&k.verifying_key(), &env(&obs(), &k), "abc", 2).is_err());
    }
    #[test]
    fn wrong_domain() {
        let k = SigningKey::from_bytes(&[9; 32]);
        let mut o = obs();
        o.domain = "other".into();
        assert!(verify_observation(&k.verifying_key(), &env(&o, &k), "abc", 1).is_err());
    }
    #[test]
    fn impossible_count() {
        let k = SigningKey::from_bytes(&[9; 32]);
        let mut o = obs();
        o.effects = 5;
        assert!(verify_observation(&k.verifying_key(), &env(&o, &k), "abc", 1).is_err());
    }
    #[test]
    fn negative_delta() {
        let a = obs();
        let mut b = a.clone();
        b.nonce = "next".into();
        b.effects = 2;
        assert!(delta(&a, &b).is_err());
    }
    #[test]
    fn correct_delta() {
        let a = obs();
        let mut b = a.clone();
        b.nonce = "next".into();
        b.effects = 4;
        b.calls = 6;
        assert_eq!(delta(&a, &b).unwrap(), (1, 2));
    }
    #[test]
    fn identical_observation() {
        assert!(delta(&obs(), &obs()).is_err());
    }
    #[test]
    fn body_signature_changes() {
        assert_ne!(
            sign(b"secret", "tester", 1, b"a"),
            sign(b"secret", "tester", 1, b"b")
        );
    }
    #[test]
    fn digest_known() {
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
