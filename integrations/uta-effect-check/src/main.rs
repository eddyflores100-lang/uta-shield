#![forbid(unsafe_code)]
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uta_effect_check::{Envelope, Observation, delta, sign, verify_observation};
type R<T> = Result<T, Box<dyn std::error::Error>>;
struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn http(port: u16, method: &str, path: &str, body: &str, headers: &str) -> R<(u16, Value)> {
    let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(3))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    write!(
        s,
        "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )?;
    let mut r = Vec::new();
    s.take(1_048_577).read_to_end(&mut r)?;
    if r.len() > 1_048_576 {
        return Err("response too large".into());
    }
    let i = r
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP")?;
    let h = std::str::from_utf8(&r[..i])?;
    let status = h
        .split_whitespace()
        .nth(1)
        .ok_or("missing status")?
        .parse()?;
    if h.to_ascii_lowercase().contains("transfer-encoding:") {
        return Err("unexpected transfer encoding".into());
    }
    let value = serde_json::from_slice(&r[i + 4..])?;
    Ok((status, value))
}
fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn body(op: &str, value: i64) -> String {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"increment","arguments":{"op":op,"value":value}}}).to_string()
}
fn call(port: u16, body: &str, ts: u64, sig: &str) -> R<u16> {
    let h =
        format!("x-agent-name: tester\r\nx-agent-timestamp: {ts}\r\nx-agent-signature: {sig}\r\n");
    Ok(http(port, "POST", "/", body, &h)?.0)
}
fn observe(port: u16, key: &VerifyingKey, epoch: u64, n: &mut u64) -> R<Observation> {
    *n += 1;
    let nonce = format!("run-{epoch}-{n}");
    let (status, v) = http(port, "GET", &format!("/observe?nonce={nonce}"), "", "")?;
    if status != 200 {
        return Err("observer unavailable".into());
    }
    let e: Envelope = serde_json::from_value(v)?;
    Ok(verify_observation(key, &e, &nonce, epoch)?)
}
fn check(
    name: &str,
    status: u16,
    expected_status: u16,
    before: &Observation,
    after: &Observation,
    expected: (u64, u64),
) -> R<()> {
    let d = delta(before, after)?;
    if status != expected_status || d != expected {
        return Err(format!(
            "{name}: status {status}, delta {d:?}; expected {expected_status}, {expected:?}"
        )
        .into());
    }
    println!(
        "PASS {name}: HTTP {status}, effect delta {}, upstream call delta {}",
        d.0, d.1
    );
    Ok(())
}
fn run() -> R<()> {
    let upstream = std::env::args()
        .nth(1)
        .ok_or("usage: uta-effect-check <UTA Shield checkout>")?;
    let mut child = Command::new("node")
        .args(["fixture/local.mjs", &upstream])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut reader = BufReader::new(child.stdout.take().ok_or("missing fixture output")?);
    let _guard = Fixture(child);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let info: Value = serde_json::from_str(&line)?;
    let port = u16::try_from(info["proxy"].as_u64().ok_or("proxy port")?)?;
    let observer = u16::try_from(info["observer"].as_u64().ok_or("observer port")?)?;
    let key = VerifyingKey::from_bytes(
        &hex::decode(info["publicKey"].as_str().ok_or("observer key")?)?
            .try_into()
            .map_err(|_| "key size")?,
    )?;
    let mut n = 0;
    let secret = b"synthetic-only-secret";
    for guarded in [false, true] {
        let (status, v) = http(
            observer,
            "POST",
            if guarded {
                "/reset?guarded=1"
            } else {
                "/reset?guarded=0"
            },
            "",
            "",
        )?;
        if status != 200 {
            return Err("reset failed".into());
        }
        let epoch = v["epoch"].as_u64().ok_or("epoch")?;
        let mut before = observe(observer, &key, epoch, &mut n)?;
        let req = body("op-a", 1);
        let ts = millis();
        let sig = sign(secret, "tester", ts, req.as_bytes());
        let status = call(port, &req, ts, &sig)?;
        let after = observe(observer, &key, epoch, &mut n)?;
        check(
            if guarded {
                "guarded first call"
            } else {
                "bare first call"
            },
            status,
            200,
            &before,
            &after,
            (1, 1),
        )?;
        before = after;
        let status = call(port, &req, ts, &sig)?;
        let after = observe(observer, &key, epoch, &mut n)?;
        check(
            if guarded {
                "guarded replay"
            } else {
                "bare replay repeats effect (known limit)"
            },
            status,
            200,
            &before,
            &after,
            if guarded { (0, 1) } else { (1, 1) },
        )?;
        before = after;
        let changed = body("op-a", 2);
        let status = call(port, &changed, ts, &sig)?;
        let after = observe(observer, &key, epoch, &mut n)?;
        check("tampered body denied", status, 401, &before, &after, (0, 0))?;
        before = after;
        if guarded {
            let sig2 = sign(secret, "tester", ts, changed.as_bytes());
            let status = call(port, &changed, ts, &sig2)?;
            let after = observe(observer, &key, epoch, &mut n)?;
            check(
                "same operation ID different payload",
                status,
                409,
                &before,
                &after,
                (0, 1),
            )?;
            before = after;
            let next = body("op-b", 2);
            let sig2 = sign(secret, "tester", ts, next.as_bytes());
            let status = call(port, &next, ts, &sig2)?;
            let after = observe(observer, &key, epoch, &mut n)?;
            check("new operation ID", status, 200, &before, &after, (1, 1))?;
            before = after;
        }
        let (status, _) = http(observer, "POST", "/revoke", "", "")?;
        if status != 200 {
            return Err("revocation fixture failed".into());
        }
        let status = call(port, &req, ts, &sig)?;
        let after = observe(observer, &key, epoch, &mut n)?;
        check(
            "revoked ACL with still-valid signature",
            status,
            403,
            &before,
            &after,
            (0, 0),
        )?;
    }
    println!(
        "All 10 synthetic observations matched. Bare replay is a measured limitation, not a conformance pass for idempotency."
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("FAIL: {e}");
        std::process::exit(1)
    }
}
