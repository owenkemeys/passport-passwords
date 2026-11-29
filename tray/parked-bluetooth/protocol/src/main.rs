use foundation_api::{
    bc_components::PrivateKeys,
    bc_envelope::Envelope,
    bc_xid::XIDDocument,
    bridge::{BridgeTestRequest, BridgeTestResponse},
    dcbor::{CBOREncodable, CBOR},
    message::{EnvoyMessage, PassportMessage, QuantumLinkMessage, PROTOCOL_VERSION},
    pairing::PairingRequest,
    quantum_link::{ARIDCache, QuantumLink, QuantumLinkIdentity},
    status::Heartbeat,
};
use prime_bridge_protocol::{ApprovalGate, TestRequest, TestResponse};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_BYTES: usize = 65536;

struct Session {
    identity: QuantumLinkIdentity,
    peer: Option<XIDDocument>,
    replay: ARIDCache,
    gate: ApprovalGate,
}

impl Session {
    fn new() -> Self {
        Self {
            identity: QuantumLinkIdentity::generate(),
            peer: None,
            replay: ARIDCache::new(),
            gate: ApprovalGate::default(),
        }
    }

    fn seal(&self, message: QuantumLinkMessage) -> Result<String> {
        let peer = self
            .peer
            .as_ref()
            .ok_or("Load the Prime public identity first")?;
        let event = EnvoyMessage {
            message,
            timestamp: chrono::Utc::now().timestamp().try_into()?,
            protocol_version: Some(PROTOCOL_VERSION),
        };
        Ok(hex::encode(
            event
                .seal(
                    (
                        self.identity
                            .private_keys
                            .as_ref()
                            .ok_or("Missing identity")?,
                        &self.identity.xid_document,
                    ),
                    peer,
                )
                .to_cbor_data(),
        ))
    }

    fn command(&mut self, input: Value) -> Result<Value> {
        let now = chrono::Utc::now().timestamp() as u64;
        match input["op"].as_str().ok_or("Missing operation")? {
            "init" => {
                if let Some(encoded) = input["private"].as_str() {
                    let keys = PrivateKeys::try_from(CBOR::try_from_data(decode(encoded)?)?)?;
                    let xid = XIDDocument::try_from(CBOR::try_from_data(decode(field(
                        &input, "xid",
                    )?)?)?)?;
                    self.identity = QuantumLinkIdentity {
                        xid_document: xid,
                        private_keys: Some(keys),
                    };
                }
                Ok(
                    json!({"private":hex::encode(CBOR::from(self.identity.private_keys.clone().ok_or("Missing identity")?).to_cbor_data()),
                    "xid":hex::encode(CBOR::from(self.identity.xid_document.clone()).to_cbor_data())}),
                )
            }
            "peer" => {
                self.gate.disconnect();
                self.peer = Some(XIDDocument::try_from(CBOR::try_from_data(decode(
                    field(&input, "xid")?,
                )?)?)?);
                self.replay.clear();
                Ok(json!({"event":"peer_loaded"}))
            }
            "pair" => Ok(
                json!({"outbound":self.seal(QuantumLinkMessage::PairingRequest(PairingRequest {
                xid_document: CBOR::from(self.identity.xid_document.clone()).to_cbor_data(),
                device_name: "Prime Bridge experiment".into() }))?}),
            ),
            "request" => {
                let id = decode(field(&input, "request_id")?)?;
                let request = TestRequest {
                    request_id: id.clone(),
                    expires_at: now + 45,
                };
                self.gate.receive(request.clone(), now)?;
                let outbound =
                    self.seal(QuantumLinkMessage::BridgeTestRequest(BridgeTestRequest {
                        request_id: id,
                        expires_at: request.expires_at,
                    }))?;
                Ok(
                    json!({"outbound":outbound,"expires_at":request.expires_at,"event":"awaiting_prime"}),
                )
            }
            "cancel" => {
                self.gate.disconnect();
                Ok(json!({"event":"cancelled"}))
            }
            "receive" => {
                let envelope = Envelope::try_from_cbor(CBOR::try_from_data(decode(field(
                    &input, "payload",
                )?)?)?)?;
                let (message, sender) = PassportMessage::unseal_passport_message_with_replay_check(
                    &envelope,
                    self.identity
                        .private_keys
                        .as_ref()
                        .ok_or("Missing identity")?,
                    &mut self.replay,
                )?;
                if self.peer.as_ref() != Some(&sender) {
                    return Err("Authenticated sender is not the pinned Prime".into());
                }
                if message.protocol_version != Some(PROTOCOL_VERSION) {
                    return Err("Unsupported protocol version".into());
                }
                match message.message {
                    QuantumLinkMessage::BridgeTestResponse(BridgeTestResponse {
                        request_id,
                        approved,
                    }) => {
                        let result = self.gate.accept(
                            TestResponse {
                                request_id,
                                approved,
                            },
                            now,
                        )?;
                        Ok(json!({"event":if result {"approved"} else {"rejected"}}))
                    }
                    QuantumLinkMessage::Heartbeat(heartbeat) => {
                        Ok(json!({"event":"authenticated_heartbeat",
                        "outbound":self.seal(QuantumLinkMessage::Heartbeat(Heartbeat {request_id:heartbeat.request_id,
                        timestamp_ms:Some(chrono::Utc::now().timestamp_millis() as u64)}))?}))
                    }
                    QuantumLinkMessage::PairingResponse(_) => Ok(json!({"event":"paired"})),
                    _ => Ok(json!({"event":"authenticated_status"})),
                }
            }
            _ => Err("Unknown operation".into()),
        }
    }
}

fn decode(s: &str) -> Result<Vec<u8>> {
    if s.len() > MAX_BYTES * 2 {
        return Err("Message too large".into());
    }
    Ok(hex::decode(s)?)
}
fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v[name].as_str().ok_or_else(|| "Missing field".into())
}

fn main() {
    // The private identity is exchanged only over redirected anonymous pipes;
    // the tray application protects persisted bytes with Windows DPAPI.
    let mut session = Session::new();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    loop {
        let mut line = Vec::new();
        let count = match std::io::Read::take(&mut stdin, (MAX_BYTES * 2 + 4096) as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(n) => n,
            Err(_) => break,
        };
        if count == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            break;
        }
        let result = serde_json::from_slice(&line)
            .map_err(|e| e.into())
            .and_then(|v| session.command(v));
        line.fill(0);
        let response = match result {
            Ok(value) => json!({"ok":true,"result":value}),
            Err(error) => json!({"ok":false,"error":error.to_string()}),
        };
        if writeln!(stdout, "{response}")
            .and_then(|_| stdout.flush())
            .is_err()
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use foundation_api::status::DeviceStatus;

    #[test]
    fn real_gstp_roundtrip_rejects_wrong_sender_replay_and_tampering() {
        let mut host = Session::new();
        let prime = QuantumLinkIdentity::generate();
        host.peer = Some(prime.xid_document.clone());
        let id = "07".repeat(16);
        let sent = host
            .command(json!({"op":"request","request_id":id}))
            .unwrap();
        let envelope = Envelope::try_from_cbor(
            CBOR::try_from_data(decode(sent["outbound"].as_str().unwrap()).unwrap()).unwrap(),
        )
        .unwrap();
        let (request, sender) = EnvoyMessage::unseal_envoy_message_with_replay_check(
            &envelope,
            prime.private_keys.as_ref().unwrap(),
            &mut ARIDCache::new(),
        )
        .unwrap();
        assert_eq!(sender, host.identity.xid_document);
        let QuantumLinkMessage::BridgeTestRequest(request) = request.message else {
            panic!("wrong wire type")
        };
        let mut device_gate = ApprovalGate::default();
        device_gate
            .receive(
                TestRequest {
                    request_id: request.request_id,
                    expires_at: request.expires_at,
                },
                chrono::Utc::now().timestamp() as u64,
            )
            .unwrap();
        let decision = device_gate
            .decide(chrono::Utc::now().timestamp() as u64, true)
            .unwrap();
        let response = PassportMessage {
            message: QuantumLinkMessage::BridgeTestResponse(BridgeTestResponse {
                request_id: decision.request_id,
                approved: decision.approved,
            }),
            status: DeviceStatus {
                version: "1.4.0-experiment".into(),
                battery_level: 75,
            },
            protocol_version: Some(PROTOCOL_VERSION),
        };
        let attacker = QuantumLinkIdentity::generate();
        let wrong = response
            .clone()
            .seal(
                (
                    attacker.private_keys.as_ref().unwrap(),
                    &attacker.xid_document,
                ),
                &host.identity.xid_document,
            )
            .to_cbor_data();
        assert!(host
            .command(json!({"op":"receive","payload":hex::encode(wrong)}))
            .is_err());
        let bytes = response
            .seal(
                (prime.private_keys.as_ref().unwrap(), &prime.xid_document),
                &host.identity.xid_document,
            )
            .to_cbor_data();
        let mut corrupt = bytes.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        assert!(host
            .command(json!({"op":"receive","payload":hex::encode(corrupt)}))
            .is_err());
        assert_eq!(
            host.command(json!({"op":"receive","payload":hex::encode(&bytes)}))
                .unwrap()["event"],
            "approved"
        );
        assert!(host
            .command(json!({"op":"receive","payload":hex::encode(&bytes)}))
            .is_err());
    }

    #[test]
    fn protected_storage_payload_restores_the_same_public_identity() {
        let mut original = Session::new();
        let exported = original.command(json!({"op":"init"})).unwrap();
        let mut restored = Session::new();
        let result = restored
            .command(json!({"op":"init","private":exported["private"],"xid":exported["xid"]}))
            .unwrap();
        assert_eq!(result["xid"], exported["xid"]);
    }
}
