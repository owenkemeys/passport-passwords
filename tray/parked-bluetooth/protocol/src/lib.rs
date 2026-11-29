#[derive(Clone, Debug, PartialEq)]
pub struct TestRequest {
    pub request_id: Vec<u8>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TestResponse {
    pub request_id: Vec<u8>,
    pub approved: bool,
}

/// Shared by the host and the Prime app. Retain consumed IDs for their entire
/// validity window, including across a BLE disconnect.
#[derive(Default)]
pub struct ApprovalGate {
    pending: Option<TestRequest>,
    seen: Vec<(Vec<u8>, u64)>,
}

impl ApprovalGate {
    pub fn receive(&mut self, request: TestRequest, now: u64) -> Result<(), &'static str> {
        self.seen.retain(|(_, expires)| *expires > now);
        if self.pending.as_ref().is_some_and(|r| r.expires_at <= now) {
            self.pending = None;
        }
        if request.request_id.len() != 16
            || request.expires_at <= now
            || request.expires_at > now.saturating_add(45)
        {
            return Err("Invalid or expired test request");
        }
        if self.pending.is_some() || self.seen.iter().any(|(id, _)| id == &request.request_id) {
            return Err("Busy or replayed test request");
        }
        if self.seen.len() >= 64 {
            return Err("Too many requests; wait for expiry");
        }
        self.seen
            .push((request.request_id.clone(), request.expires_at));
        self.pending = Some(request);
        Ok(())
    }

    pub fn pending(&self) -> Option<&TestRequest> {
        self.pending.as_ref()
    }

    pub fn decide(&mut self, now: u64, approved: bool) -> Result<TestResponse, &'static str> {
        let request = self.pending.take().ok_or("No pending request")?;
        if request.expires_at <= now {
            return Err("Request expired");
        }
        Ok(TestResponse {
            request_id: request.request_id,
            approved,
        })
    }

    pub fn accept(&mut self, response: TestResponse, now: u64) -> Result<bool, &'static str> {
        let request = self.pending.as_ref().ok_or("No pending request")?;
        if request.request_id != response.request_id {
            return Err("Wrong response ID");
        }
        self.decide(now, response.approved).map(|r| r.approved)
    }

    pub fn disconnect(&mut self) {
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_is_bound_to_one_live_request_and_disconnect_cancels_it() {
        let mut gate = ApprovalGate::default();
        let request = TestRequest {
            request_id: vec![7; 16],
            expires_at: 1045,
        };
        gate.receive(request.clone(), 1000).unwrap();
        assert!(gate.receive(request.clone(), 1001).is_err());
        assert!(gate.decide(1045, true).is_err());
        gate.receive(
            TestRequest {
                request_id: vec![8; 16],
                expires_at: 1050,
            },
            1005,
        )
        .unwrap();
        gate.disconnect();
        assert!(gate.decide(1006, true).is_err());
        assert!(gate.receive(request, 1006).is_err());
    }

    #[test]
    fn receiver_rejects_wrong_request_expiry_and_duplicate_response() {
        let mut gate = ApprovalGate::default();
        gate.receive(
            TestRequest {
                request_id: vec![7; 16],
                expires_at: 1045,
            },
            1000,
        )
        .unwrap();
        assert!(gate
            .accept(
                TestResponse {
                    request_id: vec![8; 16],
                    approved: true
                },
                1001
            )
            .is_err());
        assert!(gate
            .accept(
                TestResponse {
                    request_id: vec![7; 16],
                    approved: true
                },
                1001
            )
            .unwrap());
        assert!(gate
            .accept(
                TestResponse {
                    request_id: vec![7; 16],
                    approved: true
                },
                1002
            )
            .is_err());
        assert!(gate
            .receive(
                TestRequest {
                    request_id: vec![0; 17],
                    expires_at: 1045
                },
                1000
            )
            .is_err());
        assert!(gate
            .receive(
                TestRequest {
                    request_id: vec![0; 16],
                    expires_at: 2000
                },
                1000
            )
            .is_err());
    }
}
