// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! # Enclave Verifier
//!
//! Single-function WASM app that verifies a remote Privasys enclave over
//! RA-TLS.  All verification happens inside the enclave's egress client
//! (`enclave_os_egress::client::https_fetch`): we build an
//! `https::RaTlsPolicy` — the same WIT record that `enclave_os_egress`
//! exposes — and pass it to the single `fetch` host import. The handshake
//! succeeds iff every policy check passes.

#[allow(warnings)]
mod bindings;

use bindings::privasys::enclave_os::https;
use bindings::{ErrorCode, Guest, VerifyRequest, VerifyResult};

/// The Privasys attestation server. Every verification asks it; a caller
/// can add servers but never remove this one.
const PRIVASYS_ATTESTATION_SERVER: &str = "https://as.privasys.org/verify";

struct EnclaveVerifier;

impl Guest for EnclaveVerifier {
    fn verify(request: VerifyRequest) -> VerifyResult {
        let target = request.url.clone();

        if let Err(err) = validate_url(&target) {
            return fail(target, ErrorCode::InvalidUrl, err);
        }
        let servers = match attestation_servers(request.attestation_servers.unwrap_or_default()) {
            Ok(s) => s,
            Err(err) => return fail(target, ErrorCode::InvalidUrl, err),
        };

        let policy = https::RatlsPolicy {
            tee: match request.tee {
                Some(bindings::TeeType::Tdx) => https::TeeType::Tdx,
                Some(bindings::TeeType::Sgx) | None => https::TeeType::Sgx,
            },
            mr_enclave: request.mr_enclave,
            mr_signer: request.mr_signer,
            mr_td: request.mr_td,
            challenge_nonce: request.challenge_nonce,
            expected_oids: request
                .oid_requirements
                .unwrap_or_default()
                .into_iter()
                .map(|o| https::ExpectedOid {
                    oid: o.oid,
                    value: o.expected_value,
                })
                .collect(),
            attestation_servers: servers.clone(),
        };

        let req = https::Request {
            method: https::Method::Head,
            url: target.clone(),
            headers: Vec::new(),
            body: None,
            ratls: Some(policy),
            ca_roots_der: request.ca_roots_der,
        };

        // The host asks every listed server and fails the handshake unless
        // all of them confirm, so a successful fetch means each one did.
        // The list is never empty: an empty list would mean no server
        // check at all on runtimes that do not add their own.
        if servers.is_empty() {
            return fail(target, ErrorCode::Other, "no attestation server to ask".into());
        }
        match https::fetch(&req) {
            Ok(_) => VerifyResult {
                success: true,
                error_code: None,
                error_message: None,
                target_url: target,
                confirmed_by: servers,
            },
            Err(msg) => fail(target, classify(&msg), msg),
        }
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────

fn validate_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("url is empty".into());
    }
    if !url.starts_with("https://") {
        return Err("url must start with 'https://'".into());
    }
    Ok(())
}

/// The servers to ask: the Privasys attestation server first, then each
/// server the caller adds, once each. A caller's server must be https.
fn attestation_servers(extra: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = vec![PRIVASYS_ATTESTATION_SERVER.to_string()];
    for url in extra {
        let url = url.trim().to_string();
        if !url.starts_with("https://") {
            return Err(format!("attestation server {url:?} must start with 'https://'"));
        }
        if !out.contains(&url) {
            out.push(url);
        }
    }
    Ok(out)
}

fn fail(target_url: String, code: ErrorCode, msg: String) -> VerifyResult {
    VerifyResult {
        success: false,
        error_code: Some(code),
        error_message: Some(msg),
        target_url,
        confirmed_by: Vec::new(),
    }
}

/// Map a host error string to a structured [`ErrorCode`].  The host returns
/// free-form strings produced by `enclave-os-egress`; we match well-known
/// substrings so callers can distinguish the common failure modes.
fn classify(msg: &str) -> ErrorCode {
    let m = msg.to_ascii_lowercase();
    if m.contains("mrenclave mismatch")
        || m.contains("mrsigner mismatch")
        || m.contains("mrtd mismatch")
    {
        ErrorCode::MeasurementMismatch
    } else if m.contains("reportdata mismatch") {
        ErrorCode::ReportDataMismatch
    } else if m.contains("oid ") && (m.contains("not found") || m.contains("mismatch")) {
        ErrorCode::OidMismatch
    } else if m.contains("no sgx") || m.contains("no tdx") || m.contains("no attestation quote") {
        ErrorCode::QuoteMissingOrWrongTee
    } else if m.contains("invalid ca root") {
        ErrorCode::InvalidCaRoot
    } else if m.contains("attestation server") || m.contains("tcb_") {
        ErrorCode::AttestationServerRejected
    } else if m.contains("webpki") || m.contains("certificate") || m.contains("unknownissuer") {
        ErrorCode::TlsChainInvalid
    } else if m.contains("connect") || m.contains("network") {
        ErrorCode::ConnectionFailed
    } else {
        ErrorCode::Other
    }
}

bindings::export!(EnclaveVerifier with_types_in bindings);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privasys_server_is_always_first_and_kept() {
        assert_eq!(attestation_servers(vec![]).unwrap(), vec![PRIVASYS_ATTESTATION_SERVER]);
        let got = attestation_servers(vec![
            "https://as.example.com/verify".into(),
            PRIVASYS_ATTESTATION_SERVER.into(),
            " https://as.example.com/verify ".into(),
        ])
        .unwrap();
        assert_eq!(got, vec![PRIVASYS_ATTESTATION_SERVER, "https://as.example.com/verify"]);
    }

    #[test]
    fn a_caller_server_must_be_https() {
        assert!(attestation_servers(vec!["http://as.example.com/verify".into()]).is_err());
        assert!(attestation_servers(vec!["".into()]).is_err());
    }
}
