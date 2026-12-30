//! GrandSlam (GSA) SRP-6a authentication and 2FA (trusted device + SMS).

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_crypto::gsa::{GsaSrpClient, derive_gsa_password};
use icp_vault::store::DeviceIdentity;
use plist::{Dictionary, Value as PlistValue};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use zeroize::Zeroize;

use crate::anisette::{AnisetteClient, device_meta_headers};
use crate::apple_tls::{build_apple_client, build_apple_oneshot_client};
use crate::{ClientError, Result};

pub const GSA_ENDPOINT: &str = "https://gsa.apple.com/grandslam/GsService2";
pub const XCODE_VERSION: &str = "27.0 (27A5218g)";

#[derive(Debug, Clone)]
pub struct GsaAuthResult {
    pub complete: Dictionary,
    pub spd: Dictionary,
    pub session_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PetInfo {
    pub dsid: String,
    pub pet: String,
    pub expiry_ms: Option<i64>,
}

pub struct GsaClient<'a> {
    device: &'a DeviceIdentity,
    anisette: &'a AnisetteClient,
    endpoint: String,
}

impl<'a> GsaClient<'a> {
    pub fn new(device: &'a DeviceIdentity, anisette: &'a AnisetteClient) -> Self {
        Self {
            device,
            anisette,
            endpoint: GSA_ENDPOINT.to_string(),
        }
    }

    pub fn with_endpoint(
        device: &'a DeviceIdentity,
        anisette: &'a AnisetteClient,
        endpoint: impl Into<String>,
    ) -> Self {
        Self {
            device,
            anisette,
            endpoint: endpoint.into(),
        }
    }

    fn build_cpd(&self, anisette_headers: &BTreeMap<String, String>) -> Dictionary {
        let mut cpd = Dictionary::new();
        cpd.insert("bootstrap".into(), PlistValue::Boolean(true));
        cpd.insert("icscrec".into(), PlistValue::Boolean(true));
        cpd.insert("pbe".into(), PlistValue::Boolean(false));
        cpd.insert("prkgen".into(), PlistValue::Boolean(true));
        cpd.insert("svct".into(), PlistValue::String("iCloud".into()));
        for (k, v) in device_meta_headers(self.device) {
            cpd.insert(k, PlistValue::String(v));
        }
        for (k, v) in anisette_headers {
            cpd.insert(k.clone(), PlistValue::String(v.clone()));
        }
        cpd
    }

    async fn request(
        &self,
        params: Dictionary,
        anisette_headers: &BTreeMap<String, String>,
    ) -> Result<Dictionary> {
        let client_info = self.anisette.client_info().await?;
        let user_agent = self.anisette.user_agent().await?;

        let mut merged_anisette = anisette_headers.clone();
        merged_anisette.insert("X-Mme-Client-Info".into(), client_info.clone());

        let mut req_dict = Dictionary::new();
        req_dict.insert(
            "cpd".into(),
            PlistValue::Dictionary(self.build_cpd(&merged_anisette)),
        );
        for (k, v) in params {
            req_dict.insert(k, v);
        }

        let mut hdr_dict = Dictionary::new();
        hdr_dict.insert("Version".into(), PlistValue::String("1.0.1".into()));

        let mut root = Dictionary::new();
        root.insert("Header".into(), PlistValue::Dictionary(hdr_dict));
        root.insert("Request".into(), PlistValue::Dictionary(req_dict));

        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &PlistValue::Dictionary(root))?;

        let client = build_apple_oneshot_client(15)?;
        let resp = client
            .post(&self.endpoint)
            .header("Content-Type", "text/x-xml-plist")
            .header("Accept", "*/*")
            .header("Connection", "close")
            .header("User-Agent", user_agent)
            .header("X-MMe-Client-Info", client_info)
            // Apple rejects GrandSlam requests that do not name the calling app. Values from
            // https://github.com/Sank6/iCloud-Keychain-for-Linux/issues/36 (unconfirmed by Apple).
            .header("X-Apple-Client-App-Name", "iCloud Passwords for Linux")
            .header("X-Apple-I-Client-Bundle-Id", "org.icp.linux")
            .body(body)
            .send()
            .await
            .map_err(|e| ClientError::GsaService(format!("GSA request failed: {e}")))?;

        let status = resp.status();
        let bytes = resp.bytes().await?;
        let parsed = plist::from_bytes::<PlistValue>(&bytes).map_err(|e| {
            let msg = format!("GSA returned HTTP {status} non-plist ({} bytes): {e}", bytes.len());
            if status.is_server_error() {
                ClientError::GsaService(msg)
            } else {
                ClientError::Gsa(msg)
            }
        })?;
        let response = parsed
            .as_dictionary()
            .and_then(|d| d.get("Response"))
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| ClientError::Gsa(format!("GSA HTTP {status} missing Response dict")))?;

        if !status.is_success() {
            let msg = format!("GSA failed HTTP {status}: {}", format_gsa_status(&response));
            return Err(if status.is_server_error() {
                ClientError::GsaService(msg)
            } else {
                ClientError::Gsa(msg)
            });
        }
        Ok(response)
    }

    /// Perform one GSA SRP-6a round-trip (`init` + `complete`) and decrypt `spd`.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        stage: &str,
    ) -> Result<GsaAuthResult> {
        let mut srp = GsaSrpClient::new();
        let a_pub = srp.public_a();

        // Keep anisette headers stable across init + complete.
        let anisette_headers = self.anisette.headers().await?;

        let mut init_params = Dictionary::new();
        init_params.insert("A2k".into(), PlistValue::Data(a_pub));
        init_params.insert(
            "ps".into(),
            PlistValue::Array(vec![
                PlistValue::String("s2k".into()),
                PlistValue::String("s2k_fo".into()),
            ]),
        );
        init_params.insert("u".into(), PlistValue::String(username.to_string()));
        init_params.insert("o".into(), PlistValue::String("init".into()));

        let init = self.request(init_params, &anisette_headers).await?;
        let sp = init
            .get("sp")
            .and_then(|v| v.as_string())
            .ok_or_else(|| ClientError::Gsa(format!("{stage}: init failed: {}", format_gsa_status(&init))))?;
        if sp != "s2k" && sp != "s2k_fo" {
            return Err(ClientError::Gsa(format!("unsupported SRP protocol {sp}")));
        }
        let salt = init
            .get("s")
            .and_then(|v| v.as_data())
            .ok_or_else(|| ClientError::Gsa("GSA init missing salt".into()))?;
        let iters = init
            .get("i")
            .and_then(|v| v.as_unsigned_integer())
            .ok_or_else(|| ClientError::Gsa("GSA init missing iteration count".into()))?
            as u32;
        let b_pub = init
            .get("B")
            .and_then(|v| v.as_data())
            .ok_or_else(|| ClientError::Gsa("GSA init missing B".into()))?;
        let cookie = init
            .get("c")
            .cloned()
            .ok_or_else(|| ClientError::Gsa("GSA init missing c cookie".into()))?;

        let mut derived_pw = derive_gsa_password(password, salt, iters, sp)?;
        let m1 = srp.process_challenge(username, &derived_pw, salt, b_pub)?;
        derived_pw.zeroize();

        let mut comp_params = Dictionary::new();
        comp_params.insert("c".into(), cookie);
        comp_params.insert("M1".into(), PlistValue::Data(m1.to_vec()));
        comp_params.insert("u".into(), PlistValue::String(username.to_string()));
        comp_params.insert("o".into(), PlistValue::String("complete".into()));

        let complete = self.request(comp_params, &anisette_headers).await?;
        let m2 = complete
            .get("M2")
            .and_then(|v| v.as_data())
            .ok_or_else(|| {
                ClientError::Gsa(format!(
                    "{stage}: complete failed: {}",
                    format_gsa_status(&complete)
                ))
            })?;
        srp.verify_server_m2(m2)
            .map_err(|_| ClientError::Gsa("GSA server session proof (M2) mismatch".into()))?;

        let enc_spd = complete
            .get("spd")
            .and_then(|v| v.as_data())
            .ok_or_else(|| ClientError::Gsa("GSA complete missing spd".into()))?;
        let spd_xml = srp.decrypt_spd(enc_spd)?;
        let session_key = srp.session_key().unwrap_or(&[]).to_vec();
        let spd = plist::from_bytes::<PlistValue>(&spd_xml)?
            .into_dictionary()
            .ok_or_else(|| ClientError::Gsa("decrypted spd is not a plist dictionary".into()))?;

        Ok(GsaAuthResult {
            complete,
            spd,
            session_key,
        })
    }

    /// Authenticate and return either the decrypted `spd` or `ClientError::TwoFactorRequired`.
    pub async fn authenticate_or_2fa(&self, username: &str, password: &str) -> Result<GsaAuthResult> {
        let res = self.authenticate(username, password, "sign-in").await?;
        if let Some(status) = res.complete.get("Status").and_then(|v| v.as_dictionary()) {
            let au = status.get("au").and_then(|v| v.as_string()).unwrap_or("");
            let hsc = status
                .get("hsc")
                .and_then(|v| v.as_signed_integer())
                .unwrap_or(0);
            let code_sent = hsc == 409 && au.is_empty();
            if code_sent || au == "trustedDeviceSecondaryAuth" || au == "secondaryAuth" {
                let dsid = res
                    .spd
                    .get("adsid")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string();
                let idms_token = res
                    .spd
                    .get("GsIdmsToken")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string();
                let factor = if au == "secondaryAuth" {
                    "sms"
                } else {
                    "trusted"
                };
                return Err(ClientError::TwoFactorRequired {
                    factor: factor.to_string(),
                    dsid,
                    idms_token,
                    code_already_sent: code_sent,
                });
            }
        }
        Ok(res)
    }

    pub async fn trigger_trusted_factor(&self, dsid: &str, idms_token: &str) -> Result<()> {
        let client = build_apple_client(15)?;
        let headers = self.twofa_headers(dsid, idms_token).await?;
        let _ = client
            .get("https://gsa.apple.com/auth/verify/trusteddevice")
            .headers(headers)
            .send()
            .await?;
        Ok(())
    }

    pub async fn submit_trusted_factor(&self, code: &str, dsid: &str, idms_token: &str) -> Result<()> {
        let client = build_apple_client(15)?;
        let mut headers = self.twofa_headers(dsid, idms_token).await?;
        headers.insert(
            HeaderName::from_static("security-code"),
            HeaderValue::from_str(code.trim())
                .map_err(|e| ClientError::Gsa(format!("invalid 2FA code header: {e}")))?,
        );
        let resp = client
            .get("https://gsa.apple.com/grandslam/GsService2/validate")
            .headers(headers)
            .send()
            .await?;
        check_twofa_response(resp, "trusted-device").await
    }

    pub async fn trigger_sms_factor(&self, dsid: &str, idms_token: &str, phone_id: u32) -> Result<()> {
        let client = build_apple_client(15)?;
        let headers = self.twofa_headers(dsid, idms_token).await?;
        let _ = client
            .put("https://gsa.apple.com/auth/verify/phone/")
            .headers(headers)
            .json(&serde_json::json!({
                "phoneNumber": { "id": phone_id },
                "mode": "sms",
            }))
            .send()
            .await?;
        Ok(())
    }

    pub async fn submit_sms_factor(
        &self,
        code: &str,
        dsid: &str,
        idms_token: &str,
        phone_id: u32,
    ) -> Result<()> {
        let client = build_apple_client(15)?;
        let headers = self.twofa_headers(dsid, idms_token).await?;
        let resp = client
            .post("https://gsa.apple.com/auth/verify/phone/securitycode")
            .headers(headers)
            .json(&serde_json::json!({
                "phoneNumber": { "id": phone_id },
                "mode": "sms",
                "securityCode": { "code": code.trim() },
            }))
            .send()
            .await?;
        check_twofa_response(resp, "SMS").await
    }

    async fn twofa_headers(&self, dsid: &str, idms_token: &str) -> Result<HeaderMap> {
        let identity_token = B64.encode(format!("{dsid}:{idms_token}"));
        let mut map = BTreeMap::new();
        map.insert("Content-Type".into(), "text/x-xml-plist".into());
        map.insert("User-Agent".into(), self.anisette.user_agent().await?);
        map.insert("Accept".into(), "text/x-xml-plist".into());
        map.insert("Accept-Language".into(), "en-us".into());
        map.insert("X-Apple-Identity-Token".into(), identity_token);
        map.insert("X-Apple-App-Info".into(), "com.apple.gs.xcode.auth".into());
        map.insert("X-Xcode-Version".into(), XCODE_VERSION.into());
        map.insert("X-Mme-Client-Info".into(), self.anisette.client_info().await?);
        for (k, v) in self.anisette.identity_headers(self.device).await? {
            map.insert(k, v);
        }
        to_header_map(&map)
    }
}

pub fn extract_pet(spd: &Dictionary) -> Result<PetInfo> {
    let dsid = spd
        .get("adsid")
        .or_else(|| spd.get("DsPrsId"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ClientError::Gsa("no dsid/adsid in spd".into()))?
        .to_string();

    let pet_entry = spd
        .get("t")
        .and_then(|v| v.as_dictionary())
        .and_then(|t| t.get("com.apple.gs.idms.pet"))
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| ClientError::Gsa("no com.apple.gs.idms.pet token in spd".into()))?;

    let pet = pet_entry
        .get("token")
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ClientError::Gsa("empty PET token in spd".into()))?
        .to_string();

    let expiry_ms = pet_entry
        .get("expiry")
        .and_then(|v| v.as_signed_integer());

    Ok(PetInfo {
        dsid,
        pet,
        expiry_ms,
    })
}

async fn check_twofa_response(resp: reqwest::Response, kind: &str) -> Result<()> {
    let ok = resp.status().is_success();
    let status = resp.status();
    let bytes = resp.bytes().await?;
    let body = plist::from_bytes::<PlistValue>(&bytes)
        .ok()
        .and_then(|v| v.into_dictionary());
    let ec = body
        .as_ref()
        .and_then(|d| d.get("ec"))
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(0);
    if ec != 0 || !ok {
        let em = body
            .as_ref()
            .and_then(|d| d.get("em"))
            .and_then(|v| v.as_string())
            .map(str::to_string)
            .unwrap_or_else(|| status.to_string());
        return Err(ClientError::Gsa(format!("{kind} 2FA code rejected: {em}")));
    }
    Ok(())
}

fn format_gsa_status(r: &Dictionary) -> String {
    let s = r
        .get("Status")
        .and_then(|v| v.as_dictionary())
        .unwrap_or(r);
    let ec = s
        .get("ec")
        .and_then(|v| v.as_signed_integer())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "None".into());
    let em = s
        .get("em")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    let au = s
        .get("au")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    format!("ec={ec} em={em:?} au={au:?}")
}

pub(crate) fn to_header_map(headers: &BTreeMap<String, String>) -> Result<HeaderMap> {
    let mut out = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.insert(name, val);
        }
    }
    Ok(out)
}
