use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use humoco_wot::{
    Ed25519WotSigner, SD_JWT_ALG, SD_JWT_TYP, TrustRegister, WotError, WotPolicy, WotSigner,
    WotSyncPackage, parse_and_verify_provider_filter, parse_and_verify_sd_jwt,
};
use serde_json::json;

const FROZEN_NOW_SECS: u64 = 1_795_000_000;
const FROZEN_ISSUER_DID: &str = "did:key:z6MkvDqGT54cXesYGvABpF1UapVNwjCqRcafi4Px6Thv5T3Z";
const FROZEN_BOB_DID: &str = "did:key:z6MkwVDfCg9LbbY6xjH3EZk8YSFQZujV5Y4y1ZWeER9tDiN3";

const FROZEN_SD_JWT_V1: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6IndvdC10cnVzdGxpc3Qrc2Qtand0In0.eyJpc3MiOiJkaWQ6a2V5Ono2TWt2RHFHVDU0Y1hlc1lHdkFCcEYxVWFwVk53akNxUmNhZmk0UHg2VGh2NVQzWiIsInYiOjE3OTUwMDAwMDAsImlhdCI6MTc5NTAwMDAwMCwibWF4X2hvcHMiOjIsIl9zZCI6WyJHRTBqZ0RSeEdkNW5FV0twOFVJREdBIiwiVnB2Ti14NmVZcjFrRjY2U0pjY2xDZyIsIlhYYmdmV0RxYXdwN2t5Z1J5X2Y3a2ciLCJnMXRmODZic2lGa1RTR1hrbDdUM1BnIiwiaGJ2MklmYldaUlRKV2xTekJxR2ZYQSIsImplUkJCanFuTl9VaElSWDQ4Y3Y0cWciLCJ0eDN1SDdmNEFoVjlUd19PSDNKRHF3IiwieGxjeF83MU5rTDdfZmI2WUtVOHBSQSJdfQ.Ih5gf-2DKMjXRYYTnhDBzvNU0oseCZA3GL3g-7-2daGcaQyQSS6XUii0kB5236pgyNLykcTKowASPmguyfn6Dg~WyIwbjVoUnBMYzRldnhFanJVRWNacGhRIiwiZGlkOmtleTp6Nk1rd1ZEZkNnOUxiYlk2eGpIM0VaazhZU0ZRWnVqVjVZNHkxWldlRVI5dERpTjMiLDIsMl0~";

const FROZEN_PROVIDER_FILTER_V1: &str = r#"{"typ":"wot-provider-filter+v1","payload_b64":"eyJ0eXAiOiJ3b3QtcHJvdmlkZXItZmlsdGVyK3YxIiwiaXNzIjoiZGlkOmtleTp6Nk1rdkRxR1Q1NGNYZXNZR3ZBQnBGMVVhcFZOd2pDcVJjYWZpNFB4NlRodjVUM1oiLCJuYW1lIjoiR29sZGVuIENvbW11bml0eSBGaWx0ZXIiLCJ2IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAwMDAsInNvdXJjZV91cmwiOiJodHRwczovL3N5bmMuZXhhbXBsZS5vcmcvd290Lmpzb24iLCJkZXNjcmlwdGlvbiI6IkdvbGRlbiB0ZXN0IGZpbHRlciIsIm1lbWJlcl9jb3VudCI6MSwibGV2ZWxfZmlsdGVycyI6eyIyIjp7InNlZWQiOjk4ODEzOTAxMTUwNDQwMzcyMywic2VnbWVudF9sZW5ndGgiOjMyLCJzZWdtZW50X2xlbmd0aF9tYXNrIjozMSwic2VnbWVudF9jb3VudF9sZW5ndGgiOjY0LCJmaW5nZXJwcmludHNfYjY0IjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFiZFluRFNfbGMtQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSJ9fX0","signature_b64":"7C8UV5VsUwpapU2m2rpggGw6iQhtgZ4OfUn6l308IGmtxGGT89V7FvS2Rz7V-xO44sPhoF8oq2dqoOnmj86YCQ"}"#;

const FROZEN_SYNC_PACKAGE_V1_JSON: &str = r#"{"format_version":1,"lists":["eyJhbGciOiJFZERTQSIsInR5cCI6IndvdC10cnVzdGxpc3Qrc2Qtand0In0.eyJpc3MiOiJkaWQ6a2V5Ono2TWt2RHFHVDU0Y1hlc1lHdkFCcEYxVWFwVk53akNxUmNhZmk0UHg2VGh2NVQzWiIsInYiOjE3OTUwMDAwMDAsImlhdCI6MTc5NTAwMDAwMCwibWF4X2hvcHMiOjIsIl9zZCI6WyJHRTBqZ0RSeEdkNW5FV0twOFVJREdBIiwiVnB2Ti14NmVZcjFrRjY2U0pjY2xDZyIsIlhYYmdmV0RxYXdwN2t5Z1J5X2Y3a2ciLCJnMXRmODZic2lGa1RTR1hrbDdUM1BnIiwiaGJ2MklmYldaUlRKV2xTekJxR2ZYQSIsImplUkJCanFuTl9VaElSWDQ4Y3Y0cWciLCJ0eDN1SDdmNEFoVjlUd19PSDNKRHF3IiwieGxjeF83MU5rTDdfZmI2WUtVOHBSQSJdfQ.Ih5gf-2DKMjXRYYTnhDBzvNU0oseCZA3GL3g-7-2daGcaQyQSS6XUii0kB5236pgyNLykcTKowASPmguyfn6Dg~WyIwbjVoUnBMYzRldnhFanJVRWNacGhRIiwiZGlkOmtleTp6Nk1rd1ZEZkNnOUxiYlk2eGpIM0VaazhZU0ZRWnVqVjVZNHkxWldlRVI5dERpTjMiLDIsMl0~"]}"#;

fn sign_raw_sd_jwt(
    signer: &Ed25519WotSigner,
    header: serde_json::Value,
    payload: serde_json::Value,
) -> String {
    let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let input = format!("{hdr_b64}.{pay_b64}");
    let sig_b64 = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    format!("{input}.{sig_b64}~")
}

#[test]
fn golden_v1_wot_vectors_parse_and_verify() {
    let (iss, stored) = parse_and_verify_sd_jwt(FROZEN_SD_JWT_V1, FROZEN_NOW_SECS)
        .expect("frozen v1 SD-JWT must verify");
    assert_eq!(iss, FROZEN_ISSUER_DID);
    assert_eq!(stored.max_hops, 2);
    let rec = stored.disclosures.values().next().unwrap();
    assert_eq!(rec.target_did, FROZEN_BOB_DID);
    assert_eq!(rec.level, 2);

    let pf = parse_and_verify_provider_filter(FROZEN_PROVIDER_FILTER_V1, FROZEN_NOW_SECS)
        .expect("frozen v1 provider filter must verify");
    assert_eq!(pf.payload.iss, FROZEN_ISSUER_DID);
    assert_eq!(pf.certified_level(FROZEN_BOB_DID), Some(2));

    let pkg: WotSyncPackage = serde_json::from_str(FROZEN_SYNC_PACKAGE_V1_JSON).unwrap();
    let bob_signer = Ed25519WotSigner::new(SigningKey::from_bytes(&[9u8; 32])).unwrap();
    let mut reg = TrustRegister::new(bob_signer.did(), WotPolicy::default()).unwrap();
    reg.set_contact_trust(FROZEN_ISSUER_DID, 2, 2, FROZEN_NOW_SECS)
        .unwrap();
    let stats = reg
        .import_sync_package(&pkg, Some(FROZEN_ISSUER_DID), FROZEN_NOW_SECS)
        .expect("frozen v1 sync package must import");
    assert_eq!(stats.imported, 1);
}

#[test]
fn tolerant_v1_x_extra_fields_preserve_signed_wot_objects() {
    let signer = Ed25519WotSigner::new(SigningKey::from_bytes(&[7u8; 32])).unwrap();

    // 1. SD-JWT with extra additive v1.x payload field verifies cleanly.
    let sd_jwt_v1x = sign_raw_sd_jwt(
        &signer,
        json!({ "alg": SD_JWT_ALG, "typ": SD_JWT_TYP }),
        json!({
            "iss": signer.did(),
            "v": FROZEN_NOW_SECS,
            "iat": FROZEN_NOW_SECS,
            "max_hops": 2,
            "_sd": [],
            "v1x_region_hint": "eu-west"
        }),
    );
    let (iss, _) = parse_and_verify_sd_jwt(&sd_jwt_v1x, FROZEN_NOW_SECS)
        .expect("SD-JWT with extra v1.x payload field must be tolerated");
    assert_eq!(iss, signer.did());

    // 2. ProviderFilter with extra additive v1.x envelope & payload fields verifies cleanly.
    let pf_payload = json!({
        "typ": "wot-provider-filter+v1",
        "iss": signer.did(),
        "name": "Ext Filter",
        "v": FROZEN_NOW_SECS,
        "iat": FROZEN_NOW_SECS,
        "member_count": 0,
        "level_filters": {},
        "v1x_badge": "verified-coop"
    });
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&pf_payload).unwrap());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signer.sign(payload_b64.as_bytes()));
    let signed_pf = json!({
        "typ": "wot-provider-filter+v1",
        "payload_b64": payload_b64,
        "signature_b64": sig_b64,
        "v1x_mirror": "https://mirror.example.org"
    });
    let pf = parse_and_verify_provider_filter(&signed_pf.to_string(), FROZEN_NOW_SECS)
        .expect("ProviderFilter with extra v1.x fields must be tolerated");
    assert_eq!(pf.payload.iss, signer.did());
}

#[test]
fn reject_future_v2_and_zero_versions_in_wot() {
    let signer = Ed25519WotSigner::new(SigningKey::from_bytes(&[7u8; 32])).unwrap();

    // 1. WotSyncPackage format_version = 2 -> UnsupportedFutureFormat; format_version = 0 -> MalformedSdJwt
    let mut reg = TrustRegister::new(signer.did(), WotPolicy::default()).unwrap();
    let future_pkg = WotSyncPackage {
        format_version: 2,
        lists: vec![],
    };
    assert_eq!(
        reg.import_sync_package(&future_pkg, None, FROZEN_NOW_SECS)
            .unwrap_err(),
        WotError::UnsupportedFutureFormat {
            component: "WotSyncPackage".to_string(),
            found: 2,
            max_supported: 1,
        }
    );
    let zero_pkg = WotSyncPackage {
        format_version: 0,
        lists: vec![],
    };
    assert!(matches!(
        reg.import_sync_package(&zero_pkg, None, FROZEN_NOW_SECS)
            .unwrap_err(),
        WotError::MalformedSdJwt(_)
    ));

    // 2. Future SD-JWT typ & future alg
    let future_typ_jwt = sign_raw_sd_jwt(
        &signer,
        json!({ "alg": SD_JWT_ALG, "typ": "wot-trustlist+v2" }),
        json!({
            "iss": signer.did(),
            "v": FROZEN_NOW_SECS,
            "iat": FROZEN_NOW_SECS,
            "max_hops": 2,
            "_sd": []
        }),
    );
    assert_eq!(
        parse_and_verify_sd_jwt(&future_typ_jwt, FROZEN_NOW_SECS).unwrap_err(),
        WotError::UnsupportedFutureFormat {
            component: "WotSdJwt".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let future_alg_jwt = sign_raw_sd_jwt(
        &signer,
        json!({ "alg": "ML-DSA-44", "typ": SD_JWT_TYP }),
        json!({
            "iss": signer.did(),
            "v": FROZEN_NOW_SECS,
            "iat": FROZEN_NOW_SECS,
            "max_hops": 2,
            "_sd": []
        }),
    );
    assert_eq!(
        parse_and_verify_sd_jwt(&future_alg_jwt, FROZEN_NOW_SECS).unwrap_err(),
        WotError::UnsupportedFutureFormat {
            component: "WotSdJwtAlg".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    // 3. Future ProviderFilter typ
    let future_pf = json!({
        "typ": "wot-provider-filter+v2",
        "payload_b64": "e30",
        "signature_b64": "AAAA"
    });
    assert_eq!(
        parse_and_verify_provider_filter(&future_pf.to_string(), FROZEN_NOW_SECS).unwrap_err(),
        WotError::UnsupportedFutureFormat {
            component: "ProviderFilter".to_string(),
            found: 2,
            max_supported: 1,
        }
    );
}
