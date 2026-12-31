//! Opera VPN HTTPS proxy protocol codecs and authorization helpers.
//!
//! Pure data/codec layer for Opera's HTTPS CONNECT proxy service: region enum
//! and default endpoints, registration/geo/proxy-list JSON codecs (built on
//! `crate::json` with zero extra dependencies), and Basic `Proxy-Authorization`
//! request helpers.

use base64::Engine as _;

use crate::json::JsonValue;

/// Default Opera VPN REST API base URL.
pub const DEFAULT_API_BASE: &str = "https://api2.sec-tunnel.com/v4";
/// Default SNI host used for Opera VPN TLS proxy endpoints.
pub const DEFAULT_SNI: &str = "sec-tunnel.com";
/// Default HTTPS proxy port.
pub const DEFAULT_PROXY_PORT: u16 = 443;

/// Supported Opera VPN geographic regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperaRegion {
    Eu,
    As,
    Am,
}

impl OperaRegion {
    pub const ALL: [Self; 3] = [Self::Eu, Self::As, Self::Am];

    pub fn code(self) -> &'static str {
        match self {
            Self::Eu => "EU",
            Self::As => "AS",
            Self::Am => "AM",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "EU" | "EUROPE" => Ok(Self::Eu),
            "AS" | "ASIA" => Ok(Self::As),
            "AM" | "AMERICA" | "AMERICAS" | "US" => Ok(Self::Am),
            other => Err(format!("unsupported Opera region '{other}' (expected EU, AS, or AM)")),
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            Self::Eu => "eu0.sec-tunnel.com:443",
            Self::As => "as0.sec-tunnel.com:443",
            Self::Am => "am0.sec-tunnel.com:443",
        }
    }
}

/// Device registration JSON request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperaRegisterRequest {
    pub client_type: String,
    pub install_id: String,
}

impl OperaRegisterRequest {
    pub fn to_json(&self) -> String {
        JsonValue::Object(vec![
            ("client_type".into(), JsonValue::String(self.client_type.clone())),
            ("install_id".into(), JsonValue::String(self.install_id.clone())),
        ])
        .to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let v = crate::json::parse(raw)?;
        let client_type = v
            .get_any(&["client_type", "clientType"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera register request missing client_type".to_string())?
            .to_string();
        let install_id = v
            .get_any(&["install_id", "installId"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera register request missing install_id".to_string())?
            .to_string();
        Ok(Self {
            client_type,
            install_id,
        })
    }
}

/// Device registration JSON response containing proxy Basic credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperaRegisterResponse {
    pub status: String,
    pub device_id: String,
    pub device_password: String,
}

impl OperaRegisterResponse {
    pub fn to_json(&self) -> String {
        JsonValue::Object(vec![
            ("status".into(), JsonValue::String(self.status.clone())),
            ("device_id".into(), JsonValue::String(self.device_id.clone())),
            (
                "device_password".into(),
                JsonValue::String(self.device_password.clone()),
            ),
        ])
        .to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let v = crate::json::parse(raw)?;
        let status = v
            .get("status")
            .and_then(JsonValue::as_str)
            .unwrap_or("ok")
            .to_string();
        let device_id = v
            .get_any(&["device_id", "deviceId"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera register response missing device_id".to_string())?
            .to_string();
        let device_password = v
            .get_any(&["device_password", "devicePassword", "password"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera register response missing device_password".to_string())?
            .to_string();
        Ok(Self {
            status,
            device_id,
            device_password,
        })
    }
}

/// Geo lookup JSON request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperaGeoRequest {
    pub device_id: String,
    pub device_password: String,
}

impl OperaGeoRequest {
    pub fn to_json(&self) -> String {
        JsonValue::Object(vec![
            ("device_id".into(), JsonValue::String(self.device_id.clone())),
            (
                "device_password".into(),
                JsonValue::String(self.device_password.clone()),
            ),
        ])
        .to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let v = crate::json::parse(raw)?;
        let device_id = v
            .get_any(&["device_id", "deviceId"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera geo request missing device_id".to_string())?
            .to_string();
        let device_password = v
            .get_any(&["device_password", "devicePassword"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera geo request missing device_password".to_string())?
            .to_string();
        Ok(Self {
            device_id,
            device_password,
        })
    }
}

/// Geo lookup JSON response.
#[derive(Debug, Clone, PartialEq)]
pub struct OperaGeoResponse {
    pub country_code: String,
    pub region: Option<OperaRegion>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

impl OperaGeoResponse {
    pub fn to_json(&self) -> String {
        let mut fields = vec![(
            "country_code".into(),
            JsonValue::String(self.country_code.clone()),
        )];
        if let Some(region) = self.region {
            fields.push(("region".into(), JsonValue::String(region.code().into())));
        }
        if let Some(lat) = self.latitude {
            fields.push(("latitude".into(), JsonValue::Number(lat)));
        }
        if let Some(lon) = self.longitude {
            fields.push(("longitude".into(), JsonValue::Number(lon)));
        }
        JsonValue::Object(fields).to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let v = crate::json::parse(raw)?;
        let country_code = v
            .get_any(&["country_code", "countryCode", "country"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera geo response missing country_code".to_string())?
            .to_string();
        let region = v
            .get("region")
            .and_then(JsonValue::as_str)
            .and_then(|s| OperaRegion::parse(s).ok());
        let latitude = v.get_any(&["latitude", "lat"]).and_then(JsonValue::as_f64);
        let longitude = v.get_any(&["longitude", "lon", "lng"]).and_then(JsonValue::as_f64);
        Ok(Self {
            country_code,
            region,
            latitude,
            longitude,
        })
    }
}

/// Proxy discovery JSON request for a specific [`OperaRegion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperaProxyListRequest {
    pub device_id: String,
    pub device_password: String,
    pub region: OperaRegion,
}

impl OperaProxyListRequest {
    pub fn to_json(&self) -> String {
        JsonValue::Object(vec![
            ("device_id".into(), JsonValue::String(self.device_id.clone())),
            (
                "device_password".into(),
                JsonValue::String(self.device_password.clone()),
            ),
            ("region".into(), JsonValue::String(self.region.code().into())),
        ])
        .to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let v = crate::json::parse(raw)?;
        let device_id = v
            .get_any(&["device_id", "deviceId"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera list request missing device_id".to_string())?
            .to_string();
        let device_password = v
            .get_any(&["device_password", "devicePassword"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera list request missing device_password".to_string())?
            .to_string();
        let region_raw = v
            .get("region")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Opera list request missing region".to_string())?;
        let region = OperaRegion::parse(region_raw)?;
        Ok(Self {
            device_id,
            device_password,
            region,
        })
    }
}

/// One proxy node returned in an [`OperaProxyListResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperaProxyNode {
    pub host: String,
    pub port: u16,
    pub ip: Option<String>,
    pub region: OperaRegion,
    pub load: Option<u32>,
}

/// Proxy discovery JSON response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperaProxyListResponse {
    pub proxies: Vec<OperaProxyNode>,
}

impl OperaProxyListResponse {
    pub fn to_json(&self) -> String {
        let items = self
            .proxies
            .iter()
            .map(|p| {
                let mut fields = vec![
                    ("host".into(), JsonValue::String(p.host.clone())),
                    ("port".into(), JsonValue::Number(f64::from(p.port))),
                    ("region".into(), JsonValue::String(p.region.code().into())),
                ];
                if let Some(ip) = &p.ip {
                    fields.push(("ip".into(), JsonValue::String(ip.clone())));
                }
                if let Some(load) = p.load {
                    fields.push(("load".into(), JsonValue::Number(f64::from(load))));
                }
                JsonValue::Object(fields)
            })
            .collect();
        JsonValue::Object(vec![("proxies".into(), JsonValue::Array(items))]).to_json_string()
    }

    pub fn from_json(raw: &str, default_region: OperaRegion) -> Result<Self, String> {
        let v = crate::json::parse(raw)?;
        let arr = v
            .get_any(&["proxies", "data", "servers"])
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "Opera proxy list response missing 'proxies' array".to_string())?;
        let mut proxies = Vec::with_capacity(arr.len());
        for item in arr {
            let host = item
                .get_any(&["host", "hostname"])
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "Opera proxy node missing host".to_string())?
                .to_string();
            let port = item
                .get("port")
                .and_then(JsonValue::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(DEFAULT_PROXY_PORT);
            if port == 0 {
                return Err("Opera proxy node port cannot be 0".into());
            }
            let ip = item
                .get_any(&["ip", "ip_address", "ipAddress"])
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            let region = item
                .get("region")
                .and_then(JsonValue::as_str)
                .map(OperaRegion::parse)
                .transpose()?
                .unwrap_or(default_region);
            let load = item
                .get("load")
                .and_then(JsonValue::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            proxies.push(OperaProxyNode {
                host,
                port,
                ip,
                region,
                load,
            });
        }
        Ok(Self { proxies })
    }
}

/// Base64 Basic credential token for `username:password`.
pub fn basic_proxy_auth_token(username: &str, password: &str) -> String {
    let raw = format!("{username}:{password}");
    base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
}

/// Full `Proxy-Authorization` header value (`Basic <base64>`).
pub fn basic_proxy_auth_header(username: &str, password: &str) -> String {
    format!("Basic {}", basic_proxy_auth_token(username, password))
}

/// Build an HTTP/1.1 `CONNECT` tunnel request with Basic `Proxy-Authorization`.
pub fn build_connect_request(
    target_host: &str,
    target_port: u16,
    username: &str,
    password: &str,
) -> Result<String, String> {
    if target_host.is_empty() || target_port == 0 {
        return Err("invalid CONNECT target host or port".into());
    }
    if [target_host, username, password]
        .iter()
        .any(|s| s.bytes().any(|b| matches!(b, b'\r' | b'\n')))
    {
        return Err("CRLF characters are forbidden in CONNECT request".into());
    }
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let auth = basic_proxy_auth_header(username, password);
    Ok(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: {auth}\r\nProxy-Connection: keep-alive\r\n\r\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_parsing_and_defaults() {
        assert_eq!(OperaRegion::parse("eu").unwrap(), OperaRegion::Eu);
        assert_eq!(OperaRegion::parse("Asia").unwrap(), OperaRegion::As);
        assert_eq!(OperaRegion::parse("americas").unwrap(), OperaRegion::Am);
        assert_eq!(OperaRegion::parse("US").unwrap(), OperaRegion::Am);
        assert_eq!(OperaRegion::Eu.code(), "EU");
        assert!(OperaRegion::Eu.default_endpoint().ends_with(":443"));
        assert!(OperaRegion::As.default_endpoint().ends_with(":443"));
        assert!(OperaRegion::Am.default_endpoint().ends_with(":443"));
        assert!(OperaRegion::parse("mars").is_err());
    }

    #[test]
    fn register_geo_and_list_json_round_trip() {
        let reg_req = OperaRegisterRequest {
            client_type: "se0316".into(),
            install_id: "inst-123".into(),
        };
        assert_eq!(OperaRegisterRequest::from_json(&reg_req.to_json()).unwrap(), reg_req);

        let reg_resp = OperaRegisterResponse::from_json(
            r#"{"status":"ok","deviceId":"dev1","devicePassword":"pw1"}"#,
        )
        .unwrap();
        assert_eq!(reg_resp.device_id, "dev1");
        assert_eq!(reg_resp.device_password, "pw1");
        assert_eq!(
            OperaRegisterResponse::from_json(&reg_resp.to_json()).unwrap(),
            reg_resp
        );

        let geo_req = OperaGeoRequest {
            device_id: "dev1".into(),
            device_password: "pw1".into(),
        };
        assert_eq!(OperaGeoRequest::from_json(&geo_req.to_json()).unwrap(), geo_req);

        let geo_resp = OperaGeoResponse {
            country_code: "NL".into(),
            region: Some(OperaRegion::Eu),
            latitude: Some(52.37),
            longitude: Some(4.89),
        };
        assert_eq!(OperaGeoResponse::from_json(&geo_resp.to_json()).unwrap(), geo_resp);

        let list_req = OperaProxyListRequest {
            device_id: "dev1".into(),
            device_password: "pw1".into(),
            region: OperaRegion::As,
        };
        assert_eq!(
            OperaProxyListRequest::from_json(&list_req.to_json()).unwrap(),
            list_req
        );

        let list_resp = OperaProxyListResponse {
            proxies: vec![OperaProxyNode {
                host: "eu0.sec-tunnel.com".into(),
                port: 443,
                ip: Some("198.51.100.20".into()),
                region: OperaRegion::Eu,
                load: Some(17),
            }],
        };
        let parsed = OperaProxyListResponse::from_json(&list_resp.to_json(), OperaRegion::Am).unwrap();
        assert_eq!(parsed, list_resp);

        // Tolerates alternate camelCase/data wrapper.
        let alt = r#"{"data":[{"hostname":"as1.sec-tunnel.com","ipAddress":"203.0.113.9"}]}"#;
        let parsed_alt = OperaProxyListResponse::from_json(alt, OperaRegion::As).unwrap();
        assert_eq!(parsed_alt.proxies[0].port, 443);
        assert_eq!(parsed_alt.proxies[0].region, OperaRegion::As);
        assert!(OperaProxyListResponse::from_json(r#"{"proxies":[{"host":"x","port":0}]}"#, OperaRegion::Eu).is_err());
    }

    #[test]
    fn basic_proxy_auth_and_connect_request() {
        assert_eq!(basic_proxy_auth_token("user", "pass"), "dXNlcjpwYXNz");
        assert_eq!(basic_proxy_auth_header("user", "pass"), "Basic dXNlcjpwYXNz");

        let req = build_connect_request("example.com", 443, "user", "pass").unwrap();
        assert!(req.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));

        let v6 = build_connect_request("2001:db8::1", 443, "u", "p").unwrap();
        assert!(v6.starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"));

        assert!(build_connect_request("evil.com\r\nX-Injected: 1", 443, "u", "p").is_err());
        assert!(build_connect_request("example.com", 0, "u", "p").is_err());
    }
}
