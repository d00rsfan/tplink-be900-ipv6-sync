mod crypto;

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{
    pkey::Public,
    rand::rand_bytes,
    rsa::{Padding, Rsa},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::{sync::watch, time::sleep};

use crate::config::RouterConfig;
use crypto::{Encryption, public_key, rsa_encrypt};

const RULE_PATH: &str = "/admin/nat?form=fr6";
const FORM: &str = "application/x-www-form-urlencoded";
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const FORM_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

type Result<T> = std::result::Result<T, Error>;
type Rule = Map<String, Value>;

#[derive(Debug)]
enum Error {
    Permanent(&'static str),
    Retryable(&'static str),
    LoginRejected,
    Http(StatusCode),
}

impl Error {
    fn retryable(&self) -> bool {
        match self {
            Self::Permanent(_) => false,
            Self::Retryable(_) | Self::LoginRejected => true,
            Self::Http(status) => {
                status.is_server_error()
                    || status.is_redirection()
                    || matches!(
                        *status,
                        StatusCode::REQUEST_TIMEOUT
                            | StatusCode::TOO_MANY_REQUESTS
                            | StatusCode::FORBIDDEN
                            | StatusCode::NOT_FOUND
                    )
            }
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Permanent(message) | Self::Retryable(message) => formatter.write_str(message),
            Self::LoginRejected => formatter.write_str("router authentication failed"),
            Self::Http(status) => write!(formatter, "router returned HTTP {status}"),
        }
    }
}

#[derive(Deserialize)]
struct Reply {
    success: Option<bool>,
    #[serde(default)]
    data: Value,
    #[serde(default, alias = "error", alias = "errorcode", alias = "errorCode")]
    error_code: Value,
}

impl Reply {
    fn require_success(self, message: &'static str) -> Result<Value> {
        if self.success == Some(true) {
            Ok(self.data)
        } else {
            Err(match self.error_code.as_str() {
                Some("timeout") => Error::Retryable("the router session expired"),
                Some("permission denied" | "URL parsing fail") => Error::Permanent(message),
                _ => Error::Retryable(message),
            })
        }
    }

    fn require_login(self) -> Result<Value> {
        if self.success == Some(true) {
            return Ok(self.data);
        }
        Err(match self.error_code.as_str() {
            Some("user conflict" | "multiple login") => {
                Error::Retryable("router admin session is busy")
            }
            Some("timeout" | "auto upgrading" | "busy" | "system busy") => {
                Error::Retryable("router login is temporarily unavailable")
            }
            Some("exceeded max attempts") => Error::Permanent("router login attempt limit reached"),
            _ if self
                .data
                .get("attemptsAllowed")
                .and_then(Value::as_u64)
                .is_some_and(|remaining| remaining <= 1) =>
            {
                Error::Permanent("router authentication failed and the login attempt limit is near")
            }
            _ => Error::LoginRejected,
        })
    }
}

struct Session {
    client: Client,
    origin: String,
    encryption: Option<Encryption>,
    token: String,
}

impl Session {
    async fn login(config: &RouterConfig) -> Result<Self> {
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .cookie_store(true)
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|_| Error::Permanent("could not initialize the router HTTP client"))?;
        let origin = match config.ip {
            IpAddr::V4(ip) => format!("http://{ip}"),
            IpAddr::V6(ip) => format!("http://[{ip}]"),
        };
        let mut session = Self {
            client,
            origin,
            encryption: None,
            token: String::new(),
        };
        let device = session.plain_read("/device_config?form=config").await?;
        let certifications = device
            .get("certification")
            .and_then(Value::as_array)
            .ok_or(Error::Permanent(
                "router firmware did not provide its encryption profile",
            ))?;
        let has_profile = |name| {
            certifications
                .iter()
                .any(|profile| profile.as_str() == Some(name))
        };
        let singapore = has_profile("SG CLS L1 STAGE2");
        if !singapore && !has_profile("EU CE RED") && !has_profile("Brazil ANATEL") {
            return Err(Error::Permanent(
                "unsupported router firmware encryption profile",
            ));
        }

        let keys = session.plain_read("/login?form=keys").await?;
        let auth = session.plain_read("/login?form=auth").await?;
        let password_key = read_key(&keys, "password")?;
        let login_key = read_key(&auth, "key")?;
        let sequence = auth
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or(Error::Permanent(
                "router returned an invalid session sequence",
            ))?;
        let password = rsa_encrypt(&password_key, config.password.as_bytes(), Padding::PKCS1)?;
        session.encryption = Some(Encryption::new(
            sequence,
            &config.password,
            singapore,
            singapore,
        )?);
        let result = session
            .encrypted_post(
                "/login?form=login",
                &[("operation", "login"), ("password", &password)],
                Some(&login_key),
            )
            .await?
            .require_login()?;
        let token = result
            .get("stok")
            .and_then(Value::as_str)
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            .ok_or(Error::Permanent(
                "router did not return a valid session token",
            ))?;
        session.token = token.to_owned();
        Ok(session)
    }

    async fn plain_read(&self, path: &str) -> Result<Value> {
        self.post(path, encode_form(&[("operation", "read")]))
            .await?
            .require_success("router refused a login parameter request")
    }

    async fn encrypted_post(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        login_key: Option<&Rsa<Public>>,
    ) -> Result<Reply> {
        let encryption = self.encryption.as_ref().ok_or(Error::Permanent(
            "router session has no encryption parameters",
        ))?;
        let (sign, data) = encryption.seal(encode_form(fields).as_bytes(), login_key)?;
        let response = self
            .post(path, encode_form(&[("sign", &sign), ("data", &data)]))
            .await?;
        if response.success == Some(false) {
            return Ok(response);
        }
        let encoded = response.data.as_str().ok_or(Error::Retryable(
            "router did not return an encrypted response",
        ))?;
        let decoded = encryption
            .open(encoded)
            .map_err(|_| Error::Retryable("could not decrypt the router response"))?;
        serde_json::from_slice(&decoded)
            .map_err(|_| Error::Retryable("router returned an invalid encrypted response"))
    }

    async fn post(&self, path: &str, form: String) -> Result<Reply> {
        let url = format!("{}/cgi-bin/luci/;stok={}{}", self.origin, self.token, path);
        let mut response = self
            .client
            .post(url)
            .header(header::CONTENT_TYPE, FORM)
            .header(header::ACCEPT, "application/json, text/plain, */*")
            .header(header::CACHE_CONTROL, "no-cache")
            .header(header::ORIGIN, &self.origin)
            .header(
                header::REFERER,
                format!("{}/webpages/index.html", self.origin),
            )
            .body(form)
            .send()
            .await
            .map_err(|_| Error::Retryable("router HTTP request failed"))?;
        if response.status() != StatusCode::OK {
            return Err(Error::Http(response.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::Retryable("router HTTP response was interrupted"))?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(Error::Permanent("router response was larger than expected"));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| Error::Retryable("router returned invalid JSON"))
    }

    async fn load_rule(&self, name: &str) -> Result<Rule> {
        let data = self
            .encrypted_post(RULE_PATH, &[("operation", "load")], None)
            .await?
            .require_success("router refused to list IPv6 rules")?;
        let rules: Vec<Rule> = serde_json::from_value(data)
            .map_err(|_| Error::Permanent("router returned an invalid IPv6 rule list"))?;
        let mut matching = rules
            .into_iter()
            .filter(|rule| rule.get("name").and_then(Value::as_str) == Some(name));
        let rule = matching
            .next()
            .ok_or(Error::Permanent("configured IPv6 rule was not found"))?;
        if matching.next().is_some() {
            return Err(Error::Permanent(
                "more than one IPv6 rule has the configured name",
            ));
        }
        for field in ["ip", "type", "port", "protocol", "enable"] {
            if rule.get(field).and_then(Value::as_str).is_none() {
                return Err(Error::Permanent(
                    "configured IPv6 rule is missing a required field",
                ));
            }
        }
        Ok(rule)
    }

    async fn set_rule_address(&self, mut old: Rule, address: Ipv6Addr) -> Result<()> {
        let mut random = [0; 16];
        rand_bytes(&mut random).map_err(|_| Error::Permanent("secure random data unavailable"))?;
        let mut key = URL_SAFE_NO_PAD.encode(random);
        key.truncate(21);
        old.insert("key".into(), Value::String(key.clone()));
        let mut new = old.clone();
        new.insert("ip".into(), Value::String(address.to_string()));
        let old = Value::Object(old).to_string();
        let new = Value::Object(new).to_string();
        self.encrypted_post(
            RULE_PATH,
            &[
                ("operation", "update"),
                ("key", &key),
                ("new", &new),
                ("old", &old),
            ],
            None,
        )
        .await?
        .require_success("router rejected the IPv6 address update")?;
        Ok(())
    }
}

pub async fn synchronize(
    config: RouterConfig,
    mut target: watch::Receiver<Option<Ipv6Addr>>,
) -> std::result::Result<(), String> {
    while target.changed().await.is_ok() {
        let address = *target.borrow_and_update();
        let Some(address) = address else { continue };
        let mut retry_delay = Duration::from_secs(1);
        let mut login_rejected = false;
        loop {
            let result = reconcile(&config, address, &target).await;
            match result {
                Ok(Outcome::Current) => {
                    eprintln!("ipv6-watch: router rule already has the current address")
                }
                Ok(Outcome::Updated) => {
                    eprintln!("ipv6-watch: router address updated and verified")
                }
                Ok(Outcome::Superseded) => {}
                Err(error) => {
                    if !error.retryable()
                        || (login_rejected && matches!(error, Error::LoginRejected))
                    {
                        return Err(error.to_string());
                    }
                    login_rejected |= matches!(error, Error::LoginRejected);
                    eprintln!("ipv6-watch: {error}; retrying router synchronization");
                    let mut observer = target.clone();
                    tokio::select! {
                        biased;
                        _ = observer.changed() => break,
                        () = sleep(retry_delay) => {
                            retry_delay = (retry_delay * 2).min(Duration::from_secs(60));
                            continue;
                        }
                    }
                }
            }
            break;
        }
    }
    Ok(())
}

enum Outcome {
    Current,
    Updated,
    Superseded,
}

async fn reconcile(
    config: &RouterConfig,
    address: Ipv6Addr,
    target: &watch::Receiver<Option<Ipv6Addr>>,
) -> Result<Outcome> {
    let session = Session::login(config).await?;
    let result = async {
        let before = session.load_rule(&config.rule_name).await?;
        if rule_address(&before) == Some(address) {
            return Ok(Outcome::Current);
        }
        if target.has_changed().unwrap_or(true) {
            return Ok(Outcome::Superseded);
        }
        session.set_rule_address(before.clone(), address).await?;
        let after = session.load_rule(&config.rule_name).await?;
        if rule_address(&after) != Some(address) {
            return Err(Error::Retryable(
                "router did not save the requested IPv6 address",
            ));
        }
        if ["name", "type", "port", "protocol", "enable"]
            .iter()
            .any(|key| before.get(*key) != after.get(*key))
        {
            return Err(Error::Permanent(
                "IPv6 rule fields changed during the update",
            ));
        }
        Ok(Outcome::Updated)
    }
    .await;
    if session
        .encrypted_post("/admin/system?form=logout", &[], None)
        .await
        .and_then(|reply| reply.require_success("router declined logout"))
        .is_err()
    {
        eprintln!("ipv6-watch: router logout could not be confirmed");
    }
    result
}

fn read_key(data: &Value, name: &str) -> Result<Rsa<Public>> {
    let parts = serde_json::from_value(data[name].clone())
        .map_err(|_| Error::Permanent("router did not provide an RSA public key"))?;
    public_key(&parts)
}

fn rule_address(rule: &Rule) -> Option<Ipv6Addr> {
    rule.get("ip")?.as_str()?.parse().ok()
}

fn encode_form(values: &[(&str, &str)]) -> String {
    values
        .iter()
        .map(|(name, value)| {
            format!(
                "{}={}",
                utf8_percent_encode(name, FORM_VALUE),
                utf8_percent_encode(value, FORM_VALUE)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retriable_router_http_responses_include_boot_and_rate_limit_responses() {
        for status in [
            StatusCode::FOUND,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(Error::Http(status).retryable());
        }
    }

    #[test]
    fn distinguishes_session_conflict_from_the_authentication_attempt_limit() {
        let rejection = |code: &str, attempts| {
            Reply {
                success: Some(false),
                data: serde_json::json!({"attemptsAllowed": attempts}),
                error_code: Value::String(code.to_owned()),
            }
            .require_login()
            .unwrap_err()
        };

        assert!(matches!(
            rejection("multiple login", 0),
            Error::Retryable(_)
        ));
        assert!(matches!(rejection("login failed", 1), Error::Permanent(_)));
        assert!(matches!(rejection("login failed", 4), Error::LoginRejected));
    }
}
