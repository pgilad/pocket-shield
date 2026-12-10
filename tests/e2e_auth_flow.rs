use std::fs;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::extract::{Form, Query, State};
use axum::http::header::{AUTHORIZATION, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Redirect;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use cookie::{Cookie, SameSite};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::{Client, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use url::Url;

const ISSUER: &str = "https://id.example.com";
const GATEWAY: &str = "https://auth.example.com";
const DESTINATION: &str = "https://app.example.com/dashboard";
const CLIENT_ID: &str = "test-client";
const CLIENT_SECRET: &str = "test-client-secret";
const GATEWAY_SECRET: &str = "test-gateway-secret";
const SESSION_COOKIE: &str = "pocket_shield_session";
const TEST_CODE: &str = "test-authorization-code";

#[tokio::test]
async fn login_sets_session_and_verify_returns_identity() {
    let gateway = TestGateway::start("members", true).await;
    let login = gateway.start_login().await;

    assert!(
        login
            .cookie
            .name()
            .starts_with("__Host-pocket-shield-login-")
    );
    assert_eq!(login.cookie.secure(), Some(true));
    assert_eq!(login.cookie.http_only(), Some(true));
    assert_eq!(login.cookie.same_site(), Some(SameSite::Lax));
    assert_eq!(login.cookie.path(), Some("/"));
    assert_eq!(login.cookie.domain(), None);
    assert!(login.cookie.max_age().unwrap().is_positive());

    let callback = gateway.callback(&login.callback, Some(&login.cookie)).await;
    assert_eq!(callback.status(), StatusCode::FOUND);
    assert_eq!(location(&callback).as_str(), DESTINATION);
    let cookies = response_cookies(&callback);
    let expired = cookies
        .iter()
        .find(|cookie| cookie.name() == login.cookie.name())
        .unwrap();
    assert_eq!(expired.value(), "");
    assert!(expired.max_age().unwrap().is_zero());
    let session = cookies
        .iter()
        .find(|cookie| cookie.name() == SESSION_COOKIE)
        .unwrap();

    let verify = gateway.verify(Some(session)).await;
    assert_eq!(verify.status(), StatusCode::NO_CONTENT);
    assert_eq!(verify.headers()["remote-user"], "test-user");
    assert_eq!(verify.headers()["remote-email"], "user@example.com");
    assert_eq!(verify.headers()["remote-groups"], "members");
}

#[tokio::test]
async fn callback_requires_the_login_cookie() {
    let gateway = TestGateway::start("members", true).await;
    let login = gateway.start_login().await;

    let rejected = gateway.callback(&login.callback, None).await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert!(response_cookies(&rejected).is_empty());

    let callback = gateway.callback(&login.callback, Some(&login.cookie)).await;
    assert_eq!(callback.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn verify_denies_session_without_the_required_group() {
    let gateway = TestGateway::start("visitors", true).await;
    let login = gateway.start_login().await;
    let callback = gateway.callback(&login.callback, Some(&login.cookie)).await;
    assert_eq!(callback.status(), StatusCode::FOUND);
    let session = response_cookies(&callback)
        .into_iter()
        .find(|cookie| cookie.name() == SESSION_COOKIE)
        .unwrap();

    let verify = gateway.verify(Some(&session)).await;
    assert_eq!(verify.status(), StatusCode::FORBIDDEN);
    assert!(!verify.headers().contains_key("remote-user"));
}

#[tokio::test]
async fn callback_rejects_token_with_wrong_nonce() {
    let gateway = TestGateway::start("members", false).await;
    let login = gateway.start_login().await;
    let callback = gateway.callback(&login.callback, Some(&login.cookie)).await;

    assert_eq!(callback.status(), StatusCode::UNAUTHORIZED);
    let cookies = response_cookies(&callback);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].name(), login.cookie.name());
    assert!(cookies[0].max_age().unwrap().is_zero());
}

struct Login {
    cookie: Cookie<'static>,
    callback: Url,
}

struct TestGateway {
    client: Client,
    gateway_url: Url,
    provider_url: Url,
    provider_task: JoinHandle<()>,
    _process: Child,
    _config: tempfile::TempDir,
}

impl TestGateway {
    async fn start(groups: &'static str, valid_nonce: bool) -> Self {
        let provider = Provider::new(groups, valid_nonce);
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(Arc::new(provider));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider_url =
            Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let provider_task =
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let config = tempfile::tempdir().unwrap();
        fs::write(config.path().join("gateway-secret"), GATEWAY_SECRET).unwrap();
        fs::write(config.path().join("client-secret"), CLIENT_SECRET).unwrap();
        fs::write(
            config.path().join("config.toml"),
            format!(
                r#"
issuer = "{ISSUER}"
mode = "single"

[gateway]
public_base_url = "{GATEWAY}"
oidc_internal_base_url = "{provider_url}"
listen_addr = "127.0.0.1:0"
gateway_shared_secret_file = "gateway-secret"

[single_client]
client_id = "{CLIENT_ID}"
client_secret_file = "client-secret"

[default_policy]
allowed_groups = ["members"]
"#
            ),
        )
        .unwrap();

        let mut process = Command::new(env!("CARGO_BIN_EXE_pocket-shield"))
            .current_dir(config.path())
            .args(["--config", "config.toml"])
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut output = BufReader::new(process.stdout.take().unwrap()).lines();
        let address = timeout(Duration::from_secs(10), async {
            while let Some(line) = output.next_line().await.unwrap() {
                if let Some((_, addr)) = line.split_once(" addr=") {
                    return addr.to_owned();
                }
            }
            panic!("gateway exited before it reported its listen address");
        })
        .await
        .expect("gateway startup timed out");
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut output.into_inner(), &mut tokio::io::sink()).await;
        });
        let gateway_url = Url::parse(&format!("http://{address}")).unwrap();
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let health = client
            .get(gateway_url.join("/healthz").unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        Self {
            client,
            gateway_url,
            provider_url,
            provider_task,
            _process: process,
            _config: config,
        }
    }

    async fn start_login(&self) -> Login {
        let verify = self.verify(None).await;
        assert_eq!(verify.status(), StatusCode::FOUND);
        let login = self
            .client
            .get(local_url(&self.gateway_url, &location(&verify)))
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::FOUND);
        let mut cookies = response_cookies(&login);
        assert_eq!(cookies.len(), 1);

        let authorization_url = location(&login);
        assert_eq!(authorization_url.origin().ascii_serialization(), ISSUER);
        let authorization = self
            .client
            .get(local_url(&self.provider_url, &authorization_url))
            .send()
            .await
            .unwrap();
        assert!(authorization.status().is_redirection());
        Login {
            cookie: cookies.remove(0),
            callback: location(&authorization),
        }
    }

    async fn callback(&self, url: &Url, cookie: Option<&Cookie<'_>>) -> Response {
        let mut request = self.client.get(local_url(&self.gateway_url, url));
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie_pair(cookie));
        }
        request.send().await.unwrap()
    }

    async fn verify(&self, cookie: Option<&Cookie<'_>>) -> Response {
        let mut request = self
            .client
            .get(self.gateway_url.join("/verify").unwrap())
            .header("auth-gateway-secret", GATEWAY_SECRET)
            .header("x-forwarded-host", "app.example.com")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-uri", "/dashboard");
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie_pair(cookie));
        }
        request.send().await.unwrap()
    }
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.provider_task.abort();
    }
}

fn local_url(base: &Url, public_url: &Url) -> Url {
    let mut url = base.clone();
    url.set_path(public_url.path());
    url.set_query(public_url.query());
    url
}

fn location(response: &Response) -> Url {
    Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap()
}

fn response_cookies(response: &Response) -> Vec<Cookie<'static>> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| Cookie::parse(value.to_str().unwrap().to_owned()).unwrap())
        .collect()
}

fn cookie_pair(cookie: &Cookie<'_>) -> String {
    format!("{}={}", cookie.name(), cookie.value())
}

struct Provider {
    key: EncodingKey,
    jwks: Value,
    groups: &'static str,
    valid_nonce: bool,
    authorization: Mutex<Option<AuthorizationRequest>>,
}

impl Provider {
    fn new(groups: &'static str, valid_nonce: bool) -> Self {
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
        let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let private = EcdsaKeyPair::generate_pkcs8(algorithm, &SystemRandom::new()).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, private.as_ref()).unwrap();
        let public = pair.public_key().as_ref();
        let jwks = json!({"keys": [{
            "kid": "test-key",
            "kty": "EC",
            "alg": "ES256",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&public[33..65])
        }]});
        Self {
            key: EncodingKey::from_ec_der(private.as_ref()),
            jwks,
            groups,
            valid_nonce,
            authorization: Mutex::new(None),
        }
    }
}

async fn discovery() -> Json<Value> {
    Json(json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
        "jwks_uri": format!("{ISSUER}/jwks")
    }))
}

async fn jwks(State(provider): State<Arc<Provider>>) -> Json<Value> {
    Json(provider.jwks.clone())
}

#[derive(Deserialize)]
struct AuthorizationRequest {
    client_id: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    code_challenge: String,
    code_challenge_method: String,
}

async fn authorize(
    State(provider): State<Arc<Provider>>,
    Query(request): Query<AuthorizationRequest>,
) -> Redirect {
    assert_eq!(request.client_id, CLIENT_ID);
    assert_eq!(request.redirect_uri, format!("{GATEWAY}/callback"));
    assert_eq!(request.code_challenge_method, "S256");
    let mut callback = Url::parse(&request.redirect_uri).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("code", TEST_CODE)
        .append_pair("state", &request.state);
    *provider.authorization.lock().await = Some(request);
    Redirect::temporary(callback.as_str())
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    code_verifier: String,
}

async fn token(
    State(provider): State<Arc<Provider>>,
    headers: HeaderMap,
    Form(request): Form<TokenRequest>,
) -> Json<Value> {
    let authorization = provider.authorization.lock().await.take().unwrap();
    let basic = STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
    assert_eq!(headers[AUTHORIZATION], format!("Basic {basic}"));
    assert_eq!(request.grant_type, "authorization_code");
    assert_eq!(request.code, TEST_CODE);
    assert_eq!(request.redirect_uri, authorization.redirect_uri);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(request.code_verifier.as_bytes()));
    assert_eq!(challenge, authorization.code_challenge);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = json!({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "test-user",
        "iat": now,
        "exp": now + 120,
        "nonce": if provider.valid_nonce { &authorization.nonce } else { "wrong-nonce" },
        "email": "user@example.com",
        "groups": [provider.groups],
    });
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("test-key".to_owned());
    Json(json!({"id_token": encode(&header, &claims, &provider.key).unwrap()}))
}
