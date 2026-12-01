//! Google Drive OAuth and uploads. Desktop OAuth uses PKCE and a loopback
//! redirect; refresh credentials exist only in the OS credential store
//! (`CREDENTIAL_STORE`).
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
use tauri::{AppHandle, Runtime};

const CLIENT_ID: &str = "59686342197-5a58rrnmoafohg1dn7voj7is5ssfu3ec.apps.googleusercontent.com";
const SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
/// Where `keyring` keeps the refresh token on this OS (for messages).
#[cfg(target_os = "macos")]
const CREDENTIAL_STORE: &str = "the macOS Keychain";
#[cfg(target_os = "windows")]
const CREDENTIAL_STORE: &str = "Windows Credential Manager";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const CREDENTIAL_STORE: &str = "the Secret Service keyring (is GNOME Keyring or KWallet running?)";

/// The folder Socorin creates in the connected Drive when none is chosen.
const APP_FOLDER_NAME: &str = "Socorin";

fn client() -> reqwest::Client {
    crate::update::ensure_crypto_provider();
    reqwest::Client::new()
}

fn get_client_id<R: Runtime>(app: &AppHandle<R>) -> String {
    let custom = crate::settings::current(app).google_client_id;
    if !custom.trim().is_empty() {
        custom.trim().to_string()
    } else {
        CLIENT_ID.to_string()
    }
}

fn get_client_secret<R: Runtime>(app: &AppHandle<R>) -> Option<String> {
    let custom = crate::settings::current(app).google_client_secret;
    if !custom.trim().is_empty() {
        Some(custom.trim().to_string())
    } else {
        std::env::var("GOOGLE_CLIENT_SECRET").ok().filter(|s| !s.trim().is_empty())
    }
}

fn entry<R: Runtime>(app: &AppHandle<R>) -> Result<keyring::Entry, String> {
    let service = format!("{}.google-drive", app.config().identifier);
    keyring::Entry::new(&service, "refresh-token").map_err(|e| e.to_string())
}
fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}
fn valid_drive_link(s: &str) -> bool {
    url::Url::parse(s)
        .ok()
        .is_some_and(|u| u.scheme() == "https" && u.host_str() == Some("drive.google.com"))
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")] // Drive answers `webViewLink`.
struct FileInfo {
    id: String,
    web_view_link: Option<String>,
}

#[tauri::command]
pub fn drive_connected<R: Runtime>(app: AppHandle<R>) -> bool {
    entry(&app)
        .and_then(|e| e.get_password().map_err(|e| e.to_string()))
        .is_ok()
}
#[tauri::command]
pub async fn drive_disconnect<R: Runtime>(app: AppHandle<R>) -> Result<(), String> {
    let saved = entry(&app)?;
    let token = saved.get_password().ok();
    match saved.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {}
        Err(e) => return Err(e.to_string()),
    }
    set_app_folder(&app, "");
    if let Some(token) = token {
        // Local disconnect takes effect even when offline; revoke remotely
        // on a best-effort basis after removing the credential locally.
        let _ = client()
            .post("https://oauth2.googleapis.com/revoke")
            .form(&[("token", token)])
            .send()
            .await;
    }
    Ok(())
}

#[tauri::command]
pub async fn drive_connect<R: Runtime>(app: AppHandle<R>) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let redirect = format!("http://127.0.0.1:{port}");
    let verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let cid = get_client_id(&app);
    let secret = get_client_secret(&app);
    let state = uuid::Uuid::new_v4().to_string();
    let mut auth = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    auth.query_pairs_mut()
        .append_pair("client_id", &cid)
        .append_pair("redirect_uri", &redirect)
        .append_pair("response_type", "code")
        .append_pair("scope", SCOPE)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("code_challenge", &pkce_challenge(&verifier))
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &state);
    let auth_url = auth.to_string();
    // The browser tab stays open until the token is saved, so the page it
    // shows reports the real outcome (not just that Google redirected back).
    let callback = tokio::task::spawn_blocking(
        move || -> Result<(TcpStream, Result<String, String>), String> {
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let deadline = Instant::now() + Duration::from_secs(180);
            let mut stream: TcpStream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        return Err("Google authorization timed out".into())
                    }
                    Err(e) => return Err(e.to_string()),
                }
            };
            stream.set_nonblocking(false).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(180)))
                .map_err(|e| e.to_string())?;
            let mut b = [0u8; 8192];
            let n = stream.read(&mut b).map_err(|e| e.to_string())?;
            let line = String::from_utf8_lossy(&b[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let code = (|| {
                let target = line
                    .split_whitespace()
                    .nth(1)
                    .ok_or("Invalid OAuth callback")?;
                let cb = url::Url::parse(&format!("http://127.0.0.1:{port}{target}"))
                    .map_err(|e| e.to_string())?;
                let p: std::collections::HashMap<_, _> =
                    cb.query_pairs().into_owned().collect();
                if p.get("state") != Some(&state) {
                    return Err("Google OAuth state validation failed".to_string());
                }
                if let Some(e) = p.get("error") {
                    return Err(format!("Google authorization failed: {e}"));
                }
                p.get("code")
                    .cloned()
                    .ok_or_else(|| "Google did not return an authorization code".to_string())
            })();
            Ok((stream, code))
        },
    );
    tauri_plugin_opener::open_url(&auth_url, None::<&str>).map_err(|e| e.to_string())?;
    let (mut stream, code) = callback.await.map_err(|e| e.to_string())??;
    let outcome = match code {
        Ok(code) => save_token(&app, &cid, secret.as_deref(), &code, &verifier, &redirect).await,
        Err(e) => Err(e),
    };
    let page = callback_page(&outcome);
    let _ = stream.write_all(page.as_bytes());
    let _ = stream.flush();
    if outcome.is_ok() {
        crate::windows::show_settings(&app);
    }
    outcome
}

async fn save_token<R: Runtime>(
    app: &AppHandle<R>,
    cid: &str,
    secret: Option<&str>,
    code: &str,
    verifier: &str,
    redirect: &str,
) -> Result<(), String> {
    let mut form: Vec<(&str, &str)> = vec![
        ("client_id", cid),
        ("code", code),
        ("code_verifier", verifier),
        ("grant_type", "authorization_code"),
        ("redirect_uri", redirect),
    ];
    if let Some(sec) = secret {
        form.push(("client_secret", sec));
    }
    let res = client()
        .post("https://oauth2.googleapis.com/token")
        .form(&form)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(token_exchange_error(status.as_u16(), &body));
    }
    let response: Token = serde_json::from_str(&body)
        .map_err(|e| format!("Invalid token response: {e}"))?;
    let refresh = response.refresh_token.ok_or("Google did not provide a refresh token; disconnect Socorin in your Google Account settings and reconnect")?;
    entry(app)?
        .set_password(&refresh)
        .map_err(|e| format!("Could not save the Google sign-in to {CREDENTIAL_STORE}: {e}"))?;
    // Possibly another Google account: its own Socorin folder is made anew.
    set_app_folder(app, "");
    Ok(())
}

/// Turns a failed code exchange into a message that says how to fix it.
fn token_exchange_error(status: u16, body: &str) -> String {
    let description = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error_description")?.as_str().map(str::to_owned))
        .unwrap_or_default();
    if description.contains("client_secret is missing") {
        return "Google requires the Client Secret for this OAuth client. Add it in Settings under Custom Google OAuth Credentials, then connect again.".to_string();
    }
    format!("Token exchange failed ({status}): {body}")
}

/// The page the browser shows after Google redirects back to Socorin.
fn callback_page(outcome: &Result<(), String>) -> String {
    let (title, color, text) = match outcome {
        Ok(()) => (
            "&#10003; Google Drive Connected".to_string(),
            "#30d158",
            "You can close this tab and return to Socorin.".to_string(),
        ),
        Err(e) => (
            "Google Drive was not connected".to_string(),
            "#ff453a",
            format!(
                "{}<br><br>Close this tab and try again from Socorin Settings.",
                html_escape(e)
            ),
        ),
    };
    let html = format!("<!DOCTYPE html><html><body style=\"font-family:system-ui,-apple-system,sans-serif;text-align:center;padding:60px 20px;background:#1c1c1e;color:#f2f2f7;\"><h2 style=\"color:{color};\">{title}</h2><p>{text}</p></body></html>");
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const DRIVE_EXPIRED_MESSAGE: &str =
    "Your Google Drive connection expired — reconnect in Socorin Settings";

/// Google answers `invalid_grant` when the refresh token was revoked or has
/// expired (apps in "Testing" lose it after 7 days). No retry can fix that.
fn grant_expired(status: u16, body: &str) -> bool {
    status == 400
        && serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("error")?.as_str().map(|e| e == "invalid_grant"))
            .unwrap_or(false)
}

async fn access_token<R: Runtime>(app: &AppHandle<R>) -> Result<String, String> {
    let refresh = entry(app)?
        .get_password()
        .map_err(|_| "Connect Google Drive in Socorin Settings first".to_string())?;
    let cid = get_client_id(app);
    let secret = get_client_secret(app);
    let mut form: Vec<(&str, &str)> = vec![
        ("client_id", &cid),
        ("refresh_token", &refresh),
        ("grant_type", "refresh_token"),
    ];
    if let Some(sec) = &secret {
        form.push(("client_secret", sec.as_str()));
    }
    let res = client()
        .post("https://oauth2.googleapis.com/token")
        .form(&form)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    if !status.is_success() {
        if grant_expired(status.as_u16(), &body) {
            // The saved token can never work again; forget it so Settings
            // shows Drive as disconnected and offers to connect.
            let _ = entry(app).and_then(|e| match e.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(e.to_string()),
            });
            return Err(DRIVE_EXPIRED_MESSAGE.to_string());
        }
        return Err(format!("Google token refresh failed ({status}): {body}"));
    }
    let t: Token = serde_json::from_str(&body)
        .map_err(|e| format!("Invalid token response: {e}"))?;
    let _ = t.expires_in;
    Ok(t.access_token)
}

/// A Drive folder id, from an id or a `drive.google.com/…/folders/<id>`
/// link; "" for anything else.
pub(crate) fn folder_id_from(raw: &str) -> String {
    let text = raw.trim();
    let candidate = if text.contains("://") {
        match url::Url::parse(text) {
            Ok(u) if u.scheme() == "https" && u.host_str() == Some("drive.google.com") => {
                let segments: Vec<&str> = u.path_segments().map(|s| s.collect()).unwrap_or_default();
                segments
                    .iter()
                    .position(|s| *s == "folders")
                    .and_then(|i| segments.get(i + 1))
                    .map(|s| s.to_string())
                    .unwrap_or_default()
            }
            _ => String::new(),
        }
    } else {
        text.to_string()
    };
    let valid = (10..=128).contains(&candidate.len())
        && candidate.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        candidate
    } else {
        String::new()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Folder {
    /// The folder set in Settings.
    Chosen(String),
    /// The "Socorin" folder the app made earlier.
    App(String),
    /// Neither yet: make the "Socorin" folder first.
    Create,
}

fn pick_folder(chosen: &str, app_folder: &str) -> Folder {
    if !chosen.is_empty() {
        Folder::Chosen(chosen.to_string())
    } else if !app_folder.is_empty() {
        Folder::App(app_folder.to_string())
    } else {
        Folder::Create
    }
}

fn upload_metadata(name: &str, folder: &str) -> String {
    serde_json::json!({ "name": name, "parents": [folder] }).to_string()
}

/// Remember (or, with "", forget) the app's own folder.
fn set_app_folder<R: Runtime>(app: &AppHandle<R>, id: &str) {
    let mut s = crate::settings::current(app);
    if s.google_drive_app_folder != id {
        s.google_drive_app_folder = id.to_string();
        if let Err(e) = crate::settings::store(app, s) {
            eprintln!("[drive] {e}");
        }
    }
}

async fn create_app_folder<R: Runtime>(
    app: &AppHandle<R>,
    client: &reqwest::Client,
    token: &str,
) -> Result<String, String> {
    let res = client
        .post("https://www.googleapis.com/drive/v3/files?fields=id")
        .bearer_auth(token)
        .json(&serde_json::json!({
            "name": APP_FOLDER_NAME,
            "mimeType": "application/vnd.google-apps.folder"
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Could not create the Socorin folder in Google Drive (HTTP {status}): {body}"));
    }
    let folder: FileInfo =
        serde_json::from_str(&body).map_err(|e| format!("Invalid Google Drive response: {e}"))?;
    set_app_folder(app, &folder.id);
    Ok(folder.id)
}

/// Upload into `folder`. `None` when Drive answers 404 (no such folder,
/// or not one this app may use).
async fn upload_into(
    client: &reqwest::Client,
    token: &str,
    bytes: &[u8],
    filename: &str,
    mime: &str,
    folder: &str,
) -> Result<Option<FileInfo>, String> {
    let boundary = format!("socorin_{}", uuid::Uuid::new_v4().simple());
    let mut body = Vec::with_capacity(bytes.len() + 512);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{}\r\n--{boundary}\r\nContent-Type: {mime}\r\n\r\n",
            upload_metadata(filename, folder)
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());
    let res = client
        .post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,webViewLink")
        .bearer_auth(token)
        .header("Content-Type", format!("multipart/related; boundary={boundary}"))
        .body(body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = res.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = res.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Google Drive upload failed (HTTP {status}): {text}"));
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| format!("Invalid Google Drive response: {e}"))
}

pub async fn upload<R: Runtime>(
    app: &AppHandle<R>,
    bytes: Vec<u8>,
    filename: &str,
    mime: &str,
) -> Result<String, String> {
    let token = access_token(app).await?;
    let client = client();
    let s = crate::settings::current(app);
    let file = match pick_folder(&s.google_drive_folder, &s.google_drive_app_folder) {
        Folder::Chosen(id) => upload_into(&client, &token, &bytes, filename, mime, &id)
            .await?
            .ok_or("Google Drive could not find the folder set in Settings, or Socorin may not use it. Check the folder, or clear the field to use Socorin's own folder.")?,
        Folder::App(id) => match upload_into(&client, &token, &bytes, filename, mime, &id).await? {
            Some(file) => file,
            // Socorin's folder was deleted (or belongs to another account).
            None => {
                let id = create_app_folder(app, &client, &token).await?;
                upload_into(&client, &token, &bytes, filename, mime, &id)
                    .await?
                    .ok_or("Google Drive could not find the folder Socorin just created")?
            }
        },
        Folder::Create => {
            let id = create_app_folder(app, &client, &token).await?;
            upload_into(&client, &token, &bytes, filename, mime, &id)
                .await?
                .ok_or("Google Drive could not find the folder Socorin just created")?
        }
    };
    let perm = client
        .post(format!(
            "https://www.googleapis.com/drive/v3/files/{}/permissions?fields=id",
            file.id
        ))
        .bearer_auth(&token)
        .json(&serde_json::json!({"type":"anyone","role":"reader"}))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !perm.status().is_success() {
        return Err(format!(
            "File uploaded, but Google would not enable link viewing (HTTP {})",
            perm.status()
        ));
    }
    let link = file
        .web_view_link
        .ok_or("Google Drive did not return a share link")?;
    if !valid_drive_link(&link) {
        return Err("Google Drive returned an unexpected link".into());
    }
    Ok(link)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pkce_uses_s256_base64url() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
    #[test]
    fn only_https_drive_links_are_accepted() {
        assert!(valid_drive_link("https://drive.google.com/file/d/abc/view"));
        assert!(!valid_drive_link("https://socorin.com/a"));
        assert!(!valid_drive_link("javascript:alert(1)"));
    }
    #[test]
    fn an_expired_or_revoked_grant_asks_to_reconnect() {
        let body = r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#;
        assert!(grant_expired(400, body));
        assert!(grant_expired(400, r#"{ "error" : "invalid_grant" }"#));
        // Other failures keep the saved connection and show Google's details.
        assert!(!grant_expired(400, r#"{"error":"invalid_client"}"#));
        assert!(!grant_expired(500, body));
        assert!(!grant_expired(400, "not json"));
        assert!(DRIVE_EXPIRED_MESSAGE.contains("reconnect"));
    }
    #[test]
    fn reads_the_share_link_from_googles_camel_case_response() {
        let file: FileInfo = serde_json::from_str(
            r#"{"id":"abc123","webViewLink":"https://drive.google.com/file/d/abc123/view?usp=drivesdk"}"#,
        )
        .unwrap();
        assert_eq!(file.id, "abc123");
        assert_eq!(
            file.web_view_link.as_deref(),
            Some("https://drive.google.com/file/d/abc123/view?usp=drivesdk")
        );
    }
    #[test]
    fn a_folder_link_or_id_becomes_a_folder_id() {
        let id = "1CTZOgxCOkMxwwvo-Jqb5TEh3NxTl8IJi";
        assert_eq!(folder_id_from(id), id);
        assert_eq!(folder_id_from(&format!("  {id}  ")), id);
        assert_eq!(folder_id_from(&format!("https://drive.google.com/drive/folders/{id}?usp=sharing")), id);
        assert_eq!(folder_id_from(&format!("https://drive.google.com/drive/u/0/folders/{id}")), id);
        assert_eq!(folder_id_from(""), "");
        assert_eq!(folder_id_from("../../etc"), "");
        assert_eq!(folder_id_from("short"), "");
        assert_eq!(folder_id_from(&format!("https://example.com/drive/folders/{id}")), "");
        assert_eq!(folder_id_from(&format!("http://drive.google.com/drive/folders/{id}")), "");
    }
    #[test]
    fn the_chosen_folder_wins_then_socorins_own_then_a_new_one() {
        assert_eq!(pick_folder("chosen123456", "app123456789"), Folder::Chosen("chosen123456".into()));
        assert_eq!(pick_folder("", "app123456789"), Folder::App("app123456789".into()));
        assert_eq!(pick_folder("", ""), Folder::Create);
    }
    #[test]
    fn upload_metadata_is_json_with_the_folder_as_parent() {
        let meta: serde_json::Value = serde_json::from_str(&upload_metadata("a \"b\".png", "F1")).unwrap();
        assert_eq!(meta["name"], "a \"b\".png");
        assert_eq!(meta["parents"], serde_json::json!(["F1"]));
    }
    #[test]
    fn a_missing_client_secret_says_where_to_add_it() {
        let body = r#"{"error":"invalid_request","error_description":"client_secret is missing."}"#;
        let msg = token_exchange_error(400, body);
        assert!(msg.contains("Client Secret"), "{msg}");
        assert!(msg.contains("Custom Google OAuth Credentials"), "{msg}");
        // Anything else keeps Google's own details.
        let other = token_exchange_error(400, r#"{"error":"invalid_grant"}"#);
        assert!(other.contains("Token exchange failed (400)") && other.contains("invalid_grant"), "{other}");
    }
    #[test]
    fn the_browser_page_reports_the_real_outcome() {
        let ok = callback_page(&Ok(()));
        assert!(ok.contains("Google Drive Connected"));
        let failed = callback_page(&Err("bad <script>alert(1)</script> & co".into()));
        assert!(failed.contains("Google Drive was not connected"));
        assert!(!failed.contains("Google Drive Connected"));
        assert!(failed.contains("bad &lt;script&gt;alert(1)&lt;/script&gt; &amp; co"));
        assert!(!failed.contains("<script>"));
    }
}
