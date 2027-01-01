//! Cloudflare checks in front of VTOP.
//! https://github.com/Udhay-Adithya/vitap_student_app/issues/196
//!
//! The challenge used to be read as an expired session or a server error, so
//! the app tried to sign in again and told the student to wait for a retry.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use lib_vtop::api::vtop::session_manager::SessionManager;
use lib_vtop::api::vtop::vtop_client::VtopClient;
use lib_vtop::api::vtop::vtop_config::VtopConfig;
use lib_vtop::api::vtop::vtop_errors::VtopError;

const CHALLENGE: &str = "HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\n";
const FORBIDDEN: &str = "HTTP/1.1 403 Forbidden\r\n";
const OK: &str = "HTTP/1.1 200 OK\r\n";

/// A stand-in VTOP. `answer` maps a path to a status line with headers, and a
/// body. Returns the base URL and the paths requested, in order.
fn serve(
    answer: impl Fn(&str) -> (&'static str, &'static str) + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let request = read_request(&mut stream);
            let path = request.split(' ').nth(1).unwrap_or_default().to_string();
            let (head, body) = answer(&path);
            log.lock().unwrap().push(path);
            let _ = write!(
                stream,
                "{head}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (base_url, seen)
}

/// Reads the headers and the whole body, so closing the socket afterwards does
/// not reset the connection under the client.
fn read_request(stream: &mut std::net::TcpStream) -> String {
    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&data).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let expected = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse().ok())
                .unwrap_or(0);
            if body.len() >= expected {
                return text;
            }
        }
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => data.extend_from_slice(&chunk[..n]),
            _ => return text,
        }
    }
}

fn client(base_url: String, signed_in: bool) -> VtopClient {
    let mut session = SessionManager::new();
    if signed_in {
        session.set_csrf_token("token".into());
        session.set_authenticated(true);
    }
    let config = VtopConfig {
        base_url,
        ..VtopConfig::default()
    };
    VtopClient::with_config(config, session, "00XXX0000".into(), "password".into())
}

fn response(status: u16, mitigated: Option<&str>) -> reqwest::Response {
    let mut builder = http::Response::builder().status(status);
    if let Some(value) = mitigated {
        builder = builder.header("cf-mitigated", value);
    }
    reqwest::Response::from(builder.body("").unwrap())
}

#[test]
fn a_challenge_is_not_an_expired_session() {
    let mut session = SessionManager::new();
    session.set_authenticated(true);

    assert!(matches!(
        session.check_session_expiration(&response(403, Some("challenge"))),
        Err(VtopError::VerificationRequired)
    ));
    assert!(
        session.is_authenticated(),
        "VTOP never saw the request, so the session is unaffected"
    );
}

#[test]
fn a_403_without_the_header_is_still_an_expired_session() {
    let mut session = SessionManager::new();
    session.set_authenticated(true);

    assert!(matches!(
        session.check_session_expiration(&response(403, None)),
        Err(VtopError::SessionExpired)
    ));
}

#[tokio::test]
async fn a_challenged_login_stops_at_the_first_request() {
    let (url, seen) = serve(|_| (CHALLENGE, "Just a moment..."));

    let result = client(url, false).login().await;

    assert!(matches!(result, Err(VtopError::VerificationRequired)));
    assert_eq!(*seen.lock().unwrap(), ["/vtop/open/page"]);
}

#[tokio::test]
async fn an_unchallenged_403_on_login_is_still_a_server_error() {
    let (url, _) = serve(|_| (FORBIDDEN, ""));

    let result = client(url, false).login().await;

    assert!(matches!(result, Err(VtopError::VtopServerError)));
}

/// Signing in again cannot pass the check, so a challenged data request must
/// not set off a login.
#[tokio::test]
async fn a_challenged_data_request_is_sent_once_and_never_logs_in() {
    let (url, seen) = serve(|_| (CHALLENGE, "Just a moment..."));

    let result = client(url, true).get_attendance("AP2026272").await;

    assert!(matches!(result, Err(VtopError::VerificationRequired)));
    assert_eq!(seen.lock().unwrap().len(), 1, "{:?}", seen.lock().unwrap());
}

#[tokio::test]
async fn an_expired_session_still_logs_in_again() {
    let (url, seen) = serve(|_| ("HTTP/1.1 404 Not Found\r\n", ""));

    let _ = client(url, true).get_attendance("AP2026272").await;

    assert_eq!(
        seen.lock().unwrap().last().map(String::as_str),
        Some("/vtop/open/page")
    );
}

#[tokio::test]
async fn a_challenged_otp_is_not_reported_as_a_failed_sign_in() {
    let (url, _) = serve(|_| (CHALLENGE, "Just a moment..."));
    let mut client = client(url, true);

    assert!(matches!(
        client.verify_login_otp("123456").await,
        Err(VtopError::VerificationRequired)
    ));
    assert!(matches!(
        client.resend_login_otp().await,
        Err(VtopError::VerificationRequired)
    ));
}

/// VTOP refuses a login without the widget's token, which the app would show as
/// a wrong password, and repeated refusals lock the account.
#[tokio::test]
async fn the_password_is_never_sent_to_a_form_with_turnstile() {
    let (url, seen) = serve(|path| match path {
        "/vtop/open/page" => (OK, r#"<input name="_csrf" value="token">"#),
        _ => (
            OK,
            r#"<img src="data:image/png;base64,AAAA"><div class="cf-turnstile"></div>"#,
        ),
    });

    let result = client(url, false).login().await;

    assert!(matches!(result, Err(VtopError::VerificationRequired)));
    assert_eq!(
        *seen.lock().unwrap(),
        ["/vtop/open/page", "/vtop/prelogin/setup"]
    );
}

/// Naming Turnstile in a comment is not the widget.
#[tokio::test]
async fn a_comment_about_turnstile_does_not_block_login() {
    let (url, _) = serve(|path| match path {
        "/vtop/open/page" => (OK, r#"<input name="_csrf" value="token">"#),
        _ => (OK, "<!-- cf-turnstile removed -->"),
    });

    let result = client(url, false).login().await;

    assert!(matches!(result, Err(VtopError::CaptchaRequired)));
}

/// A month that fails to load is normally skipped. Skipping challenged ones
/// would hand back a gutted calendar to overwrite the cached copy.
#[tokio::test]
async fn a_challenge_partway_through_the_calendar_fails_the_whole_fetch() {
    let (url, seen) = serve(|path| match path {
        "/vtop/processViewCalendar" => (CHALLENGE, "Just a moment..."),
        _ => (
            OK,
            r#"<a onclick="processViewCalendar('01-JUL-2026');">JUL-2026</a>
               <a onclick="processViewCalendar('01-AUG-2026');">AUG-2026</a>"#,
        ),
    });

    let result = client(url, true)
        .get_academic_calendar("AP2026272", "ALL")
        .await;

    assert!(matches!(result, Err(VtopError::VerificationRequired)));
    let months_requested = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|path| *path == "/vtop/processViewCalendar")
        .count();
    assert_eq!(months_requested, 1);
}
