//! Desktop window over the local web interface.
//!
//! The window shows the same pages as `tandemsec web`: it starts the loopback
//! server on a free port and points a webview at the start link. The page gets
//! nothing beyond what the browser version gets: no Tauri commands are
//! registered, navigation is held to the local server and new windows are
//! refused.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpListener;
use std::path::PathBuf;

use tandem_project::Workspace;
use tandemsec::web::{WebServer, new_token};
use tauri::http::{Response, StatusCode, header};
use tauri::webview::NewWindowResponse;
use tauri::{Url, WebviewUrl, WebviewWindowBuilder};

/// Scheme of the page shown when the server could not start.
const ERROR_SCHEME: &str = "tandemsec-error";

fn main() {
    let started = start();
    let page = match &started {
        Ok(_) => String::new(),
        Err(e) => error_page(&e.to_string()),
    };
    let app = tauri::Builder::default()
        .register_uri_scheme_protocol(ERROR_SCHEME, move |_ctx, _req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .body(page.clone().into_bytes())
                .unwrap_or_default()
        })
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| fail(&format!("cannot start the window: {e}")));

    let window = match &started {
        Ok((server, data)) => {
            let start = Url::parse(&server.url()).unwrap_or_else(|e| fail(&e.to_string()));
            let allowed = start.clone();
            WebviewWindowBuilder::new(&app, "main", WebviewUrl::External(start))
                .data_directory(tandemsec_desktop::webview_dir(data))
                .on_navigation(move |target| tandemsec_desktop::stays_inside(&allowed, target))
        }
        Err(_) => {
            let url = error_url();
            let allowed = url.clone();
            WebviewWindowBuilder::new(&app, "main", WebviewUrl::CustomProtocol(url))
                .on_navigation(move |target| tandemsec_desktop::stays_inside(&allowed, target))
        }
    };
    window
        .title("tandemsec")
        .inner_size(1280.0, 820.0)
        .min_inner_size(640.0, 480.0)
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .build()
        .unwrap_or_else(|e| fail(&format!("cannot open the window: {e}")));

    app.run(|_, _| {});
    if let Ok((server, _)) = started {
        server.shutdown();
    }
}

/// Opens the data directory and starts the server on a free loopback port.
fn start() -> tandemsec::Result<(WebServer, PathBuf)> {
    let data = tandemsec::default_data_dir()?;
    Workspace::open(&data)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let server = WebServer::start(listener, data.clone(), new_token())?;
    Ok((server, data))
}

/// Custom schemes load as `scheme://localhost/` on macOS and Linux and as
/// `http://scheme.localhost/` on Windows (see `register_uri_scheme_protocol`).
fn error_url() -> Url {
    let url = if cfg!(windows) {
        format!("http://{ERROR_SCHEME}.localhost/")
    } else {
        format!("{ERROR_SCHEME}://localhost/")
    };
    Url::parse(&url).unwrap_or_else(|e| fail(&e.to_string()))
}

fn error_page(message: &str) -> String {
    let escaped = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<!doctype html><meta charset=utf-8><title>tandemsec</title>\
         <body style=\"font:15px system-ui,sans-serif;margin:3em;max-width:46em\">\
         <h1 style=\"font-size:20px\">tandemsec could not start</h1>\
         <pre style=\"white-space:pre-wrap\">{escaped}</pre>\
         <p>Set <code>TANDEMSEC_DATA</code> to a writable folder, or move the program \
         to a folder you can write to; data is kept in <code>tandemsec-data</code> \
         next to the program.</p>"
    )
}

/// Last resort when no window can show the error.
fn fail(message: &str) -> ! {
    eprintln!("tandemsec: {message}");
    std::process::exit(1);
}
