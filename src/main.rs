use std::{
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
};

use serde::Serialize;
use tao::{
    dpi::{LogicalSize, PhysicalSize},
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::unix::WindowExtUnix,
    window::WindowBuilder,
};
use url::Url;
use wry::{
    Rect, WebView, WebViewBuilderExtUnix,
    dpi::{LogicalPosition, LogicalSize as WryLogicalSize},
};

use fourwaw_browser::{
    Browser, BrowserError, PasswordVault, TabId,
    commands::UiCommand,
    wry_engine::{NativeEvent, WryEngine},
};

const SHELL_HTML: &str = include_str!("../index.html");
const NATIVE_INIT_SCRIPT: &str = "window.__4wawNativeRuntime = true;";

#[derive(Serialize)]
struct CredentialSummary {
    origin: String,
    username: String,
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut event_loop_builder = EventLoopBuilder::<NativeEvent>::with_user_event();
    let event_loop = event_loop_builder.build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("4WAW — браузер WAW Studios")
        .with_inner_size(LogicalSize::new(1360.0, 900.0))
        .build(&event_loop)?;
    let fixed = gtk::Fixed::new();
    let vbox = window
        .default_vbox()
        .ok_or("native GTK window container is unavailable")?;
    vbox.pack_start(&fixed, true, true, 0);
    fixed.show();

    let logical_size = window.inner_size().to_logical::<f64>(window.scale_factor());
    let profile_directory = data_directory()?.join("profile");
    let download_directory = downloads_directory()?;
    fs::create_dir_all(&profile_directory)?;
    fs::create_dir_all(&download_directory)?;
    let engine = WryEngine::new(
        fixed.clone(),
        proxy.clone(),
        (logical_size.width - 55.0).max(0.0),
        (logical_size.height - 126.0).max(0.0),
        profile_directory,
        download_directory,
    );
    let mut browser = Browser::new(engine).map_err(browser_error)?;

    let ipc_proxy = proxy.clone();
    let shell =
        browser
            .engine_mut()
            .build_shell(SHELL_HTML, NATIVE_INIT_SCRIPT, move |request| {
                let message = request.body();
                let message = if message.len() <= 8192 {
                    message.clone()
                } else {
                    "{\"type\":\"invalid\"}".into()
                };
                let _ = ipc_proxy.send_event(NativeEvent::UiMessage(message));
            })?;
    shell.set_bounds(shell_bounds(&window))?;
    fixed.show();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(NativeEvent::UiMessage(message)) => {
                if let Err(error) = handle_ui_command(&message, &mut browser, &shell) {
                    notify_shell(&shell, "__4wawNativeError", &error);
                    let _ = sync_active_tab(&browser, &shell);
                }
            }
            Event::UserEvent(NativeEvent::NavigateOccurred { tab_id, url }) => {
                if browser.record_external_navigation(tab_id, &url).is_ok() {
                    if let Some(index) = tab_index(&browser, tab_id) {
                        if let Ok(url) = serde_json::to_string(&url) {
                            let _ = shell.evaluate_script(&format!(
                                "window.__4wawExternalNavigation({index},{url})"
                            ));
                        }
                    }
                }
            }
            Event::UserEvent(NativeEvent::TitleChanged { tab_id, title }) => {
                if browser.set_title(tab_id, &title).is_ok() {
                    if let (Some(index), Ok(title)) =
                        (tab_index(&browser, tab_id), serde_json::to_string(&title))
                    {
                        let _ = shell
                            .evaluate_script(&format!("window.__4wawNativeTitle({index},{title})"));
                    }
                }
            }
            Event::UserEvent(NativeEvent::PageLoad {
                tab_id,
                url,
                loading,
            }) => {
                if let (Some(index), Ok(url)) =
                    (tab_index(&browser, tab_id), serde_json::to_string(&url))
                {
                    let _ = shell.evaluate_script(&format!(
                        "window.__4wawNativeLoad({index},{loading},{url})"
                    ));
                }
            }
            Event::UserEvent(NativeEvent::NavigationBlocked {
                tab_id,
                url,
                reason,
            }) => {
                if let (Some(index), Ok(url), Ok(reason)) = (
                    tab_index(&browser, tab_id),
                    serde_json::to_string(&url),
                    serde_json::to_string(&reason.to_string()),
                ) {
                    let _ = shell.evaluate_script(&format!(
                        "window.__4wawNativeBlocked({index},{url},{reason})"
                    ));
                }
            }
            Event::UserEvent(NativeEvent::OpenUrl(url)) => {
                if let Ok(url) = serde_json::to_string(&url) {
                    let _ = shell.evaluate_script(&format!("window.__4wawOpenExternal({url})"));
                }
            }
            Event::UserEvent(NativeEvent::DownloadStarted { url, path }) => {
                if let (Ok(url), Ok(path)) = (
                    serde_json::to_string(&url),
                    serde_json::to_string(&path.display().to_string()),
                ) {
                    let _ = shell
                        .evaluate_script(&format!("window.__4wawDownloadStarted({url},{path})"));
                }
            }
            Event::UserEvent(NativeEvent::DownloadCompleted { url, path, success }) => {
                if let (Ok(url), Ok(path)) = (
                    serde_json::to_string(&url),
                    serde_json::to_string(
                        &path
                            .map(|path| path.display().to_string())
                            .unwrap_or_default(),
                    ),
                ) {
                    let _ = shell
                        .evaluate_script(&format!("window.__4wawDownload({url},{path},{success})"));
                }
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(size),
                ..
            } => {
                let logical = size.to_logical::<f64>(window.scale_factor());
                let _ = browser.engine_mut().resize(
                    (logical.width - 55.0).max(0.0),
                    (logical.height - 126.0).max(0.0),
                );
                let _ = shell.set_bounds(shell_bounds_for_size(size, window.scale_factor()));
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *control_flow = ControlFlow::Exit,
            _ => {}
        }
    })
}

fn handle_ui_command(
    message: &str,
    browser: &mut Browser<WryEngine>,
    shell: &WebView,
) -> Result<(), String> {
    let command: UiCommand = serde_json::from_str(message)
        .map_err(|error| format!("invalid browser command: {error}"))?;
    match command {
        UiCommand::Ready => {}
        UiCommand::Navigate { value } => {
            browser
                .navigate_active(&value)
                .map_err(|error| error.to_string())?;
        }
        UiCommand::Back => {
            browser.go_back().map_err(|error| error.to_string())?;
        }
        UiCommand::Forward => {
            browser.go_forward().map_err(|error| error.to_string())?;
        }
        UiCommand::Reload => {
            browser.reload_active().map_err(|error| error.to_string())?;
        }
        UiCommand::Home => {
            browser
                .go_home_active()
                .map_err(|error| error.to_string())?;
        }
        UiCommand::Bookmark => {
            let title = browser.active_tab().title.clone();
            browser
                .add_bookmark(title)
                .map_err(|error| error.to_string())?;
        }
        UiCommand::ClearHistory => browser.clear_history(),
        UiCommand::Zoom { factor } => {
            browser
                .set_zoom_active(factor)
                .map_err(|error| error.to_string())?;
        }
        UiCommand::NewTab { private_mode } => {
            if private_mode {
                browser
                    .open_private_window()
                    .map_err(|error| error.to_string())?;
            } else {
                browser.open_tab().map_err(|error| error.to_string())?;
            }
        }
        UiCommand::SelectTab { index } => {
            let id = browser
                .tabs()
                .get(index)
                .map(|tab| tab.id)
                .ok_or_else(|| format!("tab index {index} is out of range"))?;
            browser.select_tab(id).map_err(|error| error.to_string())?;
        }
        UiCommand::CloseTab { index } => {
            let id = browser
                .tabs()
                .get(index)
                .map(|tab| tab.id)
                .ok_or_else(|| format!("tab index {index} is out of range"))?;
            browser.close_tab(id).map_err(|error| error.to_string())?;
        }
        UiCommand::VaultSave {
            origin,
            username,
            password,
            master_passphrase,
        } => {
            let path = vault_path()?;
            let mut vault =
                load_vault(&path, master_passphrase.expose())?.unwrap_or_else(PasswordVault::new);
            vault
                .add(origin.expose(), username.expose(), password.expose())
                .map_err(|error| error.to_string())?;
            vault
                .save(&path, master_passphrase.expose())
                .map_err(|error| error.to_string())?;
            notify_shell(
                shell,
                "__4wawVaultSaved",
                "Пароль сохранён в зашифрованном хранилище",
            );
        }
        UiCommand::VaultList { master_passphrase } => {
            let path = vault_path()?;
            let vault =
                load_vault(&path, master_passphrase.expose())?.unwrap_or_else(PasswordVault::new);
            let credentials: Vec<_> = vault
                .credentials()
                .map(|credential| CredentialSummary {
                    origin: credential.origin.into(),
                    username: credential.username.into(),
                })
                .collect();
            let credentials =
                serde_json::to_string(&credentials).map_err(|error| error.to_string())?;
            shell
                .evaluate_script(&format!("window.__4wawVaultCredentials({credentials})"))
                .map_err(|error| error.to_string())?;
        }
        UiCommand::VaultRemove {
            origin,
            username,
            master_passphrase,
        } => {
            let path = vault_path()?;
            let mut vault = load_vault(&path, master_passphrase.expose())?
                .ok_or_else(|| "запись не найдена".to_string())?;
            if !vault
                .remove(origin.expose(), username.expose())
                .map_err(|error| error.to_string())?
            {
                return Err("запись не найдена".into());
            }
            vault
                .save(&path, master_passphrase.expose())
                .map_err(|error| error.to_string())?;
            notify_shell(shell, "__4wawVaultSaved", "Запись удалена");
        }
    }

    sync_active_tab(browser, shell)
}

fn sync_active_tab(browser: &Browser<WryEngine>, shell: &WebView) -> Result<(), String> {
    let active = browser.active_tab();
    let index = tab_index(browser, active.id).unwrap_or_default();
    let url = serde_json::to_string(&active.url.as_ref().map(Url::as_str))
        .map_err(|error| error.to_string())?;
    let title = serde_json::to_string(&active.title).map_err(|error| error.to_string())?;
    let script = format!(
        "window.__4wawNativeSync({index},{url},{title},{})",
        active.is_private()
    );
    shell
        .evaluate_script(&script)
        .map_err(|error| error.to_string())
}

fn tab_index(browser: &Browser<WryEngine>, id: TabId) -> Option<usize> {
    browser.tabs().iter().position(|tab| tab.id == id)
}

fn notify_shell(shell: &WebView, function: &str, message: &str) {
    if let Ok(message) = serde_json::to_string(message) {
        let _ = shell.evaluate_script(&format!("window.{function}({message})"));
    }
}

fn browser_error(error: BrowserError) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

fn data_directory() -> Result<PathBuf, Box<dyn Error>> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME directory is unavailable")?;
    Ok(home.join(".local/share/4waw"))
}

fn downloads_directory() -> Result<PathBuf, Box<dyn Error>> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME directory is unavailable")?;
    Ok(home.join("Downloads"))
}

fn vault_path() -> Result<PathBuf, String> {
    data_directory()
        .map(|directory| directory.join("password-vault.dat"))
        .map_err(|error| error.to_string())
}

fn load_vault(path: &Path, passphrase: &str) -> Result<Option<PasswordVault>, String> {
    match fs::read(path) {
        Ok(blob) => PasswordVault::decrypt(&blob, passphrase)
            .map(Some)
            .map_err(|error| error.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn shell_bounds(window: &tao::window::Window) -> Rect {
    shell_bounds_for_size(window.inner_size(), window.scale_factor())
}

fn shell_bounds_for_size(size: PhysicalSize<u32>, scale_factor: f64) -> Rect {
    let logical = size.to_logical::<f64>(scale_factor);
    Rect {
        position: LogicalPosition::new(0.0, 0.0).into(),
        size: WryLogicalSize::new(logical.width, logical.height).into(),
    }
}
