use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tao::{
    dpi::{LogicalPosition, LogicalSize},
    event_loop::EventLoopProxy,
};
use url::Url;
use wry::{
    NewWindowResponse, PageLoadEvent, PermissionResponse, Rect, WebContext, WebView,
    WebViewBuilder, WebViewBuilderExtUnix,
};

use crate::core::{BrowserEngine, BrowsingContextId, TabId};
use crate::security::{BlockReason, ProtectionPolicy};

#[derive(Debug)]
pub enum NativeEvent {
    UiMessage(String),
    NavigateOccurred {
        tab_id: TabId,
        url: String,
    },
    TitleChanged {
        tab_id: TabId,
        title: String,
    },
    PageLoad {
        tab_id: TabId,
        url: String,
        loading: bool,
    },
    NavigationBlocked {
        tab_id: TabId,
        url: String,
        reason: BlockReason,
    },
    OpenUrl(String),
    DownloadStarted {
        url: String,
        path: PathBuf,
    },
    DownloadCompleted {
        url: String,
        path: Option<PathBuf>,
        success: bool,
    },
}

#[derive(Clone)]
struct PendingNavigation {
    tab_id: TabId,
    url: String,
    created: Instant,
}

pub struct WryEngine {
    fixed: gtk::Fixed,
    normal_context: WebContext,
    proxy: EventLoopProxy<NativeEvent>,
    views: HashMap<TabId, WebView>,
    pending: Arc<Mutex<Vec<PendingNavigation>>>,
    protection: Arc<ProtectionPolicy>,
    content_width: f64,
    content_height: f64,
    download_directory: PathBuf,
}

impl WryEngine {
    pub fn new(
        fixed: gtk::Fixed,
        proxy: EventLoopProxy<NativeEvent>,
        width: f64,
        height: f64,
        profile_directory: PathBuf,
        download_directory: PathBuf,
    ) -> Self {
        Self {
            fixed,
            normal_context: WebContext::new(Some(profile_directory)),
            proxy,
            views: HashMap::new(),
            pending: Arc::new(Mutex::new(Vec::new())),
            protection: Arc::new(ProtectionPolicy::new()),
            content_width: width,
            content_height: height,
            download_directory,
        }
    }

    pub fn resize(&mut self, width: f64, height: f64) -> Result<(), String> {
        self.content_width = width;
        self.content_height = height;
        let bounds = self.bounds();
        for view in self.views.values() {
            view.set_bounds(bounds).map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    fn bounds(&self) -> Rect {
        Rect {
            position: LogicalPosition::new(55.0, 101.0).into(),
            size: LogicalSize::new(self.content_width.max(0.0), self.content_height.max(0.0))
                .into(),
        }
    }

    fn view(&self, id: TabId) -> Result<&WebView, String> {
        self.views
            .get(&id)
            .ok_or_else(|| format!("browser view {} does not exist", id.get()))
    }

    fn mark_programmatic_navigation(&self, id: TabId, url: &Url) -> Result<(), String> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| "navigation queue is poisoned".to_string())?;
        pending.retain(|entry| entry.created.elapsed() < Duration::from_secs(5));
        pending.push(PendingNavigation {
            tab_id: id,
            url: url.as_str().to_string(),
            created: Instant::now(),
        });
        Ok(())
    }

    pub fn build_shell(
        &mut self,
        html: &str,
        initial_script: &str,
        ipc_handler: impl Fn(wry::http::Request<String>) + 'static,
    ) -> wry::Result<WebView> {
        WebViewBuilder::new_with_web_context(&mut self.normal_context)
            .with_bounds(Rect {
                position: LogicalPosition::new(0.0, 0.0).into(),
                size: LogicalSize::new(self.content_width + 55.0, self.content_height + 126.0)
                    .into(),
            })
            .with_transparent(true)
            .with_html(html)
            .with_initialization_script(initial_script)
            .with_ipc_handler(ipc_handler)
            .build_gtk(&self.fixed)
    }
}

impl BrowserEngine for WryEngine {
    fn create_view(
        &mut self,
        tab_id: TabId,
        context_id: BrowsingContextId,
        _start_url: Option<&Url>,
    ) -> Result<(), String> {
        if self.views.contains_key(&tab_id) {
            return Err(format!("browser view {} already exists", tab_id.get()));
        }
        let proxy = self.proxy.clone();
        let navigation_proxy = proxy.clone();
        let pending = Arc::clone(&self.pending);
        let protection = Arc::clone(&self.protection);
        let downloads = self.download_directory.clone();
        let private = context_id.get() != 0;
        let bounds = self.bounds();
        let mut builder = if private {
            WebViewBuilder::new().with_incognito(true)
        } else {
            WebViewBuilder::new_with_web_context(&mut self.normal_context)
        };
        builder = builder
            .with_bounds(bounds)
            .with_url("about:blank")
            .with_permission_handler(|_| PermissionResponse::Deny)
            .with_navigation_handler(move |url| {
                if url == "about:blank" {
                    return true;
                }
                let Ok(parsed) = Url::parse(&url) else {
                    return false;
                };
                if !matches!(parsed.scheme(), "http" | "https") {
                    return false;
                }
                if let Some(reason) = protection.check_navigation(&parsed) {
                    let _ = navigation_proxy.send_event(NativeEvent::NavigationBlocked {
                        tab_id,
                        url,
                        reason,
                    });
                    return false;
                }
                let is_programmatic = pending
                    .lock()
                    .map(|mut pending| {
                        pending.retain(|entry| entry.created.elapsed() < Duration::from_secs(5));
                        if let Some(index) = pending
                            .iter()
                            .position(|entry| entry.tab_id == tab_id && entry.url == url)
                        {
                            pending.remove(index);
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if !is_programmatic {
                    let _ =
                        navigation_proxy.send_event(NativeEvent::NavigateOccurred { tab_id, url });
                }
                true
            })
            .with_new_window_req_handler(move |url, _| {
                if let Ok(parsed) = Url::parse(&url) {
                    if matches!(parsed.scheme(), "http" | "https") {
                        let _ = proxy.send_event(NativeEvent::OpenUrl(url));
                    }
                }
                NewWindowResponse::Deny
            })
            .with_document_title_changed_handler({
                let proxy = self.proxy.clone();
                move |title| {
                    let _ = proxy.send_event(NativeEvent::TitleChanged { tab_id, title });
                }
            })
            .with_on_page_load_handler({
                let proxy = self.proxy.clone();
                move |event, url| {
                    let _ = proxy.send_event(NativeEvent::PageLoad {
                        tab_id,
                        url,
                        loading: matches!(event, PageLoadEvent::Started),
                    });
                }
            })
            .with_download_started_handler({
                let proxy = self.proxy.clone();
                move |url, path| {
                    let safe = prepare_download_path(&url, path, &downloads);
                    if safe {
                        let _ = proxy.send_event(NativeEvent::DownloadStarted {
                            url,
                            path: path.clone(),
                        });
                    }
                    safe
                }
            })
            .with_download_completed_handler({
                let proxy = self.proxy.clone();
                move |url, path, success| {
                    let _ = proxy.send_event(NativeEvent::DownloadCompleted { url, path, success });
                }
            })
            .build_gtk(&self.fixed)
            .map_err(|error| error.to_string())?;
        view.set_visible(false).map_err(|error| error.to_string())?;
        self.views.insert(tab_id, view);
        Ok(())
    }

    fn navigate(&mut self, tab_id: TabId, url: &Url) -> Result<(), String> {
        if let Some(reason) = self.protection.check_navigation(url) {
            return Err(format!("navigation blocked: {reason}"));
        }
        self.mark_programmatic_navigation(tab_id, url)?;
        let view = self.view(tab_id)?;
        if let Err(error) = view.load_url(url.as_str()) {
            if let Ok(mut pending) = self.pending.lock() {
                pending.retain(|entry| !(entry.tab_id == tab_id && entry.url == url.as_str()));
            }
            return Err(error.to_string());
        }
        view.set_visible(true).map_err(|error| error.to_string())
    }

    fn go_back(&mut self, tab_id: TabId, target: &Url) -> Result<(), String> {
        self.mark_programmatic_navigation(tab_id, target)?;
        self.view(tab_id)?
            .evaluate_script("window.history.back()")
            .map_err(|error| error.to_string())
    }

    fn go_forward(&mut self, tab_id: TabId, target: &Url) -> Result<(), String> {
        self.mark_programmatic_navigation(tab_id, target)?;
        self.view(tab_id)?
            .evaluate_script("window.history.forward()")
            .map_err(|error| error.to_string())
    }

    fn reload(&mut self, tab_id: TabId, current: &Url) -> Result<(), String> {
        self.mark_programmatic_navigation(tab_id, current)?;
        self.view(tab_id)?
            .evaluate_script("window.location.reload()")
            .map_err(|error| error.to_string())
    }

    fn set_zoom(&mut self, tab_id: TabId, scale_factor: f64) -> Result<(), String> {
        self.view(tab_id)?
            .zoom(scale_factor)
            .map_err(|error| error.to_string())
    }

    fn close_view(&mut self, tab_id: TabId, _destroy_private_context: bool) -> Result<(), String> {
        let view = self
            .views
            .remove(&tab_id)
            .ok_or_else(|| format!("browser view {} does not exist", tab_id.get()))?;
        drop(view);
        Ok(())
    }

    fn set_visible(&mut self, tab_id: TabId, visible: bool) -> Result<(), String> {
        self.view(tab_id)?
            .set_visible(visible)
            .map_err(|error| error.to_string())
    }
}

fn prepare_download_path(url: &str, path: &mut PathBuf, directory: &Path) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") || fs::create_dir_all(directory).is_err() {
        return false;
    }
    let raw_name = url
        .path_segments()
        .and_then(Iterator::last)
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .unwrap_or("download.bin");
    let mut name: String = raw_name
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
        .take(100)
        .collect();
    if name.is_empty() || name == "." || name == ".." {
        name = "download.bin".into();
    }
    let extension = Path::new(&name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("bin");
    let stem = Path::new(&name)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("download");
    let candidate = directory.join(&name);
    *path = if !candidate.exists() {
        candidate
    } else {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        directory.join(format!("{stem}-{timestamp}.{extension}"))
    };
    true
}
