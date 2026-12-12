use crate::core::{BrowserEngine, BrowsingContextId, TabId};
use url::Url;

pub trait CefBridge {
    fn create_view(
        &mut self,
        tab_id: TabId,
        context_id: BrowsingContextId,
        start_url: Option<&Url>,
    ) -> Result<(), String>;

    fn navigate(&mut self, tab_id: TabId, url: &Url) -> Result<(), String>;
    fn go_back(&mut self, tab_id: TabId) -> Result<(), String>;
    fn go_forward(&mut self, tab_id: TabId) -> Result<(), String>;
    fn reload(&mut self, tab_id: TabId) -> Result<(), String>;
    fn close_view(&mut self, tab_id: TabId, destroy_private_context: bool) -> Result<(), String>;
}

pub struct CefAdapter<B> {
    bridge: B,
}

impl<B> CefAdapter<B> {
    pub fn new(bridge: B) -> Self {
        Self { bridge }
    }

    pub fn bridge(&self) -> &B {
        &self.bridge
    }

    pub fn bridge_mut(&mut self) -> &mut B {
        &mut self.bridge
    }

    pub fn into_bridge(self) -> B {
        self.bridge
    }
}

impl<B: CefBridge> BrowserEngine for CefAdapter<B> {
    fn create_view(
        &mut self,
        tab_id: TabId,
        context_id: BrowsingContextId,
        start_url: Option<&Url>,
    ) -> Result<(), String> {
        self.bridge.create_view(tab_id, context_id, start_url)
    }

    fn navigate(&mut self, tab_id: TabId, url: &Url) -> Result<(), String> {
        self.bridge.navigate(tab_id, url)
    }

    fn go_back(&mut self, tab_id: TabId) -> Result<(), String> {
        self.bridge.go_back(tab_id)
    }

    fn go_forward(&mut self, tab_id: TabId) -> Result<(), String> {
        self.bridge.go_forward(tab_id)
    }

    fn reload(&mut self, tab_id: TabId) -> Result<(), String> {
        self.bridge.reload(tab_id)
    }

    fn close_view(&mut self, tab_id: TabId, destroy_private_context: bool) -> Result<(), String> {
        self.bridge.close_view(tab_id, destroy_private_context)
    }
}
