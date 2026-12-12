use std::fmt;

use url::Url;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TabId(u64);

impl TabId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BrowsingContextId(u64);

impl BrowsingContextId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PrivateWindowId(u64);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TabGroupId(u64);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NavigationTarget {
    pub url: Url,
    pub is_search: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tab {
    pub id: TabId,
    pub context_id: BrowsingContextId,
    pub private_window: Option<PrivateWindowId>,
    pub group: Option<TabGroupId>,
    pub url: Option<Url>,
    pub title: String,
    trail: Vec<Url>,
    trail_position: Option<usize>,
}

impl Tab {
    pub fn is_private(&self) -> bool {
        self.private_window.is_some()
    }

    pub fn can_go_back(&self) -> bool {
        self.trail_position.is_some_and(|position| position > 0)
    }

    pub fn can_go_forward(&self) -> bool {
        self.trail_position
            .is_some_and(|position| position + 1 < self.trail.len())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bookmark {
    pub title: String,
    pub url: Url,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryEntry {
    pub title: String,
    pub url: Url,
}

#[derive(Debug, Eq, PartialEq)]
pub enum BrowserError {
    InvalidInput,
    UnsupportedScheme(String),
    UnknownTab(TabId),
    UnknownPrivateWindow(PrivateWindowId),
    PrivateBookmark,
    LastTab,
    Engine(String),
}

impl fmt::Display for BrowserError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => formatter.write_str("navigation input is empty or invalid"),
            Self::UnsupportedScheme(scheme) => {
                write!(formatter, "unsupported URL scheme: {scheme}")
            }
            Self::UnknownTab(id) => write!(formatter, "unknown tab: {}", id.get()),
            Self::UnknownPrivateWindow(_) => formatter.write_str("unknown private window"),
            Self::PrivateBookmark => formatter.write_str("private pages cannot be bookmarked"),
            Self::LastTab => formatter.write_str("the last browser tab cannot be closed"),
            Self::Engine(message) => write!(formatter, "browser engine error: {message}"),
        }
    }
}

impl std::error::Error for BrowserError {}

pub trait BrowserEngine {
    fn create_view(
        &mut self,
        tab_id: TabId,
        context_id: BrowsingContextId,
        start_url: Option<&Url>,
    ) -> Result<(), String>;

    fn navigate(&mut self, tab_id: TabId, url: &Url) -> Result<(), String>;
    fn go_back(&mut self, tab_id: TabId, target: &Url) -> Result<(), String>;
    fn go_forward(&mut self, tab_id: TabId, target: &Url) -> Result<(), String>;
    fn reload(&mut self, tab_id: TabId, current: &Url) -> Result<(), String>;
    fn set_zoom(&mut self, tab_id: TabId, scale_factor: f64) -> Result<(), String>;
    fn close_view(&mut self, tab_id: TabId, destroy_private_context: bool) -> Result<(), String>;
    fn set_visible(&mut self, tab_id: TabId, visible: bool) -> Result<(), String>;
}

pub struct Browser<E> {
    engine: E,
    tabs: Vec<Tab>,
    active_tab: TabId,
    history: Vec<HistoryEntry>,
    bookmarks: Vec<Bookmark>,
    next_tab_id: u64,
    next_private_window_id: u64,
    next_group_id: u64,
}

impl<E: BrowserEngine> Browser<E> {
    pub fn new(mut engine: E) -> Result<Self, BrowserError> {
        let initial_tab = TabId(1);
        engine
            .create_view(initial_tab, BrowsingContextId(0), None)
            .map_err(BrowserError::Engine)?;
        engine
            .set_visible(initial_tab, false)
            .map_err(BrowserError::Engine)?;
        Ok(Self {
            engine,
            tabs: vec![Tab {
                id: initial_tab,
                context_id: BrowsingContextId(0),
                private_window: None,
                group: None,
                url: None,
                title: "Новая вкладка".into(),
                trail: Vec::new(),
                trail_position: None,
            }],
            active_tab: initial_tab,
            history: Vec::new(),
            bookmarks: Vec::new(),
            next_tab_id: 2,
            next_private_window_id: 1,
            next_group_id: 1,
        })
    }

    pub fn engine(&self) -> &E {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }

    pub fn active_tab(&self) -> &Tab {
        self.tab(self.active_tab)
            .expect("active tab is maintained by Browser")
    }

    pub fn tab(&self, id: TabId) -> Option<&Tab> {
        self.tabs.iter().find(|tab| tab.id == id)
    }

    pub fn tab_for_private_window(&self, id: PrivateWindowId) -> Option<&Tab> {
        self.tabs.iter().find(|tab| tab.private_window == Some(id))
    }

    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }

    pub fn set_title(&mut self, id: TabId, title: &str) -> Result<(), BrowserError> {
        let safe_title: String = title
            .chars()
            .filter(|character| !character.is_control())
            .take(160)
            .collect();
        self.tab_mut(id)?.title = if safe_title.is_empty() {
            "Новая вкладка".into()
        } else {
            safe_title
        };
        Ok(())
    }

    pub fn bookmarks(&self) -> &[Bookmark] {
        &self.bookmarks
    }

    pub fn open_tab(&mut self) -> Result<TabId, BrowserError> {
        self.create_tab(BrowsingContextId(0), None)
    }

    pub fn go_home_active(&mut self) -> Result<(), BrowserError> {
        let tab_id = self.active_tab;
        self.engine
            .set_visible(tab_id, false)
            .map_err(BrowserError::Engine)?;
        let tab = self.tab_mut(tab_id)?;
        tab.url = None;
        tab.title = "Новая вкладка".into();
        Ok(())
    }

    pub fn open_private_window(&mut self) -> Result<(PrivateWindowId, TabId), BrowserError> {
        let id = PrivateWindowId(self.next_private_window_id);
        let context_id = BrowsingContextId(id.0);
        let tab_id = self.create_tab(context_id, Some(id))?;
        self.next_private_window_id += 1;
        Ok((id, tab_id))
    }

    pub fn open_private_tab(&mut self, window_id: PrivateWindowId) -> Result<TabId, BrowserError> {
        if !self
            .tabs
            .iter()
            .any(|tab| tab.private_window == Some(window_id))
        {
            return Err(BrowserError::UnknownPrivateWindow(window_id));
        }
        self.create_tab(BrowsingContextId(window_id.0), Some(window_id))
    }

    fn create_tab(
        &mut self,
        context_id: BrowsingContextId,
        private_window: Option<PrivateWindowId>,
    ) -> Result<TabId, BrowserError> {
        let id = TabId(self.next_tab_id);
        let previous = self.active_tab;
        let previous_visible = self.tab(previous).is_some_and(|tab| tab.url.is_some());
        if previous_visible {
            self.engine
                .set_visible(previous, false)
                .map_err(BrowserError::Engine)?;
        }
        self.engine
            .create_view(id, context_id, None)
            .map_err(|error| {
                if previous_visible {
                    let _ = self.engine.set_visible(previous, true);
                }
                BrowserError::Engine(error)
            })?;
        if let Err(error) = self.engine.set_visible(id, false) {
            let _ = self.engine.close_view(id, private_window.is_some());
            if previous_visible {
                let _ = self.engine.set_visible(previous, true);
            }
            return Err(BrowserError::Engine(error));
        }
        self.tabs.push(Tab {
            id,
            context_id,
            private_window,
            group: None,
            url: None,
            title: if private_window.is_some() {
                "Приватная вкладка".into()
            } else {
                "Новая вкладка".into()
            },
            trail: Vec::new(),
            trail_position: None,
        });
        self.active_tab = id;
        self.next_tab_id += 1;
        Ok(id)
    }

    pub fn select_tab(&mut self, id: TabId) -> Result<(), BrowserError> {
        let target = self.tab(id).ok_or(BrowserError::UnknownTab(id))?;
        if id == self.active_tab {
            return Ok(());
        }
        let target_visible = target.url.is_some();
        let previous = self.active_tab;
        let previous_visible = self.tab(previous).is_some_and(|tab| tab.url.is_some());
        if previous_visible {
            self.engine
                .set_visible(previous, false)
                .map_err(BrowserError::Engine)?;
        }
        if target_visible {
            if let Err(error) = self.engine.set_visible(id, true) {
                if previous_visible {
                    let _ = self.engine.set_visible(previous, true);
                }
                return Err(BrowserError::Engine(error));
            }
        }
        self.active_tab = id;
        Ok(())
    }

    pub fn close_tab(&mut self, id: TabId) -> Result<(), BrowserError> {
        if self.tabs.len() == 1 {
            return Err(BrowserError::LastTab);
        }
        let index = self
            .tabs
            .iter()
            .position(|tab| tab.id == id)
            .ok_or(BrowserError::UnknownTab(id))?;
        let tab = &self.tabs[index];
        let destroy_private_context = tab.private_window.is_some()
            && self
                .tabs
                .iter()
                .filter(|candidate| candidate.context_id == tab.context_id)
                .count()
                == 1;
        self.engine
            .close_view(id, destroy_private_context)
            .map_err(BrowserError::Engine)?;
        self.tabs.remove(index);
        if self.active_tab == id {
            self.active_tab = self.tabs[index.min(self.tabs.len() - 1)].id;
            if self.active_tab().url.is_some() {
                self.engine
                    .set_visible(self.active_tab, true)
                    .map_err(BrowserError::Engine)?;
            }
        }
        Ok(())
    }

    pub fn create_group(&mut self) -> TabGroupId {
        let group = TabGroupId(self.next_group_id);
        self.next_group_id += 1;
        group
    }

    pub fn set_tab_group(
        &mut self,
        id: TabId,
        group: Option<TabGroupId>,
    ) -> Result<(), BrowserError> {
        let tab = self.tab_mut(id)?;
        tab.group = group;
        Ok(())
    }

    pub fn navigate_active(&mut self, input: &str) -> Result<NavigationTarget, BrowserError> {
        let target = resolve_input(input)?;
        let tab_id = self.active_tab;
        self.engine
            .navigate(tab_id, &target.url)
            .map_err(BrowserError::Engine)?;

        let tab = self.tab_mut(tab_id)?;
        if let Some(position) = tab.trail_position {
            tab.trail.truncate(position + 1);
        }
        tab.trail.push(target.url.clone());
        tab.trail_position = Some(tab.trail.len() - 1);
        tab.title = title_from_url(&target.url);
        tab.url = Some(target.url.clone());
        if !tab.is_private() {
            self.history.push(HistoryEntry {
                title: title_from_url(&target.url),
                url: target.url.clone(),
            });
        }
        Ok(target)
    }

    pub fn record_external_navigation(
        &mut self,
        tab_id: TabId,
        input: &str,
    ) -> Result<(), BrowserError> {
        let target = resolve_input(input)?;
        if target.is_search {
            return Err(BrowserError::InvalidInput);
        }
        let tab = self.tab_mut(tab_id)?;
        if let Some(position) = tab.trail_position {
            tab.trail.truncate(position + 1);
        }
        tab.trail.push(target.url.clone());
        tab.trail_position = Some(tab.trail.len() - 1);
        tab.title = title_from_url(&target.url);
        tab.url = Some(target.url.clone());
        if !tab.is_private() {
            self.history.push(HistoryEntry {
                title: title_from_url(&target.url),
                url: target.url,
            });
        }
        Ok(())
    }

    pub fn go_back(&mut self) -> Result<bool, BrowserError> {
        let tab = self.active_tab();
        if !tab.can_go_back() {
            return Ok(false);
        }
        let tab_id = tab.id;
        let next_position = tab.trail_position.expect("checked above") - 1;
        let target = tab.trail[next_position].clone();
        self.engine
            .go_back(tab_id, &target)
            .map_err(BrowserError::Engine)?;
        let tab = self.tab_mut(tab_id)?;
        tab.trail_position = Some(next_position);
        tab.url = tab.trail.get(next_position).cloned();
        tab.title = tab.url.as_ref().map(title_from_url).unwrap_or_default();
        Ok(true)
    }

    pub fn go_forward(&mut self) -> Result<bool, BrowserError> {
        let tab = self.active_tab();
        if !tab.can_go_forward() {
            return Ok(false);
        }
        let tab_id = tab.id;
        let next_position = tab.trail_position.expect("checked above") + 1;
        let target = tab.trail[next_position].clone();
        self.engine
            .go_forward(tab_id, &target)
            .map_err(BrowserError::Engine)?;
        let tab = self.tab_mut(tab_id)?;
        tab.trail_position = Some(next_position);
        tab.url = tab.trail.get(next_position).cloned();
        tab.title = tab.url.as_ref().map(title_from_url).unwrap_or_default();
        Ok(true)
    }

    pub fn reload_active(&mut self) -> Result<(), BrowserError> {
        if let Some(url) = self.active_tab().url.clone() {
            self.engine
                .reload(self.active_tab, &url)
                .map_err(BrowserError::Engine)?;
        }
        Ok(())
    }

    pub fn set_zoom_active(&mut self, scale_factor: f64) -> Result<(), BrowserError> {
        if !(0.5..=2.0).contains(&scale_factor) {
            return Err(BrowserError::InvalidInput);
        }
        self.engine
            .set_zoom(self.active_tab, scale_factor)
            .map_err(BrowserError::Engine)
    }

    pub fn add_bookmark(&mut self, title: impl Into<String>) -> Result<(), BrowserError> {
        let tab = self.active_tab();
        if tab.is_private() {
            return Err(BrowserError::PrivateBookmark);
        }
        let url = tab.url.clone().ok_or(BrowserError::InvalidInput)?;
        if self.bookmarks.iter().any(|bookmark| bookmark.url == url) {
            return Ok(());
        }
        self.bookmarks.push(Bookmark {
            title: title.into(),
            url,
        });
        Ok(())
    }

    fn tab_mut(&mut self, id: TabId) -> Result<&mut Tab, BrowserError> {
        self.tabs
            .iter_mut()
            .find(|tab| tab.id == id)
            .ok_or(BrowserError::UnknownTab(id))
    }
}

pub fn resolve_input(input: &str) -> Result<NavigationTarget, BrowserError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(BrowserError::InvalidInput);
    }

    if let Some((scheme, _)) = input.split_once("://") {
        let url = Url::parse(input).map_err(|_| BrowserError::InvalidInput)?;
        return ensure_supported_scheme(scheme, url);
    }

    if !input.chars().any(char::is_whitespace) {
        let candidate = Url::parse(&format!("https://{input}"));
        if let Ok(url) = candidate {
            if url
                .host_str()
                .is_some_and(|host| host.contains('.') || host == "localhost")
                && url.username().is_empty()
                && url.password().is_none()
            {
                return Ok(NavigationTarget {
                    url,
                    is_search: false,
                });
            }
        }
    }

    if let Some((scheme, _)) = input.split_once(':') {
        if !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        {
            return Err(BrowserError::UnsupportedScheme(scheme.to_ascii_lowercase()));
        }
    }

    let mut search =
        Url::parse("https://duckduckgo.com/").map_err(|_| BrowserError::InvalidInput)?;
    search.query_pairs_mut().append_pair("q", input);
    Ok(NavigationTarget {
        url: search,
        is_search: true,
    })
}

fn ensure_supported_scheme(scheme: &str, url: Url) -> Result<NavigationTarget, BrowserError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(BrowserError::UnsupportedScheme(scheme.to_ascii_lowercase()));
    }
    if url.host_str().is_none() {
        return Err(BrowserError::InvalidInput);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BrowserError::InvalidInput);
    }
    Ok(NavigationTarget {
        url,
        is_search: false,
    })
}

fn title_from_url(url: &Url) -> String {
    url.host_str()
        .unwrap_or(url.as_str())
        .trim_start_matches("www.")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingEngine {
        created: Vec<(TabId, BrowsingContextId)>,
        navigated: Vec<(TabId, Url)>,
        back: Vec<TabId>,
        forward: Vec<TabId>,
        reloaded: Vec<TabId>,
        closed: Vec<(TabId, bool)>,
        visibility: Vec<(TabId, bool)>,
        fail_navigation: bool,
    }

    impl BrowserEngine for RecordingEngine {
        fn create_view(
            &mut self,
            tab_id: TabId,
            context_id: BrowsingContextId,
            _start_url: Option<&Url>,
        ) -> Result<(), String> {
            self.created.push((tab_id, context_id));
            Ok(())
        }

        fn navigate(&mut self, tab_id: TabId, url: &Url) -> Result<(), String> {
            if self.fail_navigation {
                return Err("test navigation failure".into());
            }
            self.navigated.push((tab_id, url.clone()));
            Ok(())
        }

        fn go_back(&mut self, tab_id: TabId, _target: &Url) -> Result<(), String> {
            self.back.push(tab_id);
            Ok(())
        }

        fn go_forward(&mut self, tab_id: TabId, _target: &Url) -> Result<(), String> {
            self.forward.push(tab_id);
            Ok(())
        }

        fn reload(&mut self, tab_id: TabId, _current: &Url) -> Result<(), String> {
            self.reloaded.push(tab_id);
            Ok(())
        }

        fn set_zoom(&mut self, _tab_id: TabId, _scale_factor: f64) -> Result<(), String> {
            Ok(())
        }

        fn close_view(
            &mut self,
            tab_id: TabId,
            destroy_private_context: bool,
        ) -> Result<(), String> {
            self.closed.push((tab_id, destroy_private_context));
            Ok(())
        }

        fn set_visible(&mut self, tab_id: TabId, visible: bool) -> Result<(), String> {
            self.visibility.push((tab_id, visible));
            Ok(())
        }
    }

    fn browser() -> Browser<RecordingEngine> {
        Browser::new(RecordingEngine::default()).unwrap()
    }

    #[test]
    fn private_context_is_destroyed_only_after_its_last_tab_closes() {
        let mut browser = browser();
        let (window, first) = browser.open_private_window().unwrap();
        let second = browser.open_private_tab(window).unwrap();
        browser.close_tab(first).unwrap();
        assert_eq!(browser.engine().closed, vec![(first, false)]);
        browser.close_tab(second).unwrap();
        assert_eq!(
            browser.engine().closed,
            vec![(first, false), (second, true)]
        );
    }

    #[test]
    fn hostnames_with_ports_are_not_mistaken_for_schemes() {
        let target = resolve_input("localhost:8443/path").unwrap();
        assert!(!target.is_search);
        assert_eq!(target.url.host_str(), Some("localhost"));
        assert_eq!(target.url.port(), Some(8443));
        assert_eq!(
            resolve_input("https://trusted.example@attacker.example"),
            Err(BrowserError::InvalidInput)
        );
    }

    #[test]
    fn last_tab_cannot_be_closed() {
        let mut browser = browser();
        let id = browser.active_tab().id;
        assert_eq!(browser.close_tab(id), Err(BrowserError::LastTab));
        assert!(browser.tab(id).is_some());
        assert!(browser.engine().closed.is_empty());
    }

    #[test]
    fn closing_a_private_tab_does_not_destroy_the_normal_context() {
        let mut browser = browser();
        let (window, private_tab) = browser.open_private_window().unwrap();
        let normal_tab = browser.open_tab().unwrap();
        browser.close_tab(private_tab).unwrap();
        assert_eq!(browser.engine().closed, vec![(private_tab, true)]);
        assert!(browser.tab(normal_tab).is_some());
        assert!(browser.tab_for_private_window(window).is_none());
    }

    #[test]
    fn private_windows_get_separate_engine_contexts_and_do_not_write_history() {
        let mut browser = browser();
        browser.navigate_active("https://normal.example").unwrap();
        let (private_one, private_tab) = browser.open_private_window().unwrap();
        assert_eq!(browser.tab(private_tab).unwrap().title, "Приватная вкладка");
        browser
            .navigate_active("https://private-one.example")
            .unwrap();
        let second_private_tab = browser.open_private_tab(private_one).unwrap();
        let (private_two, _) = browser.open_private_window().unwrap();

        let first = browser.tab(private_tab).unwrap();
        let second = browser.tab(second_private_tab).unwrap();
        let other_window = browser.tab_for_private_window(private_two).unwrap();

        assert_eq!(first.context_id, second.context_id);
        assert_ne!(first.context_id, other_window.context_id);
        assert_eq!(browser.history().len(), 1);
        assert!(first.is_private());
    }

    #[test]
    fn clearing_history_removes_recorded_visits() {
        let mut browser = browser();
        browser.navigate_active("https://example.test").unwrap();
        assert_eq!(browser.history().len(), 1);

        browser.clear_history();

        assert!(browser.history().is_empty());
    }

    #[test]
    fn tab_navigation_and_history_are_independent() {
        let mut browser = browser();
        let first = browser.active_tab().id;
        browser.navigate_active("alpha.example").unwrap();
        browser.navigate_active("https://beta.example").unwrap();
        assert!(browser.go_back().unwrap());
        assert_eq!(
            browser.active_tab().url.as_ref().unwrap().host_str(),
            Some("alpha.example")
        );
        assert!(browser.go_forward().unwrap());
        assert_eq!(
            browser.active_tab().url.as_ref().unwrap().host_str(),
            Some("beta.example")
        );

        let second = browser.open_tab().unwrap();
        browser.navigate_active("https://other.example").unwrap();
        browser.select_tab(first).unwrap();
        assert_eq!(
            browser.active_tab().url.as_ref().unwrap().host_str(),
            Some("beta.example")
        );
        assert_eq!(
            browser
                .tab(second)
                .unwrap()
                .url
                .as_ref()
                .unwrap()
                .host_str(),
            Some("other.example")
        );

        let engine = browser.engine();
        assert_eq!(engine.back, vec![first]);
        assert_eq!(engine.forward, vec![first]);
    }

    #[test]
    fn unsupported_schemes_are_rejected_and_queries_use_search() {
        assert_eq!(
            resolve_input("javascript:alert(1)"),
            Err(BrowserError::UnsupportedScheme("javascript".into()))
        );
        let target = resolve_input("privacy browser").unwrap();
        assert!(target.is_search);
        assert_eq!(
            target.url.query_pairs().next().unwrap(),
            ("q".into(), "privacy browser".into())
        );
    }

    #[test]
    fn engine_navigation_errors_leave_tab_and_history_unchanged() {
        let engine = RecordingEngine {
            fail_navigation: true,
            ..RecordingEngine::default()
        };
        let mut browser = Browser::new(engine).unwrap();
        let tab_id = browser.active_tab().id;

        assert_eq!(
            browser.navigate_active("https://example.com"),
            Err(BrowserError::Engine("test navigation failure".into()))
        );
        assert_eq!(browser.tab(tab_id).unwrap().url, None);
        assert!(browser.history().is_empty());
        assert!(browser.engine().navigated.is_empty());
    }

    #[test]
    fn private_pages_cannot_be_bookmarked() {
        let mut browser = browser();
        let _ = browser.open_private_window().unwrap();
        browser.navigate_active("https://private.example").unwrap();
        assert_eq!(
            browser.add_bookmark("private"),
            Err(BrowserError::PrivateBookmark)
        );
        assert!(browser.bookmarks().is_empty());
    }

    #[test]
    fn engine_receives_per_tab_view_and_navigation_commands() {
        let mut browser = browser();
        let initial = browser.active_tab().id;
        let second = browser.open_tab().unwrap();
        browser.navigate_active("https://example.com").unwrap();
        browser.reload_active().unwrap();
        browser.close_tab(second).unwrap();

        let engine = browser.engine();
        assert_eq!(engine.created.len(), 2);
        assert_eq!(engine.created[0].0, initial);
        assert_eq!(
            engine.navigated,
            vec![(second, Url::parse("https://example.com/").unwrap())]
        );
        assert_eq!(engine.reloaded, vec![second]);
        assert_eq!(engine.closed, vec![(second, false)]);
    }
}
