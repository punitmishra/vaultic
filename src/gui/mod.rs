//! `vaultic-gui` — egui-based desktop app that talks to `vaultic-agent`.
//!
//! Sessions 1-3 of #9 stood up the daemon protocol, daemon, and GUI shell.
//! Session 4 (this iteration) makes the GUI actually useful: unlock flow,
//! entry list with fuzzy search, detail view with copy-to-clipboard.
//!
//! ## Threading model
//!
//! egui is immediate-mode and runs on the main thread. The agent client is
//! async tokio. We bridge them with two mpsc channels and a worker task:
//!
//! ```text
//!     egui main thread                  tokio worker
//!     ┌────────────┐  Command   ┌──────────────────┐
//!     │ VaulticGui ├───────────►│ AgentClient      │
//!     │            │            │ - ping/status    │
//!     │            │◄───────────┤ - unlock/list    │
//!     └────────────┘  Event     └──────────────────┘
//! ```
//!
//! `Command` is what the GUI asks the worker to do. `Event` is what the
//! worker reports back. The worker calls `egui::Context::request_repaint()`
//! after every event so the UI doesn't have to poll.

pub mod screens;
pub mod theme;
pub mod worker;

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::agent::protocol::{EntrySummary, PongView, StatusView, TotpView};
use crate::gui::theme::Theme;
use crate::gui::worker::{Command, Event};
use crate::models::{EntryType, SensitiveString, VaultEntry};

/// Top-level connection state. Determines which screen to draw.
#[derive(Debug, Default)]
enum AgentView {
    /// Worker hasn't reported anything yet.
    #[default]
    Connecting,
    /// Last connect attempt couldn't reach the socket.
    Offline {
        reason: String,
        last_attempt: Instant,
    },
    /// Daemon answered. The vault may or may not be unlocked.
    Online {
        pong: PongView,
        status: StatusView,
        last_refresh: Instant,
    },
}

/// User-facing state of the unlock form. Flows linearly:
/// `Idle` → user types → `Submitting` (in flight) → either back to `Idle`
/// (with `error` populated) or up the call chain to a vault-unlocked state.
#[derive(Debug, Default)]
struct UnlockForm {
    vault_path: String,
    password: String,
    error: Option<String>,
    submitting: bool,
}

/// State that exists only when the vault is unlocked.
#[derive(Debug, Default)]
struct UnlockedState {
    /// Last list_summary or search_results result. Whichever is "current".
    entries: Vec<EntrySummary>,
    /// Current text in the search box.
    search_query: String,
    /// Last sent search query, used for debouncing.
    last_dispatched_query: String,
    /// Wallclock instant when the search box last changed; we wait
    /// `SEARCH_DEBOUNCE` before sending to the agent.
    search_pending_since: Option<Instant>,
    /// id of the currently selected entry (drives detail pane).
    selected_id: Option<Uuid>,
    /// Full entry payload for `selected_id`, if loaded.
    detail: Option<Box<VaultEntry>>,
    /// Whether the password field in the detail pane is unmasked.
    password_revealed: bool,
    /// Transient banner from a copy action.
    toast: Option<Toast>,
    /// Latest TOTP view for the selected entry (if it has a totp_secret).
    /// Refreshed every `TOTP_REFRESH_INTERVAL`.
    totp: Option<(Uuid, TotpView)>,
    /// Last time we asked the agent for a TOTP code.
    last_totp_request_at: Option<Instant>,
    /// Set true when the search box should grab focus this frame (the user
    /// pressed `/` from the list, etc.).
    focus_search_next_frame: bool,
    /// State of the add/edit entry editor modal.
    editor: EditorMode,
    /// When set, the id of an entry awaiting delete confirmation.
    confirm_delete: Option<Uuid>,
    /// Inline error from the most recent add/edit mutation, shown in the
    /// open editor form.
    editor_error: Option<String>,
    /// True while an add/edit command is in flight (disables Save, shows a
    /// spinner); cleared when `EntrySaved`/`EntryMutationFailed` arrives.
    editor_busy: bool,
}

/// State of the entry editor modal. `Closed` draws nothing; `Creating` holds
/// a fresh draft; `Editing` carries the full `VaultEntry` captured when the
/// editor opened plus a draft of the form fields. Capturing the base entry
/// (rather than re-reading the selected detail at Save time) guarantees that
/// fields absent from the form (custom_fields, entry_type, rotation_days,
/// shared_with, ssh_key_data, env_mappings, created_at, password_history)
/// survive the round-trip even if the user selects a different entry in the
/// background list while the editor is open.
#[derive(Debug, Default, Clone)]
pub(crate) enum EditorMode {
    #[default]
    Closed,
    Creating(EntryDraft),
    Editing(Box<VaultEntry>, EntryDraft),
}

impl EditorMode {
    /// Wipe any secret material the draft holds, then transition to `Closed`.
    /// Dropping the draft already zeroizes its [`Zeroizing`] fields, but we
    /// zero them explicitly first so the intent is clear at every close site.
    pub(crate) fn close_and_wipe(&mut self) {
        match self {
            EditorMode::Creating(d) | EditorMode::Editing(_, d) => d.zeroize_secrets(),
            EditorMode::Closed => {}
        }
        *self = EditorMode::Closed;
    }
}

/// Editable, stringly-typed mirror of the subset of [`VaultEntry`] fields the
/// GUI form exposes. `tags` is a comma-separated string; empty strings map to
/// `None` on the way back into a `VaultEntry`.
#[derive(Debug, Default, Clone)]
pub(crate) struct EntryDraft {
    pub name: String,
    pub username: String,
    /// Secret: held in a `Zeroizing<String>` so it is wiped on drop.
    pub password: Zeroizing<String>,
    pub url: String,
    pub tags: String,
    pub folder: String,
    pub favorite: bool,
    pub notes: String,
    /// Secret: held in a `Zeroizing<String>` so it is wiped on drop.
    pub totp_secret: Zeroizing<String>,
}

/// Trim and map an empty string to `None`.
fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

impl EntryDraft {
    /// Seed a draft from an existing entry (for the Editing path).
    pub(crate) fn from_entry(entry: &VaultEntry) -> Self {
        Self {
            name: entry.name.clone(),
            username: entry.username.clone().unwrap_or_default(),
            password: Zeroizing::new(
                entry
                    .password
                    .as_ref()
                    .map(|p| p.expose().to_string())
                    .unwrap_or_default(),
            ),
            url: entry.url.clone().unwrap_or_default(),
            tags: entry.tags.join(", "),
            folder: entry.folder.clone().unwrap_or_default(),
            favorite: entry.favorite,
            notes: entry
                .notes
                .as_ref()
                .map(|n| n.expose().to_string())
                .unwrap_or_default(),
            totp_secret: Zeroizing::new(
                entry
                    .totp_secret
                    .as_ref()
                    .map(|t| t.expose().to_string())
                    .unwrap_or_default(),
            ),
        }
    }

    /// Zero the draft's secret fields in place. Used when closing the editor.
    pub(crate) fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.totp_secret.zeroize();
    }

    /// True when the required `name` field is present.
    pub(crate) fn is_valid(&self) -> bool {
        !self.name.trim().is_empty()
    }

    /// Overwrite the editable fields of `entry` from this draft.
    fn apply_fields(&self, entry: &mut VaultEntry) {
        entry.name = self.name.trim().to_string();
        entry.username = non_empty(&self.username);
        entry.password = non_empty(&self.password).map(SensitiveString::from);
        entry.url = non_empty(&self.url);
        entry.tags = self
            .tags
            .split(',')
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .map(String::from)
            .collect();
        entry.folder = non_empty(&self.folder);
        entry.favorite = self.favorite;
        entry.notes = non_empty(&self.notes).map(SensitiveString::from);
        entry.totp_secret = non_empty(&self.totp_secret).map(SensitiveString::from);
    }

    /// Build a brand-new `VaultEntry` from the draft (for the Creating path).
    pub(crate) fn to_new_entry(&self) -> VaultEntry {
        let mut entry = VaultEntry::new(self.name.trim(), EntryType::Password);
        self.apply_fields(&mut entry);
        entry
    }

    /// Build an edited `VaultEntry` by cloning `base` (preserving created_at,
    /// password_history, custom_fields, etc.) and overwriting the editable
    /// fields.
    pub(crate) fn to_edited_entry(&self, base: &VaultEntry) -> VaultEntry {
        let mut entry = base.clone();
        self.apply_fields(&mut entry);
        entry
    }
}

#[derive(Debug)]
struct Toast {
    message: String,
    shown_at: Instant,
}

const SEARCH_DEBOUNCE: Duration = Duration::from_millis(150);
const TOAST_DURATION: Duration = Duration::from_secs(2);
const TOTP_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// User-visible message accompanying a Copy action so they know the
/// clipboard isn't going to hold their secret forever.
pub(crate) const COPY_TOAST_SUFFIX: &str = " · clears in 30s";

/// `eframe::App` implementation. Owns the channel ends to the tokio worker
/// and a small bag of cached state.
pub struct VaulticGui {
    cmd_tx: mpsc::Sender<Command>,
    event_rx: mpsc::Receiver<Event>,
    agent: AgentView,
    unlock: UnlockForm,
    unlocked: UnlockedState,
    socket_path_label: String,
    theme: Theme,
    /// Set true when [`VaulticGui::theme`] has changed since the last
    /// frame. Triggers a fresh `Visuals` apply on the next paint.
    theme_dirty: bool,
}

impl VaulticGui {
    /// Build the app. Caller is responsible for spawning the worker that
    /// owns the receiving end of `cmd_tx` and the sending end of `event_rx`.
    pub fn new(
        cmd_tx: mpsc::Sender<Command>,
        event_rx: mpsc::Receiver<Event>,
        socket_path_label: String,
        theme_name: &str,
    ) -> Self {
        let theme = Theme::from_name(theme_name).unwrap_or_default();
        Self {
            cmd_tx,
            event_rx,
            agent: AgentView::Connecting,
            unlock: UnlockForm {
                vault_path: default_vault_path().display().to_string(),
                ..Default::default()
            },
            unlocked: UnlockedState::default(),
            socket_path_label,
            theme,
            theme_dirty: true,
        }
    }

    /// Switch to a different theme by name. No-op if the name is unknown.
    pub(crate) fn set_theme_by_name(&mut self, name: &str) {
        if let Some(theme) = Theme::from_name(name) {
            self.theme = theme;
            self.theme_dirty = true;
        }
    }

    /// Read access for draw fns.
    pub(crate) fn theme(&self) -> &Theme {
        &self.theme
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                Event::Pong { pong, status } => {
                    let was_unlocked =
                        matches!(&self.agent, AgentView::Online { status, .. } if status.unlocked);
                    let now_unlocked = status.unlocked;
                    self.agent = AgentView::Online {
                        pong,
                        status,
                        last_refresh: Instant::now(),
                    };
                    // First time we see "unlocked", populate entries.
                    if now_unlocked && !was_unlocked {
                        let _ = self.cmd_tx.send(Command::LoadEntries);
                    }
                    // First time we see "locked again", clear the
                    // unlocked-only state.
                    if was_unlocked && !now_unlocked {
                        self.unlocked = UnlockedState::default();
                    }
                }
                Event::Offline { reason } => {
                    self.agent = AgentView::Offline {
                        reason,
                        last_attempt: Instant::now(),
                    };
                }
                Event::UnlockResult(Ok(())) => {
                    self.unlock.submitting = false;
                    self.unlock.password.clear();
                    self.unlock.error = None;
                }
                Event::UnlockResult(Err(reason)) => {
                    self.unlock.submitting = false;
                    self.unlock.error = Some(reason);
                }
                Event::Entries(entries) | Event::SearchResults(entries) => {
                    self.unlocked.entries = entries;
                    // Drop selection if it's no longer in the visible list.
                    if let Some(sel) = self.unlocked.selected_id {
                        if !self.unlocked.entries.iter().any(|e| e.id == sel) {
                            self.unlocked.selected_id = None;
                            self.unlocked.detail = None;
                        }
                    }
                }
                Event::Entry(entry) => {
                    if Some(entry.id) == self.unlocked.selected_id {
                        self.unlocked.detail = Some(entry);
                        self.unlocked.password_revealed = false;
                        // Drop any stale TOTP — we may have just selected
                        // a non-TOTP entry, or the secret could be a new
                        // one; let the timer refresh from scratch.
                        self.unlocked.totp = None;
                        self.unlocked.last_totp_request_at = None;
                    }
                }
                Event::Totp { id, view } => {
                    // Only keep if it matches the currently-selected entry
                    // (otherwise the user moved on while it was in flight).
                    if Some(id) == self.unlocked.selected_id {
                        self.unlocked.totp = Some((id, view));
                    }
                }
                Event::EntrySaved { id } => {
                    // Close the editor (wiping the draft's secrets) and select
                    // the stored entry so the detail pane loads it (the list
                    // refresh arrives via a following Event::Entries).
                    self.unlocked.editor.close_and_wipe();
                    self.unlocked.editor_error = None;
                    self.unlocked.editor_busy = false;
                    if self.unlocked.selected_id != Some(id) {
                        self.unlocked.selected_id = Some(id);
                        self.unlocked.totp = None;
                        self.unlocked.last_totp_request_at = None;
                    }
                    // Force a fresh load so edits are reflected immediately.
                    self.unlocked.detail = None;
                    self.unlocked.password_revealed = false;
                    let _ = self.cmd_tx.send(Command::LoadEntry { id });
                }
                Event::EntryDeleted { id } => {
                    self.unlocked.confirm_delete = None;
                    if self.unlocked.selected_id == Some(id) {
                        self.unlocked.selected_id = None;
                        self.unlocked.detail = None;
                        self.unlocked.password_revealed = false;
                        self.unlocked.totp = None;
                        self.unlocked.last_totp_request_at = None;
                    }
                }
                Event::EntryMutationFailed { reason } => {
                    self.unlocked.editor_busy = false;
                    self.unlocked.confirm_delete = None;
                    if matches!(
                        self.unlocked.editor,
                        EditorMode::Creating(_) | EditorMode::Editing(_, _)
                    ) {
                        // The editor is open — show the error inline there.
                        self.unlocked.editor_error = Some(reason);
                    } else {
                        // A delete (or an editor the user already closed) —
                        // surface it as a transient toast.
                        self.unlocked.toast = Some(Toast {
                            message: reason,
                            shown_at: Instant::now(),
                        });
                    }
                }
            }
        }
    }

    /// Send a search command if the search box has been quiet for at least
    /// `SEARCH_DEBOUNCE`. Called on every frame, cheap when nothing's
    /// pending.
    fn pump_search_debounce(&mut self) {
        let pending = match self.unlocked.search_pending_since {
            Some(t) => t,
            None => return,
        };
        if pending.elapsed() < SEARCH_DEBOUNCE {
            return;
        }
        self.unlocked.search_pending_since = None;

        let query = self.unlocked.search_query.trim().to_string();
        if query == self.unlocked.last_dispatched_query {
            return;
        }
        self.unlocked.last_dispatched_query = query.clone();

        if query.is_empty() {
            let _ = self.cmd_tx.send(Command::LoadEntries);
        } else {
            let _ = self.cmd_tx.send(Command::Search { query });
        }
    }

    /// Expire the toast banner once `TOAST_DURATION` has elapsed.
    fn pump_toast(&mut self) {
        if let Some(t) = &self.unlocked.toast {
            if t.shown_at.elapsed() >= TOAST_DURATION {
                self.unlocked.toast = None;
            }
        }
    }

    /// If the selected entry has a TOTP secret, request a fresh code from
    /// the agent every `TOTP_REFRESH_INTERVAL`. Cheap when no TOTP entry
    /// is selected.
    fn pump_totp(&mut self) {
        let id = match self.unlocked.selected_id {
            Some(id) => id,
            None => return,
        };
        let needs_totp = self
            .unlocked
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.has_totp)
            .unwrap_or(false);
        if !needs_totp {
            return;
        }
        let due = match self.unlocked.last_totp_request_at {
            Some(t) => t.elapsed() >= TOTP_REFRESH_INTERVAL,
            None => true,
        };
        if !due {
            return;
        }
        self.unlocked.last_totp_request_at = Some(Instant::now());
        let _ = self.cmd_tx.send(Command::GetTotp { id });
    }

    fn cmd_tx(&self) -> &mpsc::Sender<Command> {
        &self.cmd_tx
    }
}

impl eframe::App for VaulticGui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.theme_dirty {
            ctx.style_mut(|style| {
                self.theme.apply(&mut style.visuals);
            });
            self.theme_dirty = false;
        }

        self.drain_events();
        self.pump_search_debounce();
        self.pump_toast();
        self.pump_totp();

        // Repaint cadence: enough for the timer/toast tickers and live
        // status updates without spinning.
        ctx.request_repaint_after(Duration::from_millis(500));

        screens::draw_header(ctx, self);
        screens::draw_footer(ctx, &self.socket_path_label, &self.theme);

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(theme::SPACE_MD);
            screens::draw_central(ui, ctx, self);
        });
    }
}

/// Default vault path, resolved through the shared resolver so the GUI agrees
/// with the CLI: `VAULTIC_VAULT` env > config `default_vault_path` > `~/.vaultic`
/// (the GUI has no `--vault` flag of its own).
fn default_vault_path() -> PathBuf {
    crate::resolve_vault_path(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_empty_trims_and_nullifies() {
        assert_eq!(non_empty("  "), None);
        assert_eq!(non_empty(""), None);
        assert_eq!(non_empty("  hi "), Some("hi".to_string()));
    }

    #[test]
    fn draft_is_valid_requires_name() {
        let mut d = EntryDraft::default();
        assert!(!d.is_valid());
        d.name = "   ".to_string();
        assert!(!d.is_valid());
        d.name = "Example".to_string();
        assert!(d.is_valid());
    }

    #[test]
    fn to_new_entry_maps_fields_and_empties_to_none() {
        let draft = EntryDraft {
            name: "  GitHub  ".to_string(),
            username: "octocat".to_string(),
            password: Zeroizing::new("hunter2".to_string()),
            url: "".to_string(),
            tags: "dev, , vcs ".to_string(),
            folder: "  ".to_string(),
            favorite: true,
            notes: "a note".to_string(),
            totp_secret: Zeroizing::new(String::new()),
        };
        let entry = draft.to_new_entry();
        assert_eq!(entry.name, "GitHub");
        assert_eq!(entry.username.as_deref(), Some("octocat"));
        assert_eq!(entry.password.as_ref().map(|p| p.expose()), Some("hunter2"));
        assert_eq!(entry.url, None);
        assert_eq!(entry.tags, vec!["dev".to_string(), "vcs".to_string()]);
        assert_eq!(entry.folder, None);
        assert!(entry.favorite);
        assert_eq!(entry.notes.as_ref().map(|n| n.expose()), Some("a note"));
        assert!(entry.totp_secret.is_none());
    }

    #[test]
    fn from_entry_then_to_edited_preserves_hidden_fields() {
        // Seed a base entry with history and custom data not in the form.
        let mut base = VaultEntry::new("Old", EntryType::Password);
        base.set_password("first");
        base.set_password("second"); // pushes "first" into history
        let original_id = base.id;
        let original_created = base.created_at;
        let history_len = base.password_history.len();
        assert!(history_len >= 1);

        // Edit via the draft: rename + change password.
        let mut draft = EntryDraft::from_entry(&base);
        assert_eq!(draft.name, "Old");
        assert_eq!(draft.password.as_str(), "second");
        draft.name = "New".to_string();
        draft.password = Zeroizing::new("third".to_string());

        let edited = draft.to_edited_entry(&base);
        // Editable fields updated.
        assert_eq!(edited.name, "New");
        assert_eq!(edited.password.as_ref().map(|p| p.expose()), Some("third"));
        // Hidden fields preserved from the base (server is authoritative on
        // history, but the local clone must not drop what it carried).
        assert_eq!(edited.id, original_id);
        assert_eq!(edited.created_at, original_created);
        assert_eq!(edited.password_history.len(), history_len);
    }
}
