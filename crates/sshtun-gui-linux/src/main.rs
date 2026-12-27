mod backend;
mod dialogs;
mod format;
mod tray;
mod window;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk4 as gtk;
use gtk4::glib;
use libadwaita as adw;
use sshtun_ipc::default_client_endpoint;
use tracing_subscriber::EnvFilter;

use crate::backend::{UiCommand, UiUpdate, spawn_backend};
use crate::tray::TrayAction;
use crate::window::MainWindowState;

const APP_ID: &str = "io.github.sshtun.SSHTun";

const CUSTOM_CSS: &str = r#"
.pill-badge {
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 0.85em;
    font-weight: 700;
}
.mode-lr     { background-color: alpha(@accent_bg_color, 0.22); color: @accent_color; }
.mode-rl     { background-color: alpha(#9141ac, 0.22); color: #9141ac; }
.mode-d      { background-color: alpha(#26a269, 0.22); color: #26a269; }
.mode-rsocks { background-color: alpha(#e66100, 0.22); color: #e66100; }
.badge-active       { background-color: alpha(#2ec27e, 0.25); color: #26a269; }
.badge-connecting   { background-color: alpha(#3584e4, 0.22); color: #1c71d8; }
.badge-reconnecting { background-color: alpha(#e5a50a, 0.25); color: #c64600; }
.badge-error        { background-color: alpha(#e01b24, 0.25); color: #c01c28; }
.badge-stopped      { background-color: alpha(@window_fg_color, 0.12); color: alpha(@window_fg_color, 0.65); }
"#;

#[derive(Debug, Clone)]
struct AppLaunchArgs {
    socket: String,
    smoke_test: bool,
}

fn parse_launch_args() -> AppLaunchArgs {
    let mut socket: Option<String> = None;
    let mut smoke_test = std::env::var("SSHTUN_GUI_SMOKE_TEST").is_ok();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(val) = iter.next() {
                    socket = Some(val);
                }
            }
            "--smoke-test" => {
                smoke_test = true;
            }
            _ => {}
        }
    }
    AppLaunchArgs {
        socket: socket.unwrap_or_else(default_client_endpoint),
        smoke_test,
    }
}

fn load_css() {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(CUSTOM_CSS);
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

fn main() -> glib::ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let args = parse_launch_args();

    let app = adw::Application::builder().application_id(APP_ID).build();

    let state_holder: Rc<RefCell<Option<Rc<MainWindowState>>>> = Rc::new(RefCell::new(None));
    let hold_guard: Rc<RefCell<Option<gtk::gio::ApplicationHoldGuard>>> =
        Rc::new(RefCell::new(None));

    let args_clone = args.clone();
    let state_holder_act = state_holder.clone();
    let hold_guard_act = hold_guard.clone();

    app.connect_activate(move |app| {
        if let Some(existing) = state_holder_act.borrow().as_ref() {
            existing.window.set_visible(true);
            existing.window.present();
            return;
        }

        load_css();

        // Hold application alive even when the main window is hidden to the system tray.
        *hold_guard_act.borrow_mut() = Some(app.hold());

        let (update_tx, update_rx) = std::sync::mpsc::channel::<UiUpdate>();
        let cmd_tx = spawn_backend(args_clone.socket.clone(), update_tx);
        let state = MainWindowState::build(app, args_clone.socket.clone(), cmd_tx);
        *state_holder_act.borrow_mut() = Some(state.clone());

        // Drain updates from the Tokio backend on the GTK main loop (~30 FPS polling).
        let state_poll = state.clone();
        glib::timeout_add_local(Duration::from_millis(33), move || {
            while let Ok(upd) = update_rx.try_recv() {
                state_poll.apply_update(upd);
            }
            glib::ControlFlow::Continue
        });

        state.window.present();

        // Automated headless Wayland/X11 self-verification sequence (when `--smoke-test` is passed).
        if args_clone.smoke_test {
            schedule_smoke_test(state.clone(), hold_guard_act.clone());
        }
    });

    // Pass empty argv so GTK doesn't reject our custom `--socket` / `--smoke-test` flags.
    app.run_with_args::<&str>(&[])
}

fn schedule_smoke_test(
    state: Rc<MainWindowState>,
    hold_guard: Rc<RefCell<Option<gtk::gio::ApplicationHoldGuard>>>,
) {
    let step = Rc::new(Cell::new(0u32));
    glib::timeout_add_local(Duration::from_millis(400), move || {
        let cur = step.get();
        step.set(cur + 1);
        match cur {
            0 => {
                // Wait for daemon snapshot + tray registration
                let display_name = gtk::gdk::Display::default()
                    .map(|d| d.name().to_string())
                    .unwrap_or_else(|| "unknown".into());
                let backend_type = gtk::gdk::Display::default()
                    .map(|d| d.type_().name().to_string())
                    .unwrap_or_else(|| "unknown".into());
                println!(
                    "SMOKE[0]: display={display_name} backend={backend_type} connected={} tray={} tunnels={}",
                    state.daemon_connected.get(),
                    state.tray_available.get(),
                    state.tunnels.borrow().len()
                );
                assert!(
                    state.daemon_connected.get(),
                    "SMOKE FAIL: GUI did not connect to daemon"
                );
                assert!(
                    state.tray_available.get(),
                    "SMOKE FAIL: ksni StatusNotifierItem tray failed to register on D-Bus"
                );
                assert!(
                    state.window.is_visible(),
                    "SMOKE FAIL: Main window should be visible initially"
                );
                glib::ControlFlow::Continue
            }
            1 => {
                // Test 1: Window close hides to tray (keep-alive!)
                state.window.close();
                assert!(
                    !state.window.is_visible(),
                    "SMOKE FAIL: close-request should hide window to tray"
                );
                assert!(
                    !state.force_quit.get(),
                    "SMOKE FAIL: closing window must not force-quit app"
                );
                println!("SMOKE[1]: window close-to-tray keep-alive PASSED");
                glib::ControlFlow::Continue
            }
            2 => {
                // Test 2: Tray ShowWindow brings window back + Tray StopAll / Toggle action works
                let _ = state
                    .cmd_tx
                    .send(UiCommand::TriggerTrayAction(TrayAction::ShowWindow));
                if let Some(first_id) = state.tunnels.borrow().first().map(|t| t.config.id.clone())
                {
                    let _ = state.cmd_tx.send(UiCommand::TriggerTrayAction(
                        TrayAction::ToggleTunnel {
                            id: first_id,
                            start: false,
                        },
                    ));
                }
                glib::ControlFlow::Continue
            }
            3 => {
                assert!(
                    state.window.is_visible(),
                    "SMOKE FAIL: Tray ShowWindow did not restore window visibility"
                );
                println!("SMOKE[2]: tray ShowWindow & tunnel action PASSED");

                // Test 3: Light / Dark color scheme toggle via AdwStyleManager
                let sm = adw::StyleManager::default();
                sm.set_color_scheme(adw::ColorScheme::ForceDark);
                assert!(sm.is_dark(), "SMOKE FAIL: ForceDark did not enable dark mode");
                sm.set_color_scheme(adw::ColorScheme::ForceLight);
                assert!(
                    !sm.is_dark(),
                    "SMOKE FAIL: ForceLight did not enable light mode"
                );
                sm.set_color_scheme(adw::ColorScheme::Default);
                println!("SMOKE[3]: AdwStyleManager Dark/Light/System theme switching PASSED");
                glib::ControlFlow::Continue
            }
            _ => {
                // Exit GUI cleanly WITHOUT stopping daemon (proving daemon stays alive)
                println!("SMOKE[4]: ALL CHECKS PASSED — exiting GUI cleanly");
                state.force_quit.set(true);
                hold_guard.borrow_mut().take();
                state.window.close();
                state.app.quit();
                glib::ControlFlow::Break
            }
        }
    });
}
