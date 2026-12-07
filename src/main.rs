mod app;
mod gui;
mod helper;
mod keymap;
mod window;

use app::View;
use nirusec::{cache, firewall, model::Status, system};

const HELP: &str = "NIRUSEC — NIRUX firewall, update and firmware GUI

Usage:
  nirusec [--open overview|firewall|ports|logs|updates|firmware|docker]
  nirusec --check [--if-stale SECONDS] [--quiet]
  nirusec --status [--json]
  nirusec --profile-rules soft|medium|hard|gaming
                                  print the exact UFW rules of a profile
  nirusec --profile-state         print the recorded firewall profile state
  sudo /usr/local/libexec/nirusec-helper safe-mode
                                  emergency local-console recovery
  sudo /usr/local/libexec/nirusec-helper restore-ufw
                                  restore the latest NIRUSEC UFW backup
  nirusec --version

The checker writes a versioned cache for NIRUBAR and other suite components.
The GUI and helper never store passwords or accept arbitrary shell commands.";

fn print_status(status: &Status, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(status).unwrap_or_default()
        );
    } else {
        println!("NIRUSEC {}", env!("CARGO_PKG_VERSION"));
        println!("host: {}", status.hostname);
        println!("state: {}", status.state);
        println!("summary: {}", status.summary);
        println!("checked_at: {}", status.checked_at);
        println!("firewall: {:?}", status.firewall.enabled);
        println!(
            "profile: {} ({})",
            if status.profile.label.is_empty() {
                "Custom"
            } else {
                &status.profile.label
            },
            status.profile.state
        );
        println!("listening ports: {}", status.ports.len());
        println!(
            "updates: {} ({})",
            status.updates.count, status.updates.manager
        );
        println!(
            "firmware recommendations: {}",
            status.firmware.missing.len()
        );
        println!("docker containers: {}", status.docker.containers.len());
        for error in &status.errors {
            println!("error: {error}");
        }
    }
}

fn notify_if_needed(previous: Option<&Status>, current: &Status) {
    let Some(previous) = previous else {
        return;
    };
    if current.state != "critical" || previous.state == "critical" {
        return;
    }
    let _ = std::process::Command::new("notify-send")
        .args([
            "-a",
            "NIRUSEC",
            "-u",
            "critical",
            "-i",
            "security-high",
            "NIRUSEC needs attention",
            &current.summary,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .and_then(|mut child| child.wait());
}

fn main() {
    nirukit::app::init("nirusec");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let helper_name = std::env::current_exe()
        .ok()
        .and_then(|path| path.file_name().map(|name| name == "nirusec-helper"))
        .unwrap_or(false);
    if helper_name {
        helper::run(&args);
    }
    if args.first().is_some_and(|arg| arg == "--helper") {
        helper::run(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "--safe-mode") {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("nirusec --safe-mode must run as root (use sudo from a local console)");
            std::process::exit(1);
        }
        match firewall::safe_mode() {
            Ok(message) => println!("{message}"),
            Err(error) => {
                eprintln!("nirusec: safe mode failed: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.first().is_some_and(|arg| arg == "--restore-ufw") {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("nirusec --restore-ufw must run as root");
            std::process::exit(1);
        }
        match firewall::restore_latest() {
            Ok(message) => println!("{message}"),
            Err(error) => {
                eprintln!("nirusec: restore failed: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(name) = args
        .windows(2)
        .find(|window| window[0] == "--profile-rules")
        .map(|window| window[1].clone())
    {
        let Some(profile) = nirusec::profiles::Profile::parse(&name) else {
            eprintln!("nirusec: unknown profile {name}");
            std::process::exit(2);
        };
        let exceptions = nirusec::profiles::load_exceptions().unwrap_or_default();
        println!("# {} — {}", profile.label(), profile.purpose());
        println!("# default deny incoming, allow outgoing");
        for line in
            nirusec::profiles::expected_added(profile, nirusec::tx::ipv6_enabled(), &exceptions)
        {
            println!("ufw {line}");
        }
        return;
    }
    if args.iter().any(|arg| arg == "--profile-state") {
        println!(
            "{}",
            serde_json::to_string_pretty(&nirusec::profiles::read_status()).unwrap_or_default()
        );
        return;
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("NIRUSEC {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{HELP}");
        return;
    }
    if args.iter().any(|arg| arg == "--status") {
        let json = args.iter().any(|arg| arg == "--json");
        match cache::load() {
            Some(status) => print_status(&status, json),
            None => {
                eprintln!("nirusec: no status cache; run `nirusec --check`");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|arg| arg == "--check") {
        let quiet = args.iter().any(|arg| arg == "--quiet");
        let if_stale = args
            .windows(2)
            .find(|window| window[0] == "--if-stale")
            .and_then(|window| window[1].parse::<i64>().ok());
        let previous = cache::load();
        if let Some(seconds) = if_stale {
            if let Some(previous) = &previous {
                if cache::age_seconds(previous) < seconds {
                    return;
                }
            }
        }
        let Some(_lock) = cache::CheckLock::acquire() else {
            if !quiet {
                eprintln!("nirusec: another check is already running");
            }
            return;
        };
        let status = system::collect();
        if let Err(error) = cache::write(&status) {
            if !quiet {
                eprintln!("nirusec: cannot write status cache: {error}");
            }
            std::process::exit(1);
        }
        notify_if_needed(previous.as_ref(), &status);
        if !quiet {
            print_status(&status, false);
        }
        return;
    }
    let initial = args
        .windows(2)
        .find(|window| window[0] == "--open")
        .map(|window| View::parse(&window[1]));
    run_gui(initial);
}

/// The window icons: the NIRUX logo with an S.
fn icons(p: &gui::theme::Palette) -> Vec<(u32, u32, Vec<u32>)> {
    gui::logo::window_icons(p, 'S')
}

fn run_gui(initial: Option<View>) {
    let started = std::time::Instant::now();
    let app = app::NirusecApp::new(initial, gui::shell::waker());
    let opts = gui::shell::Opts {
        title: "NIRUSEC",
        class: "nirusec",
        size: (980, 720),
        pos: (0, 0),
        min: (360, 320),
        kind: gui::x::Kind::Normal,
        icon: icons,
        watch: Vec::new(),
        claim: None,
        conn: None,
    };
    let mut app = window::Window::new(app);
    if let Err(error) = gui::shell::run(&mut app, opts, started) {
        eprintln!("nirusec: display/window initialization failed: {error}");
        eprintln!("NIRUSEC needs a graphical X11/XWayland session for the GUI. Use --check/--status headlessly.");
        std::process::exit(1);
    }
}
