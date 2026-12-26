mod breached_passwords;
mod connections;
mod dns_lookup;
mod email_headers;
mod email_scam;
mod encrypt;
mod file_check;
mod finding;
#[cfg(windows)]
mod form_history;
mod integrity;
mod investigate;
mod ip_info;
mod message_check;
mod my_network;
mod network;
mod permissions;
mod qr_scam;
#[cfg(windows)]
mod secret_clipboard;
mod startup_items;
mod subnet;
mod tls_check;
mod url_check;
mod web_check;
mod windows_security;

// The window starts hidden, so the interface can choose its look before it appears. If the interface
// never does, this shows it anyway, so the window can never stay hidden.
const SHOW_AFTER: std::time::Duration = std::time::Duration::from_secs(4);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            #[cfg(windows)]
            if let Some(window) = tauri::Manager::get_webview_window(app, "main") {
                form_history::clear(&window);
            }

            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(SHOW_AFTER);
                if let Some(window) = tauri::Manager::get_webview_window(&handle, "main") {
                    let _ = window.show();
                }
            });
            Ok(())
        })
        // Every command the interface is allowed to call is listed here.
        .invoke_handler(tauri::generate_handler![
            breached_passwords::check_breached_password,
            dns_lookup::lookup_dns,
            message_check::check_message,
            message_check::message_file,
            file_check::check_file,
            file_check::choose_file,
            file_check::check_file_at,
            ip_info::inspect_ip,
            ip_info::lookup_ip_owner,
            ip_info::reverse_dns,
            tls_check::cancel_tls,
            tls_check::check_tls,
            network::network_access,
            network::set_network_access,
            qr_scam::check_qr,
            permissions::check_permissions,
            permissions::choose_folder,
            startup_items::check_startup,
            integrity::save_snapshot,
            integrity::compare_snapshot,
            investigate::synced_folder,
            investigate::create_case,
            investigate::open_case,
            investigate::add_evidence,
            investigate::verify_case,
            investigate::remove_evidence,
            investigate::delete_case,
            investigate::collect_logs,
            investigate::read_events,
            investigate::search_events,
            investigate::show_event,
            investigate::find_alerts,
            investigate::decide_alert,
            investigate::add_indicator,
            investigate::remove_indicator,
            investigate::set_thresholds,
            investigate::write_case,
            investigate::mark_event,
            investigate::save_report,
            investigate::add_to_case,
            investigate::add_email,
            encrypt::pick_file,
            encrypt::encrypt_file,
            encrypt::decrypt_file,
            secret_clipboard::copy_secret,
            url_check::check_url,
            connections::check_connections,
            my_network::check_my_network,
            subnet::subnet_halves,
            subnet::subnet_info,
            subnet::subnet_plan,
            subnet::subnet_relation,
            web_check::cancel_web_check,
            web_check::check_website,
            web_check::preview_page,
            windows_security::check_windows_security,
            windows_security::settings::open_settings
        ])
        .build(tauri::generate_context!())
        .expect("error while running tauri application")
        .run(|_, event| {
            // A copied password does not stay on the clipboard after Tenax closes.
            #[cfg(windows)]
            if let tauri::RunEvent::Exit = event {
                secret_clipboard::clear();
            }
        });
}
