// WebView2 can remember what is typed into text boxes. That is switched off for this window in
// tauri.conf.json, and this removes anything an earlier version of Tenax left behind.
//
// Only the form history in Tenax's own profile is cleared. Settings such as the theme are kept.

use tauri::WebviewWindow;
use webview2_com::ClearBrowsingDataCompletedHandler;
use webview2_com::Microsoft::Web::WebView2::Win32::{
    COREWEBVIEW2_BROWSING_DATA_KINDS_GENERAL_AUTOFILL, ICoreWebView2_13, ICoreWebView2Profile2,
};
use windows::core::Interface;

// Runs at every start. A failure is ignored, since it must never stop the app from opening.
pub fn clear(window: &WebviewWindow) {
    let _ = window.with_webview(|webview| {
        let _ = unsafe {
            webview
                .controller()
                .CoreWebView2()
                .and_then(|core| core.cast::<ICoreWebView2_13>())
                .and_then(|core| core.Profile())
                .and_then(|profile| profile.cast::<ICoreWebView2Profile2>())
                .and_then(|profile| {
                    profile.ClearBrowsingData(
                        COREWEBVIEW2_BROWSING_DATA_KINDS_GENERAL_AUTOFILL,
                        &ClearBrowsingDataCompletedHandler::create(Box::new(|_| Ok(()))),
                    )
                })
        };
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_window_keeps_form_history_switched_off() {
        let config = include_str!("../tauri.conf.json");
        assert!(config.contains("\"generalAutofillEnabled\": false"));
    }
}
