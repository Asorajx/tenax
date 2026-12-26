// Turns raw readings into findings: the state at a glance, what Tenax checked,
// why it checked, and what to do.
// There is no Windows code here, so every case can be tested with made-up readings.

use super::{
    Account, Accounts, Credentials, DefenderExtras, DriveEncryption, EncryptionState,
    FirewallProfiles, OldSharing, ProductState, Readings, RemoteAccess, ScreenLock, SecureBoot,
    SecurityProduct, ServiceState, TamperProtection, Uac, UpdateStatus,
};
use crate::finding::{Detail, Finding, Status, detail, join_names, switch};

// A longer gap than this since the last update check is reported.
const STALE_CHECK_DAYS: f64 = 7.0;

pub fn build(readings: &Readings) -> Vec<Finding> {
    let mut findings = vec![
        antivirus_and_tamper_protection(&readings.antivirus, &readings.tamper_protection),
        firewall(&readings.firewall, &readings.other_firewalls),
        updates(&readings.updates),
        sign_in(&readings.auto_sign_in),
        remote_access(&readings.remote_access),
        uac(&readings.uac),
        accounts(&readings.accounts),
        screen_lock(&readings.screen_lock),
        credentials(&readings.credentials),
        old_sharing(&readings.old_sharing),
        defender_extras(&readings.defender_extras, &readings.antivirus),
        startup(&readings.secure_boot, &readings.tpm),
        encryption(&readings.drive_encryption),
    ];

    // Most serious first, then in the order above. Drive encryption that could not be
    // read (common on Windows Home) goes last, since it is not a finding.
    findings.sort_by_key(|finding| {
        (
            finding.id == ENCRYPTION.id && finding.status == Status::Limited,
            finding.status,
        )
    });
    findings
}

// What each check reads and why. These stay the same whatever the result is.
struct Check {
    id: &'static str,
    title: &'static str,
    checked: &'static str,
    why: &'static str,
}

const ANTIVIRUS: Check = Check {
    id: "antivirus",
    title: "Antivirus",
    checked: "I asked Windows Security Center which antivirus products are registered on \
              this PC, and whether each reports itself as on and up to date.",
    why: "An active antivirus blocks known malware when files and programs are opened.",
};

const FIREWALL: Check = Check {
    id: "firewall",
    title: "Firewall",
    checked: "I read whether Windows Firewall is on for the Domain, Private and Public \
              network profiles, and asked Windows Security Center about other firewall products.",
    why: "A firewall stops other devices on the network from reaching this PC uninvited.",
};

const UPDATES: Check = Check {
    id: "updates",
    title: "Windows Update",
    checked: "I asked Windows Update when it last checked for and installed updates, and \
              whether a restart is pending.",
    why: "Updates fix security flaws that attackers actively use.",
};

impl Check {
    fn finding(
        &self,
        status: Status,
        summary: impl Into<String>,
        action: Option<String>,
        details: Vec<Detail>,
    ) -> Finding {
        Finding {
            id: self.id.to_string(),
            status,
            title: self.title.to_string(),
            summary: summary.into(),
            checked: self.checked.to_string(),
            why: self.why.to_string(),
            action,
            details,
            steps: Vec::new(),
            urls: Vec::new(),
            note: None,
        }
    }

    // A failed check must never look like a pass, so it gets its own status.
    fn could_not_check(&self, action: &str, error: &str) -> Finding {
        self.finding(
            Status::Unknown,
            "Could not read this setting",
            Some(action.to_string()),
            vec![detail("Error", error)],
        )
    }
}

fn names_where<'a>(
    products: &[&'a SecurityProduct],
    wanted: impl Fn(&SecurityProduct) -> bool,
) -> Vec<&'a str> {
    products
        .iter()
        .filter(|product| wanted(product))
        .map(|product| product.name.as_str())
        .collect()
}

// =========================
// Antivirus
// =========================

fn antivirus(reading: &Result<Vec<SecurityProduct>, String>) -> Finding {
    let products: Vec<&SecurityProduct> = match reading {
        Ok(products) => products.iter().collect(),
        Err(error) => {
            return ANTIVIRUS.could_not_check(
                "Open Windows Security and look under Virus & threat protection.",
                error,
            );
        }
    };

    let mut details: Vec<Detail> = products
        .iter()
        .map(|product| {
            // Definitions only matter for a product that is actually running.
            let value = match (product.state, product.definitions_up_to_date) {
                (ProductState::On, true) => "On · definitions up to date",
                (ProductState::On, false) => "On · definitions out of date",
                (ProductState::Off, _) => "Off",
                (ProductState::Snoozed, _) => "Snoozed",
                (ProductState::Expired, _) => "Expired",
            };
            switch(&product.name, value, product.state == ProductState::On)
        })
        .collect();
    // The product that is protecting the PC is listed first.
    details.sort_by_key(|item| item.active != Some(true));

    let turn_on = "Open Windows Security, choose Virus & threat protection, and turn on \
                   real-time protection.";

    if products.is_empty() {
        return ANTIVIRUS.finding(
            Status::Risk,
            "None found",
            Some(turn_on.to_string()),
            details,
        );
    }

    let all = join_names(&names_where(&products, |_| true), "and");
    let active = names_where(&products, |product| product.state == ProductState::On);

    if active.is_empty() {
        let snoozed = names_where(&products, |product| product.state == ProductState::Snoozed);
        let expired = names_where(&products, |product| product.state == ProductState::Expired);

        return if !snoozed.is_empty() {
            ANTIVIRUS.finding(
                Status::Warning,
                format!("Snoozed · {}", join_names(&snoozed, "and")),
                Some("Open your antivirus and resume protection.".to_string()),
                details,
            )
        } else if !expired.is_empty() {
            ANTIVIRUS.finding(
                Status::Risk,
                format!("Expired · {}", join_names(&expired, "and")),
                Some(
                    "Renew it, or uninstall it. Windows turns Microsoft Defender back on when \
                     no other antivirus is active. Restart, then check Windows Security to \
                     confirm."
                        .to_string(),
                ),
                details,
            )
        } else {
            ANTIVIRUS.finding(
                Status::Risk,
                format!("Off · {all}"),
                Some(turn_on.to_string()),
                details,
            )
        };
    }

    let current = names_where(&products, |product| {
        product.state == ProductState::On && product.definitions_up_to_date
    });
    if current.is_empty() {
        return ANTIVIRUS.finding(
            Status::Warning,
            format!(
                "On, definitions out of date · {}",
                join_names(&active, "and")
            ),
            Some("Open your antivirus and check for updates.".to_string()),
            details,
        );
    }

    // One active, up-to-date antivirus is enough. The rows below show which product it is.
    ANTIVIRUS.finding(Status::Ok, "Active", None, details)
}

// Tamper Protection only matters when Microsoft Defender is the product doing the protecting,
// so it is left out when another antivirus has taken over.
fn antivirus_and_tamper_protection(
    products: &Result<Vec<SecurityProduct>, String>,
    tamper: &Result<TamperProtection, String>,
) -> Finding {
    let mut finding = antivirus(products);
    let defender_running = products
        .iter()
        .flatten()
        .any(|product| product.name.contains("Defender") && product.state == ProductState::On);
    if !defender_running || !matches!(finding.status, Status::Ok | Status::Warning) {
        return finding;
    }

    match tamper {
        Ok(TamperProtection::On) => finding
            .details
            .push(switch("Tamper Protection", "On", true)),
        Ok(TamperProtection::Off) => {
            finding
                .details
                .push(switch("Tamper Protection", "Off", false));
            if finding.status == Status::Ok {
                finding.status = Status::Warning;
                finding.summary = "Tamper Protection off".to_string();
                finding.action = Some(
                    "Open Windows Security, choose Virus & threat protection, then Manage \
                     settings, and turn on Tamper Protection."
                        .to_string(),
                );
            }
        }
        _ => finding
            .details
            .push(detail("Tamper Protection", "Could not read")),
    }
    finding
}

// =========================
// Firewall
// =========================

fn firewall(
    reading: &Result<FirewallProfiles, String>,
    other_firewalls: &Result<Vec<SecurityProduct>, String>,
) -> Finding {
    let profiles = match reading {
        Ok(profiles) => profiles,
        Err(error) => {
            return FIREWALL.could_not_check(
                "Open Windows Security and look under Firewall & network protection.",
                error,
            );
        }
    };

    let on_off = |enabled: bool| if enabled { "On" } else { "Off" };
    let mut details = vec![
        switch("Domain networks", on_off(profiles.domain), profiles.domain),
        switch(
            "Private networks",
            on_off(profiles.private),
            profiles.private,
        ),
        switch("Public networks", on_off(profiles.public), profiles.public),
    ];

    // Windows lists its own firewall here too, which the profiles above already cover.
    let others: Vec<&SecurityProduct> = other_firewalls
        .iter()
        .flatten()
        .filter(|product| !product.name.contains("Windows"))
        .collect();
    for product in &others {
        let active = product.state == ProductState::On;
        details.push(switch(
            &format!("{} firewall", product.name),
            if active { "On" } else { "Not active" },
            active,
        ));
    }

    let off: Vec<&str> = [
        ("Domain", profiles.domain),
        ("Private", profiles.private),
        ("Public", profiles.public),
    ]
    .iter()
    .filter(|(_, enabled)| !enabled)
    .map(|(name, _)| *name)
    .collect();

    if off.is_empty() {
        return FIREWALL.finding(Status::Ok, "On · all networks", None, details);
    }

    // Another product says its firewall is on. This is usually deliberate, so it is a note
    // with a prompt to confirm, not a warning.
    let active_others = names_where(&others, |product| product.state == ProductState::On);
    if !active_others.is_empty() {
        let suite = join_names(&active_others, "and");
        return FIREWALL.finding(
            Status::Info,
            format!("Windows Firewall off · {suite} firewall on"),
            Some(format!(
                "Security suites usually switch Windows Firewall off when their own takes \
                 over. Open {suite} and confirm its firewall is on. Tenax only sees what \
                 {suite} reports to Windows."
            )),
            details,
        );
    }

    let mut action = "Open Windows Security, choose Firewall & network protection, and turn \
                      the firewall on for each network."
        .to_string();
    if other_firewalls.is_err() {
        action.push_str(
            " Tenax could not read the list of other firewall products, so one of them may \
             be covering for Windows Firewall.",
        );
    }

    let summary = if off.len() == 3 {
        "Off · all networks".to_string()
    } else {
        format!(
            "Off · {} network{}",
            join_names(&off, "and"),
            if off.len() == 1 { "" } else { "s" }
        )
    };

    FIREWALL.finding(
        // Every profile off is more serious than one.
        if off.len() == 3 {
            Status::Risk
        } else {
            Status::Warning
        },
        summary,
        Some(action),
        details,
    )
}

// =========================
// Windows Update
// =========================

fn days_ago(days: Option<f64>) -> String {
    match days {
        None => "No record".to_string(),
        Some(days) if days < 1.0 => "Less than a day ago".to_string(),
        Some(days) if days < 2.0 => "1 day ago".to_string(),
        Some(days) => format!("{} days ago", days.floor()),
    }
}

fn updates(reading: &Result<UpdateStatus, String>) -> Finding {
    let status = match reading {
        Ok(status) => status,
        Err(error) => {
            return UPDATES.could_not_check("Open Settings and look under Windows Update.", error);
        }
    };

    let mut details = Vec::new();
    if let Some(version) = &status.windows_version {
        details.push(detail("Windows version", version));
    }
    details.extend([
        detail("Last check", days_ago(status.days_since_check)),
        detail("Last install", days_ago(status.days_since_install)),
        detail(
            "Restart",
            if status.restart_pending {
                "Needed"
            } else {
                "Not needed"
            },
        ),
    ]);
    if !status.service_enabled {
        details.push(detail("Update components", "Not available"));
    }

    let check_now =
        Some("Open Settings, choose Windows Update, and select Check for updates.".to_string());

    if !status.service_enabled {
        return UPDATES.finding(
            Status::Warning,
            "May not be working · components unavailable",
            check_now,
            details,
        );
    }
    if status.restart_pending {
        return UPDATES.finding(
            Status::Warning,
            "Restart needed to finish updates",
            Some("Save your work and restart the PC.".to_string()),
            details,
        );
    }

    match status.days_since_check {
        None => UPDATES.finding(
            Status::Info,
            "No update check on record",
            check_now,
            details,
        ),
        Some(days) if days > STALE_CHECK_DAYS => UPDATES.finding(
            Status::Warning,
            format!("Last checked {}", days_ago(Some(days)).to_lowercase()),
            check_now,
            details,
        ),
        Some(days) => UPDATES.finding(
            Status::Ok,
            format!("Checked {}", days_ago(Some(days)).to_lowercase()),
            None,
            details,
        ),
    }
}

// =========================
// Startup protection
// =========================

const STARTUP: Check = Check {
    id: "startup",
    title: "Startup protection",
    checked: "I asked Windows whether this PC starts with Secure Boot, and whether it has a \
              TPM security chip.",
    why: "Secure Boot stops tampered startup software from loading before Windows. A TPM keeps \
          encryption keys safe, and BitLocker and Windows Hello can use it.",
};

fn startup(
    secure_boot: &Result<SecureBoot, String>,
    tpm: &Result<Option<String>, String>,
) -> Finding {
    if let (Err(first), Err(second)) = (secure_boot, tpm) {
        return STARTUP.could_not_check(
            "Open Windows Security and look under Device security.",
            &format!("{first} {second}"),
        );
    }

    let mut details = Vec::new();
    // What is missing, in the order it is shown.
    let mut gaps: Vec<&str> = Vec::new();
    let mut actions: Vec<&str> = Vec::new();
    let mut unreadable = false;

    match secure_boot {
        Ok(SecureBoot::On) => details.push(switch("Secure Boot", "On", true)),
        Ok(SecureBoot::Off) => {
            details.push(switch("Secure Boot", "Off", false));
            gaps.push("Secure Boot off");
            actions.push(
                "If you did not turn Secure Boot off on purpose, turn it on in your PC's \
                 firmware (UEFI) settings. Some dual-boot setups need it off.",
            );
        }
        Ok(SecureBoot::LegacyBios) => {
            details.push(switch(
                "Secure Boot",
                "Not available · starts in legacy BIOS mode",
                false,
            ));
            gaps.push("Secure Boot not available");
            actions.push(
                "Secure Boot needs UEFI mode. Switching from legacy BIOS means converting the \
                 disk, so back up first.",
            );
        }
        Err(_) => {
            details.push(detail("Secure Boot", "Could not read"));
            unreadable = true;
        }
    }

    match tpm {
        Ok(Some(version)) => {
            details.push(switch("TPM", format!("Present · version {version}"), true));
            if version == "1.2" {
                gaps.push("older TPM");
                actions.push("TPM 1.2 is older. Windows 11 needs version 2.0.");
            }
        }
        Ok(None) => {
            details.push(switch("TPM", "Not found", false));
            gaps.push("no TPM");
            actions.push(
                "Without a TPM, Windows cannot keep keys in hardware. Some PCs offer a \
                 firmware TPM in their settings.",
            );
        }
        Err(_) => {
            details.push(detail("TPM", "Could not read"));
            unreadable = true;
        }
    }

    let action = (!actions.is_empty()).then(|| actions.join(" "));

    if unreadable {
        return STARTUP.finding(
            Status::Limited,
            "Only part of this could be read",
            action.or(Some(
                "Open Windows Security and look under Device security.".to_string(),
            )),
            details,
        );
    }
    if gaps.is_empty() {
        let version = tpm.as_ref().ok().and_then(|found| found.as_deref());
        return STARTUP.finding(
            Status::Ok,
            format!("Secure Boot on · TPM {}", version.unwrap_or("present")),
            None,
            details,
        );
    }

    // A PC without these is not necessarily at risk, so they are notes and not warnings.
    let summary = gaps.join(" · ");
    let summary = format!("{}{}", &summary[..1].to_uppercase(), &summary[1..]);
    STARTUP.finding(Status::Info, summary, action, details)
}

// =========================
// User Account Control
// =========================

const UAC: Check = Check {
    id: "uac",
    title: "User Account Control",
    checked: "I read whether User Account Control is on and how it asks, and what kind of \
              account is running Tenax.",
    why: "User Account Control asks before a program makes changes that need administrator \
          rights, so malware cannot make them silently.",
};

fn uac(reading: &Result<Uac, String>) -> Finding {
    let uac = match reading {
        Ok(uac) => uac,
        Err(error) => {
            return UAC.could_not_check(
                "Open Settings and search for Change User Account Control settings.",
                error,
            );
        }
    };

    let account = match uac.account {
        Account::Standard => "Standard user",
        Account::Administrator | Account::AdministratorUacOff => "Administrator account",
        Account::Elevated => "Administrator, running elevated",
    };
    let asks = match uac.prompt {
        0 => "Never asks",
        1 | 3 => "Asks for a password",
        2 | 4 => "Always asks",
        5 => "Asks when programs make changes",
        _ => "Custom setting",
    };

    let mut details = vec![switch(
        "Administrator prompts",
        if uac.enabled { "On" } else { "Off" },
        uac.enabled,
    )];
    if uac.enabled {
        details.push(detail(
            "When it asks",
            if uac.secure_desktop {
                asks.to_string()
            } else {
                format!("{asks} · screen not dimmed")
            },
        ));
    }
    details.push(detail("This account", account));

    let raise = Some(
        "Open Settings, search for Change User Account Control settings, and move the slider \
         up from Never notify."
            .to_string(),
    );

    if !uac.enabled {
        return UAC.finding(Status::Warning, "Off", raise, details);
    }
    if uac.prompt == 0 {
        return UAC.finding(Status::Warning, "On · never asks", raise, details);
    }
    if uac.account == Account::AdministratorUacOff {
        return UAC.finding(
            Status::Warning,
            "Not applied to this administrator account",
            raise,
            details,
        );
    }
    if !uac.secure_desktop {
        return UAC.finding(
            Status::Info,
            "On · does not dim the screen",
            Some(
                "Dimming the screen stops other programs from clicking the question for you. \
                 Open Settings, search for Change User Account Control settings, and choose \
                 the default level."
                    .to_string(),
            ),
            details,
        );
    }
    if uac.account == Account::Elevated {
        return UAC.finding(
            Status::Info,
            "On · Tenax is running as administrator",
            Some(
                "Close Tenax and open it normally. It does not need administrator rights."
                    .to_string(),
            ),
            details,
        );
    }
    UAC.finding(Status::Ok, format!("On · {account}"), None, details)
}

// =========================
// Remote access
// =========================

const REMOTE: Check = Check {
    id: "remote",
    title: "Remote access",
    checked: "I read whether Remote Desktop and Remote Assistance are switched on, whether \
              anything is listening for Remote Desktop, and whether the Windows Remote \
              Management and OpenSSH services are running.",
    why: "Remote access lets someone else control this PC. It is useful when you set it up \
          yourself, and a way in when you did not.",
};

fn service_text(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Running => "Running",
        ServiceState::Stopped => "Stopped",
        ServiceState::NotInstalled => "Not installed",
    }
}

fn remote_access(reading: &Result<RemoteAccess, String>) -> Finding {
    let remote = match reading {
        Ok(remote) => remote,
        Err(error) => {
            return REMOTE
                .could_not_check("Open Settings, choose System, then Remote Desktop.", error);
        }
    };
    let desktop = &remote.desktop;

    // A listener counts as on whatever the setting says, since a policy can turn it on elsewhere.
    let desktop_text = match (desktop.enabled, desktop.listening) {
        (_, true) => format!("On · listening on port {}", desktop.port),
        (true, false) => "Allowed · nothing is listening".to_string(),
        (false, false) => "Off".to_string(),
    };
    let mut details = vec![switch(
        "Remote Desktop",
        desktop_text,
        desktop.enabled || desktop.listening,
    )];
    if desktop.enabled || desktop.listening {
        details.push(
            detail(
                "Network Level Authentication",
                if desktop.nla { "On" } else { "Off" },
            )
            .because(
                "With it on, a person has to sign in before a session starts, which stops \
                 many attacks that rely on reaching the sign-in screen.",
            ),
        );
    }
    details.extend([
        switch(
            "Remote Assistance",
            if remote.assistance { "On" } else { "Off" },
            remote.assistance,
        ),
        switch(
            "Windows Remote Management",
            service_text(remote.winrm),
            remote.winrm == ServiceState::Running,
        ),
        switch(
            "OpenSSH server",
            service_text(remote.ssh),
            remote.ssh == ServiceState::Running,
        ),
    ]);

    let mut on: Vec<&str> = Vec::new();
    if desktop.listening {
        on.push("Remote Desktop");
    }
    if remote.winrm == ServiceState::Running {
        on.push("Windows Remote Management");
    }
    if remote.ssh == ServiceState::Running {
        on.push("OpenSSH server");
    }

    let turn_off = "If you do not use it, turn it off. For Remote Desktop, open Settings, \
                    choose System, then Remote Desktop.";
    let mut finding = if desktop.listening && !desktop.nla {
        REMOTE.finding(
            Status::Warning,
            "Remote Desktop on · Network Level Authentication off",
            Some(
                "Open Settings, choose System, then Remote Desktop, and turn on Require \
                 devices to use Network Level Authentication. Turn Remote Desktop off if you \
                 do not use it."
                    .to_string(),
            ),
            details,
        )
    } else if !on.is_empty() {
        REMOTE.finding(
            Status::Info,
            format!("On · {}", join_names(&on, "and")),
            Some(turn_off.to_string()),
            details,
        )
    } else if desktop.enabled {
        REMOTE.finding(
            Status::Info,
            "Remote Desktop allowed · nothing is listening",
            Some(
                "The setting is on, but Windows is not accepting connections. That is normal \
                 on Windows Home, which cannot host Remote Desktop."
                    .to_string(),
            ),
            details,
        )
    } else {
        REMOTE.finding(
            Status::Ok,
            if remote.assistance {
                "Remote Assistance allowed"
            } else {
                "Off"
            },
            None,
            details,
        )
    };

    if !on.is_empty() {
        finding.note = Some(
            "Tenax only sees this PC. It cannot tell whether your router lets the internet \
             reach it."
                .to_string(),
        );
    }
    finding
}

// =========================
// Automatic sign-in
// =========================

const SIGN_IN: Check = Check {
    id: "signin",
    title: "Automatic sign-in",
    checked: "I read whether Windows is set to sign in without asking for a password. I did \
              not read any saved password.",
    why: "With automatic sign-in, anyone who turns this PC on gets into your account and \
          files.",
};

fn sign_in(reading: &Result<bool, String>) -> Finding {
    match reading {
        Err(error) => SIGN_IN.could_not_check(
            "Press Windows + R, type netplwiz and look at the sign-in setting there.",
            error,
        ),
        Ok(true) => SIGN_IN.finding(
            Status::Warning,
            "On · no password at start-up",
            Some(
                "Press Windows + R, type netplwiz, select your account and tick Users must \
                 enter a user name and password to use this computer."
                    .to_string(),
            ),
            vec![switch("Sign-in without a password", "On", true)],
        ),
        Ok(false) => SIGN_IN.finding(
            Status::Ok,
            "Off",
            None,
            vec![switch("Sign-in without a password", "Off", false)],
        ),
    }
}

// =========================
// Accounts
// =========================

const ACCOUNTS: Check = Check {
    id: "accounts",
    title: "Accounts",
    checked: "I counted the accounts on this PC that can sign in, and read the rules for wrong \
              passwords. I did not keep any account names.",
    why: "A limit on wrong passwords slows guessing, and unused built-in accounts are one more \
          way in.",
};

fn accounts(reading: &Result<Accounts, String>) -> Finding {
    let found = match reading {
        Err(error) => {
            return ACCOUNTS.could_not_check(
                "Open Settings, then Accounts, to see who can sign in.",
                error,
            );
        }
        Ok(found) => found,
    };

    let mut problems = Vec::new();
    let mut actions = Vec::new();
    if found.lockout_threshold == 0 {
        problems.push("No limit on wrong passwords");
        actions.push("In a terminal run as administrator, type net accounts /lockoutthreshold:10.");
    }
    if found.guest {
        problems.push("Guest account on");
        actions.push("In a terminal run as administrator, type net user guest /active:no.");
    }
    let warning = !problems.is_empty();
    if found.administrator {
        problems.push("Built-in Administrator account on");
        actions.push(
            "If you do not use the built-in Administrator account, turn it off with net user \
             administrator /active:no.",
        );
    }

    let status = if warning {
        Status::Warning
    } else if found.administrator {
        Status::Info
    } else {
        Status::Ok
    };
    let summary = if problems.is_empty() {
        "Wrong passwords are limited".to_string()
    } else {
        problems.join(" · ")
    };

    let lockout = match (found.lockout_threshold, found.lockout_minutes) {
        (0, _) => "Never locks".to_string(),
        (tries, Some(minutes)) => format!("After {tries} wrong passwords, for {minutes} minutes"),
        (tries, None) => format!("After {tries} wrong passwords, until unlocked"),
    };
    ACCOUNTS.finding(
        status,
        summary,
        (!actions.is_empty()).then(|| actions.join(" ")),
        vec![
            detail("Accounts that can sign in", found.enabled.to_string()),
            detail("Lockout", lockout),
            detail(
                "Shortest password allowed",
                format!("{} characters", found.min_password_length),
            ),
            switch(
                "Guest account",
                if found.guest { "On" } else { "Off" },
                found.guest,
            ),
            switch(
                "Built-in Administrator",
                if found.administrator { "On" } else { "Off" },
                found.administrator,
            ),
        ],
    )
}

// =========================
// Screen lock
// =========================

const SCREEN_LOCK: Check = Check {
    id: "screenlock",
    title: "Screen lock",
    checked: "I read the inactivity limit and whether the screen saver asks for your password \
              afterwards.",
    why: "A PC left unlocked gives anyone nearby your files and signed-in accounts.",
};

fn duration(seconds: u32) -> String {
    match seconds {
        1..60 => format!("{seconds} seconds"),
        60..120 => "1 minute".to_string(),
        _ => format!("{} minutes", seconds / 60),
    }
}

fn screen_lock(reading: &Result<ScreenLock, String>) -> Finding {
    let lock = match reading {
        Err(error) => {
            return SCREEN_LOCK.could_not_check("Press Windows + L whenever you step away.", error);
        }
        Ok(lock) => lock,
    };

    // Whichever comes first is the one that locks the PC.
    let soonest = [lock.policy_seconds, lock.screensaver_seconds]
        .into_iter()
        .flatten()
        .min();
    match soonest {
        Some(seconds) => SCREEN_LOCK.finding(
            Status::Ok,
            format!("Locks after {} idle", duration(seconds)),
            None,
            vec![switch("Lock when idle", "On", true)],
        ),
        None => {
            let mut finding = SCREEN_LOCK.finding(
                Status::Info,
                "No automatic lock found",
                Some(
                    "Open Settings, search for screen saver, choose one and tick On resume, \
                     display logon screen. Press Windows + L whenever you step away."
                        .to_string(),
                ),
                vec![switch("Lock when idle", "Not found", false)],
            );
            finding.note = Some(
                "Windows may still ask for your password after the PC sleeps, which Tenax cannot \
                 check reliably."
                    .to_string(),
            );
            finding
        }
    }
}

// =========================
// Credential and memory protection
// =========================

const CREDENTIALS: Check = Check {
    id: "credentials",
    title: "Credential and memory protection",
    checked: "I read whether Windows protects the process that holds your sign-in secrets, \
              whether memory integrity is set on, and whether passwords are kept as plain text.",
    why: "Attackers who get onto a PC copy sign-in secrets from memory to reach other accounts \
          and machines.",
};

fn credentials(reading: &Result<Credentials, String>) -> Finding {
    let found = match reading {
        Err(error) => {
            return CREDENTIALS.could_not_check(
                "Open Windows Security, then Device security, and look there.",
                error,
            );
        }
        Ok(found) => found,
    };

    let on_off = |on: bool| if on { "On" } else { "Off" };
    let mut problems = Vec::new();
    let mut actions = Vec::new();
    if found.plain_passwords {
        problems.push("Passwords kept as plain text");
        actions.push(
            "In the registry, set UseLogonCredential to 0 under HKLM\\SYSTEM\\CurrentControlSet\\\
             Control\\SecurityProviders\\WDigest, then restart. Find out what turned it on.",
        );
    }
    if !found.lsa_protection {
        problems.push("Sign-in secrets not protected");
    }
    if !found.memory_integrity {
        problems.push("Memory integrity off");
    }
    if !found.lsa_protection || !found.memory_integrity {
        actions.push(
            "Open Windows Security, then Device security, then Core isolation, and turn on what \
             is off. Some older drivers stop these working.",
        );
    }

    let status = if found.plain_passwords {
        Status::Warning
    } else if problems.is_empty() {
        Status::Ok
    } else {
        Status::Info
    };
    let summary = if problems.is_empty() {
        "On".to_string()
    } else {
        problems.join(" · ")
    };
    CREDENTIALS.finding(
        status,
        summary,
        (!actions.is_empty()).then(|| actions.join(" ")),
        vec![
            switch(
                "Local Security Authority protection",
                on_off(found.lsa_protection),
                found.lsa_protection,
            ),
            switch(
                "Memory integrity",
                on_off(found.memory_integrity),
                found.memory_integrity,
            ),
            switch(
                "Plain-text passwords in memory",
                on_off(found.plain_passwords),
                found.plain_passwords,
            ),
        ],
    )
}

// =========================
// Old file sharing
// =========================

const SHARING: Check = Check {
    id: "filesharing",
    title: "Old file sharing (SMB 1.0)",
    checked: "I read whether the parts of Windows that speak SMB 1.0, its oldest way of sharing \
              files, are installed and switched on.",
    why: "SMB 1.0 has known flaws that worms have used to spread from one PC to the next.",
};

fn old_sharing(reading: &Result<OldSharing, String>) -> Finding {
    let found = match reading {
        Err(error) => {
            return SHARING.could_not_check(
                "Press Windows + R, type optionalfeatures and look for SMB 1.0.",
                error,
            );
        }
        Ok(found) => found,
    };

    let on = found.client || found.server;
    let state = |on: bool| if on { "On" } else { "Off" };
    SHARING.finding(
        if on { Status::Warning } else { Status::Ok },
        if on { "On" } else { "Off" },
        on.then(|| {
            "Press Windows + R, type optionalfeatures, untick SMB 1.0/CIFS File Sharing Support \
             and restart. Very old network drives or printers may need replacing."
                .to_string()
        }),
        vec![
            switch("Connecting to others", state(found.client), found.client),
            switch("Sharing from this PC", state(found.server), found.server),
        ],
    )
}

// =========================
// Defender's extra protections
// =========================

const DEFENDER: Check = Check {
    id: "defender",
    title: "Unwanted apps and ransomware",
    checked: "I read Microsoft Defender's settings for blocking unwanted apps and for protecting \
              folders from ransomware.",
    why: "Unwanted apps add adverts and trackers, and ransomware locks your files until you pay.",
};

fn defender_extras(
    reading: &Result<DefenderExtras, String>,
    antivirus: &Result<Vec<SecurityProduct>, String>,
) -> Finding {
    // These are Defender's own settings, so they only apply while it is the one running.
    let products = match antivirus {
        Err(error) => {
            return DEFENDER.could_not_check(
                "Open Windows Security, then Virus & threat protection, and look there.",
                error,
            );
        }
        Ok(products) => products,
    };
    let defender_runs = products
        .iter()
        .any(|product| product.name.contains("Defender") && product.state == ProductState::On);
    if !defender_runs {
        return DEFENDER.finding(
            Status::Info,
            "Microsoft Defender is not running",
            Some("Check that your antivirus blocks unwanted apps and ransomware.".to_string()),
            Vec::new(),
        );
    }

    let found = match reading {
        Err(error) => {
            return DEFENDER.could_not_check(
                "Open Windows Security, then Virus & threat protection, and look there.",
                error,
            );
        }
        Ok(found) => found,
    };

    let apps = match found.unwanted_apps {
        Some(0) => "Off",
        Some(1) => "On",
        Some(2) => "Only recording",
        _ => "Not reported",
    };
    // No value means folder protection has never been turned on.
    let folders = match found.ransomware_folders {
        None | Some(0) => "Off",
        Some(1) => "On",
        Some(2) => "Only recording",
        _ => "Folders not protected",
    };

    let all_on = apps == "On" && folders == "On";
    let status = if all_on {
        Status::Ok
    } else if apps == "Not reported" && folders == "On" {
        Status::Limited
    } else {
        Status::Info
    };
    let summary = if all_on {
        "On".to_string()
    } else {
        format!(
            "Unwanted app blocking: {} · Ransomware folder protection: {}",
            apps.to_lowercase(),
            folders.to_lowercase()
        )
    };
    let action = (status == Status::Info).then(|| {
        "Open Windows Security. Unwanted app blocking is under App & browser control, and \
         Controlled folder access is under Virus & threat protection, Ransomware protection. \
         Folder protection can stop some programs saving until you allow them."
            .to_string()
    });
    DEFENDER.finding(
        status,
        summary,
        action,
        vec![
            switch("Unwanted app blocking", apps, apps == "On"),
            switch("Controlled folder access", folders, folders == "On"),
        ],
    )
}

// =========================
// Drive encryption
// =========================

const ENCRYPTION: Check = Check {
    id: "encryption",
    title: "Drive encryption",
    checked: "I asked Windows whether the drive that holds Windows is encrypted, by BitLocker \
              or Device encryption. I read the state Windows shows for the drive, which needs \
              no administrator rights.",
    why: "Encryption keeps your files unreadable if this PC is lost or stolen.",
};

fn encryption(reading: &Result<DriveEncryption, String>) -> Finding {
    let found = match reading {
        Ok(found) => found,
        Err(error) => {
            return ENCRYPTION.could_not_check(
                "Open Settings, choose Privacy & security, then Device encryption.",
                error,
            );
        }
    };
    let drive = &found.drive;
    let label = format!("System drive ({drive})");
    let settings = "Open Settings, choose Privacy & security, then Device encryption, or \
                    BitLocker on Windows Pro.";

    // Added to every card where Tenax cannot say whether the drive is encrypted.
    const UNDETERMINED: &str = "Tenax cannot tell whether this drive is encrypted. That does not \
                                mean it is unprotected.";

    let mut finding = match found.state {
        EncryptionState::On => ENCRYPTION.finding(
            Status::Ok,
            format!("On · {drive}"),
            None,
            vec![switch(&label, "Encrypted", true)],
        ),
        EncryptionState::Off => ENCRYPTION.finding(
            Status::Info,
            format!("Off · {drive}"),
            Some(format!("{settings} Keep the recovery key somewhere safe.")),
            vec![switch(&label, "Not encrypted", false)],
        ),
        // Part of the drive is not encrypted yet, so it is shown as off and never as protected.
        EncryptionState::Encrypting => ENCRYPTION.finding(
            Status::Info,
            format!("Encrypting · {drive} · not finished"),
            None,
            vec![switch(&label, "Being encrypted, not finished", false)],
        ),
        EncryptionState::Decrypting => ENCRYPTION.finding(
            Status::Info,
            format!("Decrypting · {drive} · not finished"),
            Some("If you did not start this, turn encryption back on in Settings.".to_string()),
            vec![switch(&label, "Being decrypted, not finished", false)],
        ),
        EncryptionState::Suspended => ENCRYPTION.finding(
            Status::Warning,
            format!("Suspended · {drive}"),
            Some(format!("{settings} Resume protection there.")),
            vec![switch(&label, "Encrypted, protection suspended", false)],
        ),
        EncryptionState::WaitingForActivation => ENCRYPTION.finding(
            Status::Warning,
            format!("Waiting for activation · {drive}"),
            Some(format!("{settings} Finish turning it on there.")),
            vec![switch(&label, "Encrypted, protection not active", false)],
        ),
        EncryptionState::Locked => ENCRYPTION.finding(
            Status::Limited,
            format!("Locked · {drive}"),
            Some(settings.to_string()),
            vec![detail(&label, "Locked")],
        ),
        EncryptionState::NotEncryptable => ENCRYPTION.finding(
            Status::Info,
            "Not available for this drive",
            None,
            vec![detail(&label, "Windows says it cannot be encrypted")],
        ),
        // Windows gave no value at all. This is not the same as the value 0, which is shown below.
        EncryptionState::NotReported if found.service == ServiceState::NotInstalled => ENCRYPTION
            .finding(
                Status::Info,
                "BitLocker is not installed",
                None,
                vec![
                    detail(&label, "No state reported"),
                    detail("BitLocker service", "Not installed"),
                ],
            ),
        EncryptionState::NotReported => ENCRYPTION.finding(
            Status::Limited,
            "No state reported",
            Some(settings.to_string()),
            vec![detail(&label, "Windows gave no state for this drive")],
        ),
        // A code that is not on Windows' own list, including a real 0.
        EncryptionState::Unrecognised(code) => ENCRYPTION.finding(
            Status::Limited,
            "State not recognised",
            Some(settings.to_string()),
            vec![detail(&label, format!("Windows reported code {code}"))],
        ),
    };

    finding.note = Some(match (found.state, found.service) {
        (EncryptionState::On, _) => {
            "Windows reports this drive as encrypted. Tenax does not check where the recovery \
             key is kept."
                .to_string()
        }
        (EncryptionState::Off, _) => {
            "Windows Home only offers Device encryption, and only on PCs that support it."
                .to_string()
        }
        (EncryptionState::Encrypting, _) => {
            "Until encryption finishes, part of the drive is not encrypted.".to_string()
        }
        (EncryptionState::Decrypting, _) => "Part of the drive is no longer encrypted.".to_string(),
        (EncryptionState::Suspended, _) | (EncryptionState::WaitingForActivation, _) => {
            "The drive is encrypted, but its key is stored in the clear, so protection is off \
             until it is resumed."
                .to_string()
        }
        (EncryptionState::NotReported, ServiceState::NotInstalled) => {
            "Windows gave no encryption state for the drive, and the BitLocker service is not \
             installed on this PC."
                .to_string()
        }
        (EncryptionState::NotEncryptable, _) => {
            "Windows says this drive cannot be encrypted.".to_string()
        }
        (EncryptionState::NotReported, _) => UNDETERMINED.to_string(),
        (EncryptionState::Locked, _) => UNDETERMINED.to_string(),
        (EncryptionState::Unrecognised(code), _) => format!(
            "Windows reported code {code}, which is not one of the states it lists. {UNDETERMINED}"
        ),
    });
    finding
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_security::RemoteDesktop;

    fn product(name: &str, state: ProductState) -> SecurityProduct {
        SecurityProduct {
            name: name.to_string(),
            state,
            definitions_up_to_date: true,
        }
    }

    fn healthy() -> Readings {
        Readings {
            antivirus: Ok(vec![product("Windows Defender", ProductState::On)]),
            tamper_protection: Ok(TamperProtection::On),
            firewall: Ok(FirewallProfiles {
                domain: true,
                private: true,
                public: true,
            }),
            other_firewalls: Ok(vec![]),
            updates: Ok(UpdateStatus {
                service_enabled: true,
                days_since_check: Some(0.5),
                days_since_install: Some(0.5),
                restart_pending: false,
                windows_version: None,
            }),
            secure_boot: Ok(SecureBoot::On),
            tpm: Ok(Some("2.0".to_string())),
            uac: Ok(uac_with(5, true, Account::Administrator)),
            remote_access: Ok(remote_off()),
            auto_sign_in: Ok(false),
            drive_encryption: Ok(encrypted(EncryptionState::On)),
            credentials: Ok(Credentials {
                lsa_protection: true,
                memory_integrity: true,
                plain_passwords: false,
            }),
            defender_extras: Ok(DefenderExtras {
                unwanted_apps: Some(1),
                ransomware_folders: Some(1),
            }),
            screen_lock: Ok(ScreenLock {
                policy_seconds: None,
                screensaver_seconds: Some(600),
            }),
            accounts: Ok(safe_accounts()),
            old_sharing: Ok(OldSharing {
                client: false,
                server: false,
            }),
        }
    }

    fn safe_accounts() -> Accounts {
        Accounts {
            enabled: 1,
            guest: false,
            administrator: false,
            min_password_length: 0,
            lockout_threshold: 10,
            lockout_minutes: Some(10),
        }
    }

    fn encrypted(state: EncryptionState) -> DriveEncryption {
        DriveEncryption {
            drive: "C:".to_string(),
            state,
            service: ServiceState::Running,
        }
    }

    fn all_off() -> Result<FirewallProfiles, String> {
        Ok(FirewallProfiles {
            domain: false,
            private: false,
            public: false,
        })
    }

    fn status_of(findings: &[Finding], id: &str) -> Status {
        findings
            .iter()
            .find(|finding| finding.id == id)
            .unwrap()
            .status
    }

    #[test]
    fn healthy_pc_has_no_issues() {
        let findings = build(&healthy());
        assert_eq!(findings.len(), 13);
        assert!(findings.iter().all(|finding| finding.status == Status::Ok));
        assert!(findings.iter().all(|finding| finding.action.is_none()));
    }

    #[test]
    fn account_rules_are_rated() {
        let open = accounts(&Ok(Accounts {
            lockout_threshold: 0,
            guest: true,
            ..safe_accounts()
        }));
        assert_eq!(open.status, Status::Warning);
        assert_eq!(
            open.summary,
            "No limit on wrong passwords · Guest account on"
        );

        let admin = accounts(&Ok(Accounts {
            administrator: true,
            ..safe_accounts()
        }));
        assert_eq!(admin.status, Status::Info);
    }

    #[test]
    fn screen_lock_uses_the_soonest_limit_and_never_guesses() {
        let both = screen_lock(&Ok(ScreenLock {
            policy_seconds: Some(900),
            screensaver_seconds: Some(60),
        }));
        assert_eq!(both.status, Status::Ok);
        assert_eq!(both.summary, "Locks after 1 minute idle");

        let neither = screen_lock(&Ok(ScreenLock {
            policy_seconds: None,
            screensaver_seconds: None,
        }));
        assert_eq!(neither.status, Status::Info);
        assert!(neither.note.is_some());
    }

    #[test]
    fn credential_protection_is_a_note_but_plain_passwords_warn() {
        let off = |plain_passwords| {
            credentials(&Ok(Credentials {
                lsa_protection: false,
                memory_integrity: true,
                plain_passwords,
            }))
            .status
        };
        assert_eq!(off(false), Status::Info);
        assert_eq!(off(true), Status::Warning);
    }

    #[test]
    fn either_half_of_old_sharing_warns() {
        for (client, server) in [(true, false), (false, true)] {
            let finding = old_sharing(&Ok(OldSharing { client, server }));
            assert_eq!(finding.status, Status::Warning);
        }
    }

    #[test]
    fn defender_extras_follow_the_active_antivirus() {
        let off = Ok(DefenderExtras {
            unwanted_apps: Some(0),
            ransomware_folders: None,
        });
        let defender = Ok(vec![product("Windows Defender", ProductState::On)]);
        let finding = defender_extras(&off, &defender);
        assert_eq!(finding.status, Status::Info);
        assert!(finding.action.unwrap().starts_with("Open Windows Security"));

        let other = Ok(vec![product("Norton 360", ProductState::On)]);
        assert!(defender_extras(&off, &other).details.is_empty());
    }

    #[test]
    fn a_new_check_that_fails_is_not_a_pass() {
        assert_eq!(accounts(&Err("no".into())).status, Status::Unknown);
        assert_eq!(screen_lock(&Err("no".into())).status, Status::Unknown);
        assert_eq!(credentials(&Err("no".into())).status, Status::Unknown);
        assert_eq!(old_sharing(&Err("no".into())).status, Status::Unknown);
    }

    #[test]
    fn every_finding_says_what_was_checked_and_why() {
        for finding in build(&healthy()) {
            assert!(finding.checked.starts_with("I "));
            assert!(!finding.why.is_empty());
        }
    }

    #[test]
    fn second_inactive_antivirus_is_not_a_problem() {
        let finding = antivirus(&Ok(vec![
            product("Norton 360", ProductState::Off),
            product("Windows Defender", ProductState::On),
        ]));
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.summary, "Active");

        // Both products are listed, with the running one first.
        let listed: Vec<(&str, Option<bool>)> = finding
            .details
            .iter()
            .map(|item| (item.label.as_str(), item.active))
            .collect();
        assert_eq!(
            listed,
            vec![
                ("Windows Defender", Some(true)),
                ("Norton 360", Some(false))
            ]
        );
    }

    #[test]
    fn no_active_antivirus_is_a_risk() {
        assert_eq!(antivirus(&Ok(vec![])).status, Status::Risk);

        let off = antivirus(&Ok(vec![product("Windows Defender", ProductState::Off)]));
        assert_eq!(off.status, Status::Risk);
        assert_eq!(off.summary, "Off · Windows Defender");

        let expired = antivirus(&Ok(vec![product("Norton 360", ProductState::Expired)]));
        assert_eq!(expired.status, Status::Risk);

        let snoozed = antivirus(&Ok(vec![product("Norton 360", ProductState::Snoozed)]));
        assert_eq!(snoozed.status, Status::Warning);
    }

    #[test]
    fn out_of_date_definitions_are_a_warning() {
        let outdated = || {
            let mut defender = product("Windows Defender", ProductState::On);
            defender.definitions_up_to_date = false;
            defender
        };

        // Another active product is current, so the PC is still covered.
        let finding = antivirus(&Ok(vec![
            outdated(),
            product("Norton 360", ProductState::On),
        ]));
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.summary, "Active");

        assert_eq!(antivirus(&Ok(vec![outdated()])).status, Status::Warning);
    }

    #[test]
    fn firewall_off_is_reported_by_profile() {
        let none = Ok(vec![]);
        let public_off = firewall(
            &Ok(FirewallProfiles {
                domain: true,
                private: true,
                public: false,
            }),
            &none,
        );
        assert_eq!(public_off.status, Status::Warning);
        assert_eq!(public_off.summary, "Off · Public network");

        let finding = firewall(&all_off(), &none);
        assert_eq!(finding.status, Status::Risk);
        assert_eq!(finding.summary, "Off · all networks");
    }

    #[test]
    fn suite_firewall_explains_windows_firewall_being_off() {
        // The suite's firewall is on: a note that explains why and asks the user to confirm.
        let suite_on = Ok(vec![
            product("Windows Firewall", ProductState::Off),
            product("Norton 360", ProductState::On),
        ]);
        let finding = firewall(&all_off(), &suite_on);
        assert_eq!(finding.status, Status::Info);
        assert_eq!(
            finding.summary,
            "Windows Firewall off · Norton 360 firewall on"
        );
        assert!(
            finding
                .action
                .unwrap()
                .contains("Open Norton 360 and confirm")
        );

        // The suite is installed but its firewall is not active: still a real problem.
        let suite_off = Ok(vec![product("Norton 360", ProductState::Off)]);
        let finding = firewall(&all_off(), &suite_off);
        assert_eq!(finding.status, Status::Risk);
        assert!(
            finding
                .details
                .iter()
                .any(|item| item.value == "Not active")
        );

        // The list could not be read: say so, and do not assume a suite is covering.
        let unreadable = Err("Access is denied.".to_string());
        let finding = firewall(&all_off(), &unreadable);
        assert_eq!(finding.status, Status::Risk);
        assert!(finding.action.unwrap().contains("could not read the list"));
    }

    #[test]
    fn update_problems_are_warnings() {
        let base = || UpdateStatus {
            service_enabled: true,
            days_since_check: Some(0.5),
            days_since_install: Some(3.0),
            restart_pending: false,
            windows_version: None,
        };

        let stale = UpdateStatus {
            days_since_check: Some(9.4),
            ..base()
        };
        let finding = updates(&Ok(stale));
        assert_eq!(finding.status, Status::Warning);
        assert_eq!(finding.summary, "Last checked 9 days ago");

        let restart = UpdateStatus {
            restart_pending: true,
            ..base()
        };
        assert_eq!(updates(&Ok(restart)).status, Status::Warning);

        let unavailable = UpdateStatus {
            service_enabled: false,
            ..base()
        };
        assert_eq!(updates(&Ok(unavailable)).status, Status::Warning);

        let never = UpdateStatus {
            days_since_check: None,
            ..base()
        };
        assert_eq!(updates(&Ok(never)).status, Status::Info);
    }

    #[test]
    fn failed_check_is_never_reported_as_ok() {
        let readings = Readings {
            antivirus: Err("Access is denied.".to_string()),
            tamper_protection: Err("Access is denied.".to_string()),
            firewall: Err("Access is denied.".to_string()),
            other_firewalls: Err("Access is denied.".to_string()),
            updates: Err("Access is denied.".to_string()),
            secure_boot: Err("Access is denied.".to_string()),
            tpm: Err("Access is denied.".to_string()),
            uac: Err("Access is denied.".to_string()),
            remote_access: Err("Access is denied.".to_string()),
            auto_sign_in: Err("Access is denied.".to_string()),
            drive_encryption: Err("Access is denied.".to_string()),
            credentials: Err("Access is denied.".to_string()),
            defender_extras: Err("Access is denied.".to_string()),
            screen_lock: Err("Access is denied.".to_string()),
            accounts: Err("Access is denied.".to_string()),
            old_sharing: Err("Access is denied.".to_string()),
        };
        let findings = build(&readings);
        assert!(
            findings
                .iter()
                .all(|finding| finding.status == Status::Unknown)
        );
    }

    #[test]
    fn one_failed_check_does_not_hide_the_others() {
        let mut readings = healthy();
        readings.firewall = Err("Access is denied.".to_string());
        let findings = build(&readings);
        assert_eq!(status_of(&findings, "firewall"), Status::Unknown);
        assert_eq!(status_of(&findings, "antivirus"), Status::Ok);
        assert_eq!(status_of(&findings, "updates"), Status::Ok);
    }

    #[test]
    fn most_serious_finding_comes_first() {
        let mut readings = healthy();
        readings.antivirus = Ok(vec![]);
        readings.firewall = Ok(FirewallProfiles {
            domain: true,
            private: true,
            public: false,
        });
        let findings = build(&readings);
        let order: Vec<Status> = findings.iter().map(|finding| finding.status).collect();
        // With no antivirus at all, the Defender card is also a note.
        let mut expected = vec![Status::Risk, Status::Warning, Status::Info];
        expected.resize(13, Status::Ok);
        assert_eq!(order, expected);
    }

    #[test]
    fn tamper_protection_off_is_a_warning_only_for_defender() {
        let defender = || Ok(vec![product("Windows Defender", ProductState::On)]);

        let on = antivirus_and_tamper_protection(&defender(), &Ok(TamperProtection::On));
        assert_eq!(on.status, Status::Ok);
        assert_eq!(on.details.last().unwrap().label, "Tamper Protection");

        let off = antivirus_and_tamper_protection(&defender(), &Ok(TamperProtection::Off));
        assert_eq!(off.status, Status::Warning);

        // Not reading it never raises a warning.
        let unknown =
            antivirus_and_tamper_protection(&defender(), &Ok(TamperProtection::NotReported));
        assert_eq!(unknown.status, Status::Ok);
        let failed = antivirus_and_tamper_protection(&defender(), &Err("Denied".to_string()));
        assert_eq!(failed.status, Status::Ok);

        // Another antivirus has taken over, so Defender's setting is not shown.
        let norton = antivirus_and_tamper_protection(
            &Ok(vec![
                product("Norton 360", ProductState::On),
                product("Windows Defender", ProductState::Off),
            ]),
            &Ok(TamperProtection::Off),
        );
        assert_eq!(norton.status, Status::Ok);
        assert!(
            norton
                .details
                .iter()
                .all(|item| item.label != "Tamper Protection")
        );
    }

    #[test]
    fn unreadable_drive_encryption_comes_last() {
        let mut readings = healthy();
        readings.drive_encryption = Ok(DriveEncryption {
            service: ServiceState::Stopped,
            ..encrypted(EncryptionState::NotReported)
        });
        let findings = build(&readings);
        assert_eq!(findings.last().unwrap().id, "encryption");
        assert_eq!(findings.last().unwrap().status, Status::Limited);
    }

    fn uac_with(prompt: u32, secure_desktop: bool, account: Account) -> Uac {
        Uac {
            enabled: true,
            prompt,
            secure_desktop,
            account,
        }
    }

    fn remote_off() -> RemoteAccess {
        RemoteAccess {
            desktop: RemoteDesktop {
                enabled: false,
                nla: true,
                port: 3389,
                listening: false,
            },
            assistance: false,
            winrm: ServiceState::NotInstalled,
            ssh: ServiceState::NotInstalled,
        }
    }

    fn remote_desktop(enabled: bool, listening: bool, nla: bool) -> RemoteAccess {
        RemoteAccess {
            desktop: RemoteDesktop {
                enabled,
                nla,
                port: 3389,
                listening,
            },
            ..remote_off()
        }
    }

    fn unreadable() -> String {
        "Access is denied.".to_string()
    }

    #[test]
    fn secure_boot_off_or_unavailable_is_a_note() {
        let off = startup(&Ok(SecureBoot::Off), &Ok(Some("2.0".to_string())));
        assert_eq!(off.status, Status::Info);
        assert!(off.summary.starts_with("Secure Boot off"));

        let legacy = startup(&Ok(SecureBoot::LegacyBios), &Ok(Some("2.0".to_string())));
        assert_eq!(legacy.status, Status::Info);
        assert!(legacy.action.unwrap().contains("UEFI"));
    }

    #[test]
    fn missing_or_old_tpm_is_a_note() {
        let none = startup(&Ok(SecureBoot::On), &Ok(None));
        assert_eq!(none.status, Status::Info);
        assert_eq!(none.summary, "No TPM");

        let old = startup(&Ok(SecureBoot::On), &Ok(Some("1.2".to_string())));
        assert_eq!(old.status, Status::Info);
    }

    #[test]
    fn startup_protection_says_what_it_found_when_all_is_well() {
        let finding = startup(&Ok(SecureBoot::On), &Ok(Some("2.0".to_string())));
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.summary, "Secure Boot on · TPM 2.0");
    }

    #[test]
    fn startup_protection_is_limited_when_only_one_part_could_be_read() {
        let finding = startup(&Err(unreadable()), &Ok(Some("2.0".to_string())));
        assert_eq!(finding.status, Status::Limited);

        let both = startup(&Err(unreadable()), &Err(unreadable()));
        assert_eq!(both.status, Status::Unknown);
    }

    #[test]
    fn uac_off_or_never_asking_is_a_warning() {
        let off = Uac {
            enabled: false,
            ..uac_with(5, true, Account::Administrator)
        };
        assert_eq!(uac(&Ok(off)).status, Status::Warning);
        assert_eq!(
            uac(&Ok(uac_with(0, true, Account::Administrator))).status,
            Status::Warning
        );
    }

    #[test]
    fn an_administrator_without_the_split_is_a_warning_even_if_the_screen_is_not_dimmed() {
        let finding = uac(&Ok(uac_with(5, false, Account::AdministratorUacOff)));
        assert_eq!(finding.status, Status::Warning);
    }

    #[test]
    fn uac_that_does_not_dim_the_screen_is_a_note() {
        let finding = uac(&Ok(uac_with(5, false, Account::Administrator)));
        assert_eq!(finding.status, Status::Info);
    }

    #[test]
    fn running_tenax_as_administrator_is_a_note() {
        let finding = uac(&Ok(uac_with(5, true, Account::Elevated)));
        assert_eq!(finding.status, Status::Info);
        assert!(
            finding
                .action
                .unwrap()
                .contains("does not need administrator")
        );
    }

    #[test]
    fn uac_on_with_default_settings_is_fine_for_either_account() {
        for account in [Account::Standard, Account::Administrator] {
            assert_eq!(uac(&Ok(uac_with(5, true, account))).status, Status::Ok);
        }
    }

    #[test]
    fn remote_desktop_without_network_level_authentication_is_a_warning() {
        let finding = remote_access(&Ok(remote_desktop(true, true, false)));
        assert_eq!(finding.status, Status::Warning);
        assert!(finding.note.is_some());
    }

    #[test]
    fn a_listener_counts_even_when_the_setting_says_off() {
        // A Group Policy can allow Remote Desktop without the setting changing.
        let finding = remote_access(&Ok(remote_desktop(false, true, true)));
        assert_eq!(finding.status, Status::Info);
        assert_eq!(finding.summary, "On · Remote Desktop");
        let weak = remote_access(&Ok(remote_desktop(false, true, false)));
        assert_eq!(weak.status, Status::Warning);
    }

    #[test]
    fn remote_desktop_that_is_listening_is_a_note() {
        let finding = remote_access(&Ok(remote_desktop(true, true, true)));
        assert_eq!(finding.status, Status::Info);
        assert_eq!(finding.summary, "On · Remote Desktop");
    }

    #[test]
    fn remote_desktop_allowed_but_not_listening_is_a_note() {
        let finding = remote_access(&Ok(remote_desktop(true, false, true)));
        assert_eq!(finding.status, Status::Info);
        assert!(finding.note.is_none());
    }

    #[test]
    fn running_remote_services_are_a_note() {
        let remote = RemoteAccess {
            winrm: ServiceState::Running,
            ssh: ServiceState::Running,
            ..remote_off()
        };
        let finding = remote_access(&Ok(remote));
        assert_eq!(finding.status, Status::Info);
        assert_eq!(
            finding.summary,
            "On · Windows Remote Management and OpenSSH server"
        );
    }

    #[test]
    fn a_stopped_or_missing_remote_service_is_not_a_problem() {
        let remote = RemoteAccess {
            winrm: ServiceState::Stopped,
            ..remote_off()
        };
        assert_eq!(remote_access(&Ok(remote)).status, Status::Ok);
        assert_eq!(remote_access(&Ok(remote_off())).status, Status::Ok);
    }

    fn drive_status(state: EncryptionState) -> Status {
        encryption(&Ok(encrypted(state))).status
    }

    fn row_is_on(state: EncryptionState) -> Option<bool> {
        encryption(&Ok(encrypted(state))).details[0].active
    }

    #[test]
    fn windows_codes_map_to_the_states_windows_lists() {
        let expected = [
            (1, EncryptionState::On),
            (2, EncryptionState::Off),
            (3, EncryptionState::Encrypting),
            (4, EncryptionState::Decrypting),
            (5, EncryptionState::Suspended),
            (6, EncryptionState::Locked),
            (7, EncryptionState::NotEncryptable),
            (8, EncryptionState::WaitingForActivation),
        ];
        for (code, state) in expected {
            assert_eq!(EncryptionState::from_code(code), state);
        }
        // A real 0 and anything else is kept as a code, never turned into a state.
        for code in [0, 9, 100, u32::MAX] {
            assert_eq!(
                EncryptionState::from_code(code),
                EncryptionState::Unrecognised(code)
            );
        }
    }

    #[test]
    fn an_encrypted_drive_is_fine() {
        let finding = encryption(&Ok(encrypted(EncryptionState::On)));
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.summary, "On · C:");
        assert!(finding.action.is_none());
        assert!(finding.note.unwrap().contains("recovery key"));
    }

    #[test]
    fn a_drive_that_is_off_is_a_note_not_a_warning() {
        let finding = encryption(&Ok(encrypted(EncryptionState::Off)));
        assert_eq!(finding.status, Status::Info);
        assert!(finding.action.is_some());
        assert!(finding.note.unwrap().contains("Windows Home"));
    }

    #[test]
    fn only_a_fully_encrypted_drive_is_ok() {
        for state in [
            EncryptionState::Off,
            EncryptionState::Encrypting,
            EncryptionState::Decrypting,
            EncryptionState::Suspended,
            EncryptionState::Locked,
            EncryptionState::NotEncryptable,
            EncryptionState::WaitingForActivation,
            EncryptionState::NotReported,
            EncryptionState::Unrecognised(0),
            EncryptionState::Unrecognised(42),
        ] {
            assert_ne!(drive_status(state), Status::Ok, "{state:?}");
        }
    }

    #[test]
    fn a_change_in_progress_is_never_shown_as_protected() {
        for state in [EncryptionState::Encrypting, EncryptionState::Decrypting] {
            let finding = encryption(&Ok(encrypted(state)));
            assert_eq!(finding.status, Status::Info);
            assert!(finding.summary.contains("not finished"));
            assert_eq!(row_is_on(state), Some(false));
        }
    }

    #[test]
    fn protection_that_is_not_active_is_a_warning() {
        // Encrypted, but the key is stored in the clear, so the data can be read.
        assert_eq!(drive_status(EncryptionState::Suspended), Status::Warning);
        assert_eq!(
            drive_status(EncryptionState::WaitingForActivation),
            Status::Warning
        );
        assert_eq!(row_is_on(EncryptionState::Suspended), Some(false));
    }

    #[test]
    fn no_value_and_a_value_of_zero_are_both_limited_but_explained_differently() {
        let none = encryption(&Ok(encrypted(EncryptionState::NotReported)));
        let zero = encryption(&Ok(encrypted(EncryptionState::Unrecognised(0))));
        assert_eq!(none.status, Status::Limited);
        assert_eq!(zero.status, Status::Limited);
        assert_eq!(none.summary, "No state reported");
        assert_eq!(zero.summary, "State not recognised");
        assert!(none.details[0].value.contains("no state"));
        assert!(zero.details[0].value.contains("code 0"));
        // Both say plainly that Tenax cannot tell, and neither suggests the drive is unprotected.
        for finding in [none, zero] {
            let note = finding.note.unwrap();
            assert!(note.contains("cannot tell whether this drive is encrypted"));
            assert!(note.contains("does not mean it is unprotected"));
        }
    }

    #[test]
    fn no_value_is_only_explained_by_a_missing_service_when_the_service_is_missing() {
        let missing = DriveEncryption {
            service: ServiceState::NotInstalled,
            ..encrypted(EncryptionState::NotReported)
        };
        let finding = encryption(&Ok(missing));
        assert_eq!(finding.status, Status::Info);
        assert_eq!(finding.summary, "BitLocker is not installed");

        // A stopped service is not a missing one, and a real 0 is never explained this way.
        let stopped = DriveEncryption {
            service: ServiceState::Stopped,
            ..encrypted(EncryptionState::NotReported)
        };
        assert_eq!(encryption(&Ok(stopped)).status, Status::Limited);
        let zero = DriveEncryption {
            service: ServiceState::NotInstalled,
            ..encrypted(EncryptionState::Unrecognised(0))
        };
        assert_eq!(encryption(&Ok(zero)).status, Status::Limited);
    }

    #[test]
    fn a_failed_encryption_reading_is_never_reported_as_ok() {
        let finding = encryption(&Err("Access is denied.".to_string()));
        assert_eq!(finding.status, Status::Unknown);
    }

    #[test]
    fn automatic_sign_in_is_a_warning_only_when_it_is_on() {
        assert_eq!(sign_in(&Ok(true)).status, Status::Warning);
        assert_eq!(sign_in(&Ok(false)).status, Status::Ok);
        assert_eq!(sign_in(&Err(unreadable())).status, Status::Unknown);
    }

    #[test]
    fn every_step_belongs_to_a_finding_that_exists() {
        // The step ids the reader uses must match finding ids, or the activity log loses the step.
        let ids: Vec<String> = build(&healthy())
            .into_iter()
            .map(|finding| finding.id)
            .collect();
        for step_id in [
            "encryption",
            "antivirus",
            "firewall",
            "updates",
            "startup",
            "uac",
            "remote",
            "signin",
            "accounts",
            "screenlock",
            "credentials",
            "filesharing",
            "defender",
        ] {
            assert!(ids.iter().any(|id| id == step_id), "{step_id}");
        }
    }

    // Reads this PC's real settings. Run with: cargo test -- --ignored --nocapture
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn print_real_findings() {
        let readings = super::super::reader::read().0;
        println!("secure_boot: {:?}", readings.secure_boot);
        println!("tpm: {:?}", readings.tpm);
        println!("uac: {:?}", readings.uac);
        println!("remote_access: {:?}", readings.remote_access);
        println!("auto_sign_in: {:?}", readings.auto_sign_in);
        println!("drive_encryption: {:?}", readings.drive_encryption);
        // Ports 135 and 445 normally listen on Windows, so seeing them shows the table is read correctly.
        println!(
            "listening v4: {:?}",
            super::super::reader::listening_ports(2)
        );
        println!(
            "listening v6: {:?}",
            super::super::reader::listening_ports(23)
        );
        for finding in build(&readings) {
            println!(
                "{:?} | {} | {}",
                finding.status, finding.title, finding.summary
            );
            for item in &finding.details {
                println!("    {}: {}", item.label, item.value);
            }
        }
    }
}
