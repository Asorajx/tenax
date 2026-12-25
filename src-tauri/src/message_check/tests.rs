// Made-up messages and emails.

use super::*;

fn run(text: &str) -> MessageReport {
    analyse(text.as_bytes()).expect("the message could be read")
}

fn status(report: &MessageReport, id: &str) -> Status {
    report
        .findings
        .iter()
        .find(|f| f.id == id)
        .expect(id)
        .status
}

fn marked(report: &MessageReport) -> Vec<String> {
    report
        .segments
        .iter()
        .filter(|segment| segment.mark.is_some())
        .map(|segment| segment.text.clone())
        .collect()
}

const HEAD: &str = "From: \"Accounts\" <a@example.com>\r\nTo: sam@example.org\r\nSubject: Invoice\r\nDate: Tue, 1 Jan 2030 10:00:00 +0000\r\n";

#[test]
fn a_failed_sender_check_counts_towards_the_result() {
    let report = run(
        "From: \"Bank\" <alerts@secure-mailer.example>\nTo: sam@example.org\nSubject: Statement\nAuthentication-Results: mx.example.org; spf=fail; dmarc=fail header.from=secure-mailer.example\n\nYour monthly statement is ready to view in the app. Kind regards.\n",
    );
    assert!(report.email);
    assert_eq!(status(&report, "authentication"), Status::Risk);
    assert_eq!(report.verdict.status, Status::Risk);
}

#[test]
fn an_encoded_body_is_decoded_and_checked() {
    // "Your account is suspended. Verify your password now at https://paypa1.com/login today."
    let report = run(&format!(
        "{HEAD}Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nWW91ciBhY2NvdW50IGlzIHN1c3BlbmRlZC4gVmVyaWZ5IHlvdXIgcGFzc3dvcmQgbm93IGF0IGh0dHBzOi8vcGF5cGExLmNvbS9sb2dpbiB0b2RheS4=\r\n"
    ));
    assert_eq!(report.links[0].host, "paypa1.com");
    assert_eq!(report.verdict.status, Status::Risk);
}

#[test]
fn a_link_without_https_is_checked_and_marked() {
    let report = run("Your parcel is held. Confirm your address at paypa1.com today");
    assert!(!report.email);
    assert_eq!(report.links[0].host, "paypa1.com");
    assert_eq!(status(&report, "links"), Status::Risk);
    assert!(marked(&report).contains(&"paypa1.com".to_string()));
}

#[test]
fn file_names_and_run_together_sentences_are_not_links() {
    for text in [
        "The photos are in holiday.zip for you to see.",
        "I will be there.It is at six.",
        "Ask them e.g. about the car.",
    ] {
        assert!(run(text).links.is_empty(), "{text}");
    }
}

#[test]
fn a_short_ordinary_message_is_not_limited() {
    let report = run("Running 10 minutes late, see you at the cafe.");
    assert_eq!(report.verdict.status, Status::Info);
    assert!(report.marks.is_empty());
}

#[test]
fn flagged_wording_is_marked_where_it_is() {
    let report = run("Your account will be suspended.\nSend us your Password immediately.");
    let found = marked(&report);
    assert!(
        found.contains(&"account will be suspended".to_string()),
        "{found:?}"
    );
    assert!(
        found.contains(&"Send us your Password".to_string()),
        "{found:?}"
    );
    let whole: String = report.segments.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(
        whole,
        "Your account will be suspended.\nSend us your Password immediately."
    );
}

#[test]
fn attachments_are_listed_and_a_disguised_program_is_a_risk() {
    let report = run(&format!(
        "{HEAD}Content-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nPlease find the document for this month below. Thanks and regards.\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAA=\r\n--x--\r\n"
    ));
    assert_eq!(status(&report, "attachments"), Status::Risk);
    assert_eq!(report.verdict.status, Status::Risk);
    let files = report
        .findings
        .iter()
        .find(|f| f.id == "attachments")
        .unwrap();
    assert_eq!(files.details[0].label, "invoice.pdf.exe");
}

#[test]
fn html_is_shown_as_its_text_and_scripts_are_left_out() {
    let report = run(&format!(
        "{HEAD}Content-Type: text/html\r\n\r\n<p>Please review the document.</p><script>alert(1)</script><a href=\"https://files.badhost.example/login\">https://www.dropbox.com/shared</a>\r\n"
    ));
    let whole: String = report.segments.iter().map(|s| s.text.as_str()).collect();
    assert!(!whole.contains('<') && !whole.contains("alert"), "{whole}");
    assert_eq!(report.links.len(), 1);
}

#[test]
fn headers_alone_are_still_checked() {
    let report = run(
        "Received: from a.example by mx.example.org; Tue, 1 Jan 2030 10:00:00 +0000\nAuthentication-Results: mx.example.org; spf=pass; dmarc=pass\nFrom: a@example.com\n",
    );
    assert!(report.findings.iter().any(|f| f.id == "authentication"));
    assert!(!report.findings.iter().any(|f| f.id == "pressure"));
}

#[test]
fn only_real_headers_make_it_an_email() {
    assert!(run("From: a@example.net\nTo: b@example.net\nSubject: Hello there\n\nThe body of this message.").email);
    assert!(!run("Dear Sam, here is the plan: Monday at 9.").email);
    assert!(!run("From: your bank. Please call us back today.").email);
}

// Runs a list of made-up messages and returns the lines that did not come out as expected.
fn unexpected(list: &str) -> Vec<&str> {
    list.lines()
        .filter(|line| line.starts_with("flag ") || line.starts_with("clean "))
        .filter(|line| {
            let (want, text) = line.split_once(' ').unwrap();
            let got = run(text).verdict.status;
            matches!(got, Status::Risk | Status::Warning) != (want == "flag")
        })
        .collect()
}

#[test]
fn the_development_messages_come_out_as_expected() {
    assert_eq!(
        unexpected(include_str!("samples/development.txt")),
        Vec::<&str>::new()
    );
}

#[test]
fn a_phone_number_to_call_is_marked_with_the_alarm() {
    let report = run("Unusual login. Call 0400 000 000 now.");
    assert!(
        marked(&report).contains(&"Call 0400 000 000".to_string()),
        "{:?}",
        marked(&report)
    );
}

#[test]
fn something_far_too_large_is_refused() {
    assert!(analyse(&vec![b'a'; MAX_BYTES + 1]).is_err());
    assert!(analyse("a ".repeat(MAX_TEXT).as_bytes()).is_err());
}

#[test]
fn files_that_are_not_messages_are_refused() {
    for bytes in [
        &b"\x89PNG\r\n\x1a\n"[..],
        b"%PDF-1.7",
        b"\xD0\xCF\x11\xE0rest",
        b"",
        b"ok",
    ] {
        assert!(analyse(bytes).is_err(), "{bytes:?}");
    }
}

#[test]
fn files_in_an_email_can_be_handed_to_another_tool() {
    let email = b"From: a@b.example\nSubject: Hi\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\nPlease see the attached file today.\n--x\nContent-Type: image/png\nContent-Transfer-Encoding: base64\nContent-Disposition: inline\n\niVBORw0KGgo=\n--x\nContent-Type: text/plain\nContent-Disposition: attachment; filename=notes.txt\n\nhello\n--x--\n";
    let files = super::attached(email);
    let names: Vec<_> = files.iter().map(|file| file.name.as_str()).collect();
    assert_eq!(names, ["notes.txt", "Picture 1 in the message"]);
    assert!(files[1].picture);
    assert_eq!(super::file_at(email, 0).unwrap().trim_ascii(), b"hello");
    assert!(super::file_at(email, 1).unwrap().starts_with(b"\x89PNG"));
    assert!(super::file_at(email, 2).is_none());
    assert!(super::attached(b"Just a text message").is_empty());
}
