// The sender checks behind the Message Checker: reads raw email headers and explains what they
// show. It runs entirely on this PC. Nothing is sent anywhere and nothing is stored.
//
// parser.rs   reads the raw text into fields and pulls out addresses and results
// findings.rs turns those into findings, with no Windows or network code in it

mod findings;
pub(crate) mod parser;

use std::time::Instant;

use crate::finding::{Finding, Step, count_of};

// The sender, identity and delivery path cards for a set of headers.
pub(crate) fn sender_findings(headers: &parser::Headers) -> Vec<Finding> {
    let started = Instant::now();
    let parse_step = Step::new(
        "Read the headers",
        "Split the headers into the email's header fields",
        "Header fields split by line, with folded lines joined, stopping at the first blank line",
        format!("{} read", count_of(headers.len(), "header field")),
        started,
    );

    let mut results = vec![
        findings::authentication(headers),
        findings::identity(headers),
        findings::path(headers),
    ];
    // Reading the text comes first, so its step leads the first finding's steps.
    results[0].steps.insert(0, parse_step);
    results
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Status;

    // A forged message: the sender shows a bank, but replies go elsewhere and DMARC failed.
    const FORGED: &str = "Received: from mx.example.net (mx.example.net [10.0.0.1]) by inbox.example.org with ESMTPS; Tue, 1 Jan 2030 10:10:12 +0000\r\n\
Received: from unknown (cheap-host.example [203.0.113.9]) by mx.example.net; Tue, 1 Jan 2030 10:10:10 +0000\r\n\
Authentication-Results: inbox.example.org; spf=fail smtp.mailfrom=bounce@cheap-host.example; dkim=none; dmarc=fail header.from=bank.example\r\n\
From: \"Bank Support\" <help@bank.example>\r\n\
Reply-To: help@cheap-mail.example\r\n\
Subject: Urgent\r\n\
\r\n\
Body text that is not read.";

    #[test]
    fn a_forged_message_is_flagged() {
        let findings = sender_findings(&parser::Headers::parse(FORGED));
        let status = |id: &str| findings.iter().find(|f| f.id == id).unwrap().status;
        assert_eq!(status("authentication"), Status::Risk);
        assert_eq!(status("identity"), Status::Warning);
        assert_eq!(findings[2].summary, "Passed through 2 servers");
        // The first finding leads with the step that read the pasted text.
        assert_eq!(findings[0].steps[0].action, "Read the headers");
    }
}
