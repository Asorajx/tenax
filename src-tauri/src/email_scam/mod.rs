// The wording and link checks behind the Message Checker: common scam signs in the text of a
// message. It runs entirely on this PC. The message is only read as data. No link is opened or
// followed, and nothing in the HTML is run, so it cannot load images or scripts or contact any site.
//
// content.rs  splits off any header block, reads the HTML and finds the links
// links.rs    checks the links and page elements
// signs.rs    finds scam wording, with context
// findings.rs turns all of that into four cards and a verdict

pub(crate) mod content;
pub(crate) mod findings;
// The link checks are written so that the URL Checker can use them too, one address at a time.
pub(crate) mod links;
pub(crate) mod signs;
mod words;

#[cfg(test)]
mod tests;

use std::time::Instant;

use crate::finding::{Step, count_of};

// Fewer words than this cannot be checked at all, unless there is a link to read.
pub(crate) const MIN_WORDS: usize = 3;

// What the wording and link checks found in one message.
pub(crate) struct Scan {
    pub content: content::Content,
    pub cards: Vec<findings::Card>,
    pub found: Vec<signs::Found>,
    pub links: links::Report,
}

pub(crate) fn scan(source: &content::Source) -> Scan {
    let started = Instant::now();
    let content = content::read(&source.body, source.subject.as_deref());

    let report = links::analyse(&content.links, &content.elements, &content.text);
    let found = signs::scan(&content.text);
    let refers = signs::refers_to_links(&content.text);
    let references = signs::link_references(&content.text);

    let coverage = findings::text_limit(&content, source);
    let read_step = Step::new(
        "Read the message",
        "Read the text and found the links in it",
        "Set any headers aside, decoded the text, parsed any HTML as data without running it, and listed the web links",
        format!(
            "{} read, {} found",
            count_of(content.words, "word"),
            count_of(report.analysed + report.incomplete, "link"),
        ),
        started,
    );
    let coverage_step = Step::new(
        "Checked how much could be read",
        "Checked whether the whole message could be read and checked",
        "Looked for encoded parts, images, very short text and languages other than English",
        coverage.unwrap_or_else(|| "All of the text could be read".to_string()),
        started,
    );

    let mut cards = findings::cards(&content, source, &found, &report, refers, references);

    // Reading the text comes first, so its steps lead the first card's steps.
    cards[0].finding.steps.insert(0, coverage_step);
    cards[0].finding.steps.insert(0, read_step);

    Scan {
        content,
        cards,
        found,
        links: report,
    }
}
