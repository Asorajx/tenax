// Marks the flagged wording and the links in the text shown on screen. The text is cut into
// pieces, so the interface shows it as plain text and never as a page.

use serde::Serialize;

use crate::email_scam::{Scan, content::RawLink, links, signs, signs::Group};
use crate::finding::Status;

// The most text shown, and the most places marked.
const MAX_SHOWN: usize = 20_000;
const MAX_MARKS: usize = 40;

#[derive(Serialize)]
pub struct Segment {
    pub text: String,
    // The number of the mark this piece belongs to.
    pub mark: Option<usize>,
}

#[derive(Serialize)]
pub struct Mark {
    // The card that explains it.
    pub card: &'static str,
    pub status: Status,
    // Which link it is, counting from 0.
    pub link: Option<usize>,
}

struct Place {
    start: usize,
    end: usize,
    card: &'static str,
    status: Status,
    link: Option<usize>,
}

// Where the links are: by the words shown for them, or by the address as written.
fn link_places(text: &str, scan: &Scan) -> Vec<Place> {
    let lower = text.to_ascii_lowercase();
    let mut places = Vec::new();
    for link in &scan.content.links {
        let alone = RawLink {
            href: link.href.clone(),
            shown: link.shown.clone(),
        };
        let Some(item) = links::analyse(&[alone], &[], "").items.into_iter().next() else {
            continue;
        };
        let Some(index) = scan
            .links
            .items
            .iter()
            .position(|known| known.url == item.url)
        else {
            continue;
        };
        let written = link
            .href
            .split_once("://")
            .map_or(link.href.as_str(), |(_, rest)| rest)
            .trim_end_matches('/');
        let wanted = [link.shown.as_deref(), Some(&link.href), Some(written)];
        let found = wanted.into_iter().flatten().find_map(|words| {
            let words = words.to_ascii_lowercase();
            (words.len() > 2)
                .then(|| lower.find(&words).map(|at| (at, at + words.len())))
                .flatten()
        });
        if let Some((start, end)) = found {
            places.push(Place {
                start,
                end,
                card: "links",
                status: scan.links.items[index].status,
                link: Some(index),
            });
        }
    }
    places
}

fn wording_places(text: &str, scan: &Scan) -> Vec<Place> {
    let status_of = |card: &str| {
        scan.cards
            .iter()
            .find(|known| known.finding.id == card)
            .map_or(Status::Info, |known| known.finding.status)
    };
    let mut places = Vec::new();
    for found in &scan.found {
        let card = match found.category.group {
            Group::Pressure => "pressure",
            Group::Requests => "requests",
            Group::Other => "other",
        };
        for phrase in &found.phrases {
            for (start, end) in signs::locate(text, phrase) {
                places.push(Place {
                    start,
                    end,
                    card,
                    status: status_of(card),
                    link: None,
                });
            }
        }
    }
    places
}

// The text in pieces, the marks in the order they appear, and whether the text was cut.
pub fn mark(scan: &Scan) -> (Vec<Segment>, Vec<Mark>, bool) {
    let full = &scan.content.readable;
    let mut shown = full.len().min(MAX_SHOWN);
    while !full.is_char_boundary(shown) {
        shown -= 1;
    }
    let text = &full[..shown];

    let mut places = link_places(text, scan);
    places.extend(wording_places(text, scan));
    // A link comes before wording that starts at the same point, and the longer wording first.
    places.sort_by_key(|place| (place.start, place.link.is_none(), usize::MAX - place.end));

    let mut segments = Vec::new();
    let mut marks: Vec<Mark> = Vec::new();
    let mut done = 0;
    for place in places {
        if place.start < done || marks.len() == MAX_MARKS {
            continue;
        }
        if place.start > done {
            segments.push(Segment {
                text: text[done..place.start].to_string(),
                mark: None,
            });
        }
        segments.push(Segment {
            text: text[place.start..place.end].to_string(),
            mark: Some(marks.len() + 1),
        });
        marks.push(Mark {
            card: place.card,
            status: place.status,
            link: place.link,
        });
        done = place.end;
    }
    if done < text.len() {
        segments.push(Segment {
            text: text[done..].to_string(),
            mark: None,
        });
    }
    (segments, marks, shown < full.len())
}
