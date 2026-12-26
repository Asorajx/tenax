// Reads Content Security Policy text. Every policy a page sends is enforced, so a weakness only
// counts when all the policies that control scripts allow it.

use std::collections::HashMap;

pub struct Policy {
    directives: HashMap<String, Vec<String>>,
}

impl Policy {
    pub fn read(text: &str) -> Policy {
        let mut directives = HashMap::new();
        for part in text.split(';') {
            let mut words = part.split_ascii_whitespace();
            if let Some(name) = words.next() {
                // Only the first of a repeated directive counts.
                directives
                    .entry(name.to_ascii_lowercase())
                    .or_insert_with(|| words.map(str::to_ascii_lowercase).collect());
            }
        }
        Policy { directives }
    }

    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.directives.get(name).map(Vec::as_slice)
    }

    // What controls scripts, which falls back to default-src.
    pub fn scripts(&self) -> Option<&[String]> {
        self.get("script-src").or_else(|| self.get("default-src"))
    }
}

// The ways a list of script sources lets in scripts the policy was meant to stop.
pub fn weaknesses(sources: &[String]) -> Vec<&'static str> {
    let has = |word: &str| sources.iter().any(|source| source == word);
    let pinned = sources
        .iter()
        .any(|s| s.starts_with("'nonce-") || s.starts_with("'sha"));
    let strict = has("'strict-dynamic'") && pinned;
    let mut found = Vec::new();
    if has("'unsafe-inline'") && !pinned {
        found.push("Allows scripts written into the page");
    }
    if has("'unsafe-eval'") {
        found.push("Allows text to be run as code");
    }
    if !strict && ["*", "https:", "http:", "data:"].iter().any(|w| has(w)) {
        found.push("Allows scripts from almost anywhere");
    }
    found
}
