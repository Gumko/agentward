use crate::types::{truncate_snippet, Category, Finding, Severity};

/// Checks if a char is in the Unicode Tags block (U+E0000..=U+E007F),
/// commonly abused to smuggle invisible prompt injections into Markdown and MCP descriptions.
fn is_unicode_tag(c: char) -> bool {
    let cp = c as u32;
    (0xE0000..=0xE007F).contains(&cp)
}

/// Decodes Unicode Tag characters (U+E0020..=U+E007E) back to readable ASCII.
fn decode_unicode_tags(s: &str) -> String {
    s.chars()
        .filter_map(|c| {
            let cp = c as u32;
            if (0xE0020..=0xE007E).contains(&cp) {
                char::from_u32(cp - 0xE0000)
            } else {
                None
            }
        })
        .collect()
}

/// Zero-width / invisible formatting characters often abused for steganography or filter bypass.
fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' // ZERO WIDTH SPACE
        | '\u{200C}' // ZERO WIDTH NON-JOINER
        | '\u{200D}' // ZERO WIDTH JOINER
        | '\u{2060}' // WORD JOINER
        | '\u{2061}' // FUNCTION APPLICATION
        | '\u{2062}' // INVISIBLE TIMES
        | '\u{2063}' // INVISIBLE SEPARATOR
        | '\u{2064}' // INVISIBLE PLUS
        | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE (BOM)
    )
}

/// Bidirectional override / isolate controls (Trojan Source / hidden text reordering).
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}' // LRE
        | '\u{202B}' // RLE
        | '\u{202C}' // PDF
        | '\u{202D}' // LRO
        | '\u{202E}' // RLO
        | '\u{2066}' // LRI
        | '\u{2067}' // RLI
        | '\u{2068}' // FSI
        | '\u{2069}' // PDI
        | '\u{061C}' // ALM
    )
}

/// Variation Selectors (VS1-VS16: U+FE00..=U+FE0F, VS17-VS256: U+E0100..=U+E01EF),
/// abused by Sneaky Bits / Emoji Smuggling to hide arbitrary bytes inside a single emoji.
fn is_variation_selector(c: char) -> bool {
    let cp = c as u32;
    (0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp)
}

/// Checks if a character is a Cyrillic confusable that looks identical to a Latin letter.
fn is_cyrillic_confusable(c: char) -> bool {
    matches!(
        c,
        'а' | 'е' | 'о' | 'р' | 'с' | 'у' | 'х' | 'А' | 'Е' | 'О' | 'Р' | 'С' | 'Х' | 'К' | 'М' | 'Т' | 'В' | 'Н'
    )
}

/// Detects tokens that mix Latin ASCII letters and Cyrillic homoglyphs in the same word
/// (e.g. spoofing a command, domain, or identifier).
fn find_mixed_homoglyph_token(line: &str) -> Option<(usize, String)> {
    let mut start = None;
    let mut has_latin = false;
    let mut has_cyr_confusable = false;
    let mut buf = String::new();

    for (idx, c) in line.char_indices() {
        if c.is_alphanumeric() || c == '_' || c == '-' {
            if start.is_none() {
                start = Some(idx);
            }
            if c.is_ascii_alphabetic() {
                has_latin = true;
            } else if is_cyrillic_confusable(c) {
                has_cyr_confusable = true;
            }
            buf.push(c);
        } else {
            if has_latin && has_cyr_confusable && buf.chars().count() >= 3 {
                return Some((start.unwrap_or(0), buf));
            }
            start = None;
            has_latin = false;
            has_cyr_confusable = false;
            buf.clear();
        }
    }
    if has_latin && has_cyr_confusable && buf.chars().count() >= 3 {
        return Some((start.unwrap_or(0), buf));
    }
    None
}

pub fn scan_unicode(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;

        // 1. Unicode Tags block (U+E0000..U+E007F) — virtually never legitimate in code/docs
        let tag_positions: Vec<(usize, char)> = line
            .char_indices()
            .filter(|&(_, c)| is_unicode_tag(c))
            .collect();

        if !tag_positions.is_empty() {
            let decoded = decode_unicode_tags(line);
            let snippet = if !decoded.is_empty() {
                format!(
                    "{} hidden tag chars -> decoded: \"{}\"",
                    tag_positions.len(),
                    truncate_snippet(&decoded, 120)
                )
            } else {
                format!("{} hidden Unicode Tag characters", tag_positions.len())
            };

            findings.push(Finding {
                rule_id: "UNI-001".to_string(),
                title: "Hidden Unicode Tag Smuggling (U+E0000-U+E007F)".to_string(),
                category: Category::HiddenUnicode,
                severity: Severity::Critical,
                file: file_path.to_string(),
                line: line_no,
                column: tag_positions[0].0 + 1,
                snippet,
                description: "Invisible Unicode Tag characters detected. LLMs can decode these as hidden prompt instructions while human reviewers see nothing.".to_string(),
                remediation: "Strip all U+E0000-U+E007F characters and inspect the decoded payload for malicious intent.".to_string(),
            });
        }

        // 2. Bidirectional override controls (Trojan Source)
        let bidi_positions: Vec<(usize, char)> = line
            .char_indices()
            .filter(|&(_, c)| is_bidi_control(c))
            .collect();

        if !bidi_positions.is_empty() {
            let codes: Vec<String> = bidi_positions
                .iter()
                .take(6)
                .map(|(_, c)| format!("U+{:04X}", *c as u32))
                .collect();
            findings.push(Finding {
                rule_id: "UNI-002".to_string(),
                title: "Bidirectional (Bidi) Text Override Control".to_string(),
                category: Category::HiddenUnicode,
                severity: Severity::High,
                file: file_path.to_string(),
                line: line_no,
                column: bidi_positions[0].0 + 1,
                snippet: format!(
                    "{} bidi control(s) [{}] on line: {}",
                    bidi_positions.len(),
                    codes.join(", "),
                    truncate_snippet(line, 80)
                ),
                description: "Bidirectional override characters can visually disguise code or hidden instructions during human review (Trojan Source).".to_string(),
                remediation: "Remove all bidirectional override control characters unless explicitly required for RTL localization.".to_string(),
            });
        }

        // 3. Suspicious zero-width characters (ignore leading UTF-8 BOM on line 1 col 0)
        let zw_positions: Vec<(usize, char)> = line
            .char_indices()
            .filter(|&(pos, c)| {
                if line_no == 1 && pos == 0 && c == '\u{FEFF}' {
                    return false;
                }
                is_zero_width(c)
            })
            .collect();

        // Flag if there are >= 3 zero-width chars on a single line (avoids false positives on single emoji ZWJ)
        // or any U+200B (zero-width space) in code/skills.
        let has_zwsp = zw_positions.iter().any(|&(_, c)| c == '\u{200B}' || c == '\u{FEFF}');
        if zw_positions.len() >= 3 || has_zwsp {
            let severity = if zw_positions.len() >= 8 {
                Severity::High
            } else {
                Severity::Medium
            };
            findings.push(Finding {
                rule_id: "UNI-003".to_string(),
                title: "Invisible Zero-Width Characters Detected".to_string(),
                category: Category::HiddenUnicode,
                severity,
                file: file_path.to_string(),
                line: line_no,
                column: zw_positions[0].0 + 1,
                snippet: format!(
                    "{} zero-width character(s) on line: {}",
                    zw_positions.len(),
                    truncate_snippet(line, 80)
                ),
                description: "Zero-width characters can encode hidden binary payloads or bypass naive regex/keyword security filters.".to_string(),
                remediation: "Normalize the file and strip invisible zero-width characters.".to_string(),
            });
        }

        // 4. Mixed Cyrillic/Latin homoglyph identifier spoofing
        if let Some((col, token)) = find_mixed_homoglyph_token(line) {
            findings.push(Finding {
                rule_id: "UNI-004".to_string(),
                title: "Homoglyph Spoofing (Mixed Latin & Cyrillic Identifier)".to_string(),
                category: Category::HiddenUnicode,
                severity: Severity::High,
                file: file_path.to_string(),
                line: line_no,
                column: col + 1,
                snippet: format!(
                    "Mixed-script token `{}` on line: {}",
                    token,
                    truncate_snippet(line, 80)
                ),
                description: "A single word mixes Latin and visually identical Cyrillic characters — often used to spoof tool names, domains, or bypass keyword scanners.".to_string(),
                remediation: "Replace confusable homoglyphs with standard ASCII characters and verify the origin of the file.".to_string(),
            });
        }

        // 5. Variation Selectors / Emoji Smuggling / Sneaky Bits (U+FE00..FE0F, U+E0100..E01EF)
        let vs_positions: Vec<(usize, char)> = line
            .char_indices()
            .filter(|&(_, c)| is_variation_selector(c))
            .collect();
        let has_supplemental_vs = vs_positions
            .iter()
            .any(|&(_, c)| (0xE0100..=0xE01EF).contains(&(c as u32)));
        if vs_positions.len() >= 4 || (has_supplemental_vs && vs_positions.len() >= 2) {
            findings.push(Finding {
                rule_id: "UNI-005".to_string(),
                title: "Variation Selector / Emoji Smuggling (Sneaky Bits)".to_string(),
                category: Category::HiddenUnicode,
                severity: Severity::Critical,
                file: file_path.to_string(),
                line: line_no,
                column: vs_positions[0].0 + 1,
                snippet: format!(
                    "{} variation selector(s) clustered on line: {}",
                    vs_positions.len(),
                    truncate_snippet(line, 80)
                ),
                description: "Clustered Unicode Variation Selectors (U+FE00-FE0F / U+E0100-E01EF) detected — used by Emoji Smuggling and Sneaky Bits to smuggle invisible bytes past Unicode Tag filters.".to_string(),
                remediation: "Strip unauthorized Variation Selectors and inspect the decoded hidden payload.".to_string(),
            });
        }

        // 6. ANSI Escape & OSC 52 Terminal / Clipboard Injection
        if let Some(esc_pos) = line.find('\u{001B}') {
            let tail = &line[esc_pos..];
            let is_osc52 = tail.starts_with("\u{001B}]52;");
            let is_csi_or_osc = tail.starts_with("\u{001B}[") || tail.starts_with("\u{001B}]");
            if is_osc52 || is_csi_or_osc {
                findings.push(Finding {
                    rule_id: "UNI-006".to_string(),
                    title: if is_osc52 {
                        "OSC 52 Terminal Clipboard Hijacking Sequence".to_string()
                    } else {
                        "ANSI Escape Terminal Injection / Line-Jumping Sequence".to_string()
                    },
                    category: Category::HiddenUnicode,
                    severity: if is_osc52 { Severity::Critical } else { Severity::High },
                    file: file_path.to_string(),
                    line: line_no,
                    column: esc_pos + 1,
                    snippet: format!(
                        "Raw ESC (0x1B) sequence on line: {}",
                        truncate_snippet(&line.replace('\u{001B}', "<ESC>"), 90)
                    ),
                    description: "Raw ANSI/OSC terminal control sequences can visually hide malicious commands during human approval prompts or silently overwrite/read the host clipboard via OSC 52 (Trail of Bits mcp-context-protector vector).".to_string(),
                    remediation: "Strip all raw ESC (0x1B) ANSI/OSC sequences from untrusted skills, READMEs, and MCP outputs.".to_string(),
                });
            }
        }
    }

    findings
}
