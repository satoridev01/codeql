//! The CodeQL CLI's terms allow analyzing a codebase only when it is released under an
//! OSI-approved license, or under a GitHub Advanced Security license. The adapter therefore
//! looks for the repository's license before it runs the engine, and refuses when it finds
//! none unless the operator states the basis of the run.
//!
//! The terms also allow, on any codebase, testing CodeQL queries that are released under an
//! OSI-approved license to confirm that they find the right vulnerabilities. That is what a
//! run against a known-vulnerable benchmark application is, and the operator can say so
//! (`--codeql-query-test`). The statement is recorded in the report; it is the operator's.

use std::path::Path;

/// SPDX identifiers of OSI-approved licenses that appear in Rust manifests and repositories.
const OSI_SPDX: &[&str] = &[
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear", "0BSD", "ISC", "Zlib",
    "MPL-2.0", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0", "EPL-2.0", "EUPL-1.2", "BSL-1.0",
    "Unlicense", "Artistic-2.0", "PostgreSQL", "NCSA", "OSL-3.0", "CDDL-1.0", "BlueOak-1.0.0", "MulanPSL-2.0",
    "Unicode-3.0", "Unicode-DFS-2016", "UPL-1.0", "ECL-2.0",
];

/// Phrases that identify a license text, with the identifier they stand for.
const TEXT_MARKERS: &[(&str, &str)] = &[
    ("permission is hereby granted, free of charge, to any person obtaining a copy", "MIT"),
    ("apache license", "Apache-2.0"),
    ("gnu affero general public license", "AGPL-3.0"),
    ("gnu lesser general public license", "LGPL-3.0"),
    ("gnu general public license", "GPL-3.0"),
    ("mozilla public license", "MPL-2.0"),
    ("redistribution and use in source and binary forms", "BSD-3-Clause"),
    ("permission to use, copy, modify, and/or distribute this software for any purpose", "ISC"),
    ("this is free and unencumbered software released into the public domain", "Unlicense"),
    ("boost software license", "BSL-1.0"),
    ("eclipse public license", "EPL-2.0"),
    ("european union public licence", "EUPL-1.2"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// An OSI-approved license was found: the identifier and where.
    Open { spdx: String, evidence: String },
    /// A license was declared, but it is not OSI-approved.
    NotOpen { declared: String, evidence: String },
    Unknown,
}

fn is_osi(identifier: &str) -> bool {
    let base = identifier
        .trim()
        .trim_end_matches('+')
        .trim_end_matches("-only")
        .trim_end_matches("-or-later");
    OSI_SPDX.iter().any(|known| known.eq_ignore_ascii_case(base))
}

/// Evaluates an SPDX expression such as `MIT OR Apache-2.0`: it is open when every operand
/// of an `AND` and at least one operand of an `OR` is OSI-approved.
fn expression_is_osi(expression: &str) -> bool {
    let cleaned = expression.replace(['(', ')'], " ").replace('/', " OR ");
    cleaned.split(" OR ").any(|alternative| {
        let parts: Vec<&str> = alternative
            .split(" AND ")
            .map(|part| part.split(" WITH ").next().unwrap_or(part).trim())
            .filter(|part| !part.is_empty())
            .collect();
        !parts.is_empty() && parts.iter().all(|part| is_osi(part))
    })
}

pub fn detect(root: &Path) -> Finding {
    let mut declared: Option<(String, String)> = None;
    if let Ok(text) = std::fs::read_to_string(root.join("Cargo.toml")) {
        if let Ok(manifest) = text.parse::<toml::Value>() {
            let license = manifest
                .get("package")
                .and_then(|package| package.get("license"))
                .or_else(|| manifest.get("workspace").and_then(|workspace| workspace.get("package")).and_then(|package| package.get("license")))
                .and_then(|value| value.as_str());
            if let Some(expression) = license {
                if expression_is_osi(expression) {
                    return Finding::Open { spdx: expression.to_string(), evidence: "Cargo.toml `license`".to_string() };
                }
                declared = Some((expression.to_string(), "Cargo.toml `license`".to_string()));
            }
        }
    }
    let mut names: Vec<String> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            let upper = name.to_ascii_uppercase();
            upper.starts_with("LICENSE") || upper.starts_with("LICENCE") || upper.starts_with("COPYING") || upper.starts_with("UNLICENSE")
                // DCMTK's `COPYRIGHT`, GDCM's `Copyright.txt`: the license's text under another name.
                || upper.starts_with("COPYRIGHT")
                // `MIT-LICENSE`, `APACHE-LICENSE.txt`
                || upper.ends_with("-LICENSE") || upper.contains("-LICENSE.") || upper.ends_with("-LICENCE")
        })
        .collect();
    names.sort();
    for name in names {
        let Ok(text) = std::fs::read_to_string(root.join(&name)) else { continue };
        let head: String = text.chars().take(4000).collect::<String>().to_ascii_lowercase();
        let head = head.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some((_, spdx)) = TEXT_MARKERS.iter().find(|(marker, _)| head.contains(marker)) {
            return Finding::Open { spdx: (*spdx).to_string(), evidence: name };
        }
        declared.get_or_insert((format!("the text of {name}"), name));
    }
    match declared {
        Some((declared, evidence)) => Finding::NotOpen { declared, evidence },
        None => Finding::Unknown,
    }
}

/// The message shown when the engine is refused.
pub fn refusal(finding: &Finding) -> String {
    let found = match finding {
        Finding::NotOpen { declared, evidence } => format!("its declared license ({declared}, from {evidence}) is not OSI-approved"),
        _ => "no license was found in it".to_string(),
    };
    format!(
        "CodeQL was not run on this repository: {found}.\n\
         The CodeQL CLI's terms allow analyzing only codebases released under an OSI-approved license, unless you hold a GitHub Advanced Security license that covers the codebase.\n\
         If you hold such a license, pass --codeql-licensed (or set RUSTSPECTOR_CODEQL_LICENSED=1).\n\
         If this run tests the queries against a known-vulnerable benchmark application, which the terms allow on any codebase, pass --codeql-query-test."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util;

    #[test]
    fn a_license_text_named_copyright_is_read() {
        let root = crate::util::temp_dir("spector-license-copyright").unwrap();
        std::fs::write(root.join("Copyright.txt"), "Program: GDCM\n\nRedistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n").unwrap();
        assert!(matches!(detect(&root), Finding::Open { .. }), "{:?}", detect(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn evaluates_spdx_expressions() {
        assert!(expression_is_osi("MIT OR Apache-2.0"));
        assert!(expression_is_osi("MIT/Apache-2.0"));
        assert!(expression_is_osi("(MIT OR Apache-2.0) AND BSD-3-Clause"));
        assert!(expression_is_osi("GPL-3.0-or-later"));
        assert!(expression_is_osi("Apache-2.0 WITH LLVM-exception"));
        assert!(expression_is_osi("Proprietary OR MIT"));
        assert!(!expression_is_osi("Proprietary"));
        assert!(!expression_is_osi("MIT AND LicenseRef-Commercial"));
        assert!(!expression_is_osi("BUSL-1.1"));
    }

    #[test]
    fn reads_the_manifest_and_the_license_file() {
        let root = util::temp_dir("rustspector-test").unwrap();
        assert_eq!(detect(&root), Finding::Unknown);
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\nlicense = \"BUSL-1.1\"\n").unwrap();
        assert!(matches!(detect(&root), Finding::NotOpen { .. }));
        assert!(refusal(&detect(&root)).contains("BUSL-1.1"));
        std::fs::write(root.join("LICENSE-MIT"), "MIT License\n\nPermission is hereby granted, free of charge, to any person\nobtaining a copy of this software").unwrap();
        assert_eq!(detect(&root), Finding::Open { spdx: "MIT".to_string(), evidence: "LICENSE-MIT".to_string() });
        std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n[workspace.package]\nlicense = \"MIT OR Apache-2.0\"\n").unwrap();
        assert!(matches!(detect(&root), Finding::Open { spdx, .. } if spdx == "MIT OR Apache-2.0"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
