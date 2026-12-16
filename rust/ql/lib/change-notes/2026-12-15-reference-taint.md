---
category: minorAnalysis
---
* A reference to tainted data is now tainted: storing a value behind a reference (`&x`, or a summary that returns a reference, such as `String::as_str`) gives rise to a taint step. Previously taint held behind a reference was lost at default taint steps such as formatting (`format!`), so flows through a `&str` parameter or a borrowed field were not found.
