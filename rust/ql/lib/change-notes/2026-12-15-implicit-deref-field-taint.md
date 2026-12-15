---
category: minorAnalysis
---
* Taint now flows through a field read that uses an implicit dereference, for example `params.name` where `params` is an `actix_web::web::Query<T>`. Queries that track untrusted data may find more results in handlers that read their extractors this way.
