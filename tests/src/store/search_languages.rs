/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A PostgreSQL text search finds a word in every document that contains it,
//! whichever language the document was indexed in. The language is detected
//! from each document's own text, so a search can't know it: "belle" is
//! stored as "bell" in an English message and as "bel" in one taken for
//! French. It finds only those: "study" is "stud" in Lithuanian, which is
//! another word. And text too long for one tsvector is indexed up to where
//! it fits.

use crate::utils::storage::build_data_store;
use nlp::language::Language;
use registry::schema::structs::DataStore;
use store::{
    SearchStore, Store,
    roaring::RoaringBitmap,
    search::{EmailSearchField, IndexDocument, SearchField, SearchFilter, SearchQuery},
    write::SearchIndex,
};

const SCHEMA: &str = "search_languages_test";
const ACCOUNT_ID: u32 = 1;

const LANGUAGES: &[Language] = &[
    Language::English,
    Language::French,
    Language::German,
    Language::Dutch,
    Language::Danish,
    Language::Swedish,
    Language::Bokmal,
    Language::Finnish,
    Language::Spanish,
    Language::Italian,
    Language::Portuguese,
    Language::Romanian,
    Language::Hungarian,
    Language::Turkish,
    Language::Indonesian,
    Language::Lithuanian,
    Language::Catalan,
    // No PostgreSQL configuration: stored unstemmed
    Language::Polish,
];

const TEXT: &str = "Belle wanted to undeceive them: a separate shape, a stud and a ball, \
                    see https://shop.example/storms/index.html";

#[tokio::test(flavor = "multi_thread")]
pub async fn postgres_search_languages() {
    println!("Running PostgreSQL search language test...");

    // Work in a schema of our own so the shared search tables are untouched
    let admin = Store::build(build_data_store("PostgreSql", "").await)
        .await
        .expect("Failed to connect to PostgreSQL");
    for query in [
        format!("DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"),
        format!("CREATE SCHEMA {SCHEMA}"),
    ] {
        admin.sql_query::<usize>(&query, vec![]).await.unwrap();
    }
    let DataStore::PostgreSql(mut config) = build_data_store("PostgreSql", "").await else {
        unreachable!()
    };
    config.options = Some(format!("-c search_path={SCHEMA}"));
    let search = SearchStore::Store(
        Store::build(DataStore::PostgreSql(config))
            .await
            .expect("Failed to connect to PostgreSQL"),
    );
    search.create_indexes().await.unwrap();

    // The same text, indexed once in each language
    let mut documents = Vec::new();
    for (document_id, language) in LANGUAGES.iter().enumerate() {
        let mut document = IndexDocument::new(SearchIndex::Email)
            .with_account_id(ACCOUNT_ID)
            .with_document_id(document_id as u32);
        document.index_text(EmailSearchField::Subject, "Storms", *language);
        document.index_text(EmailSearchField::Body, TEXT, *language);
        documents.push(document);
    }
    search.index(documents).await.unwrap();

    let everything = (0..LANGUAGES.len() as u32).collect::<Vec<_>>();
    let nothing = Vec::new();
    for query_language in [Language::English, Language::French, Language::Polish] {
        for (filters, expected) in [
            // Single words
            (body("belle", query_language), &everything),
            (body("separate", query_language), &everything),
            (body("undeceive", query_language), &everything),
            (body("SHAPE", query_language), &everything),
            (body("absent", query_language), &nothing),
            // Not the words another language would shorten to these
            (body("study", query_language), &nothing),
            (body("ballots", query_language), &nothing),
            // All the words have to be there
            (body("shape belle", query_language), &everything),
            (body("shape absent", query_language), &nothing),
            // A phrase keeps its order
            (phrase("separate shape", query_language), &everything),
            (phrase("shape separate", query_language), &nothing),
            // Words inside a URL, and a URL as the query
            (body("storms", query_language), &everything),
            (body("shop.example/storms", query_language), &everything),
            (
                vec![SearchFilter::has_text(
                    EmailSearchField::Subject,
                    "storms",
                    query_language,
                )],
                &everything,
            ),
            // Nothing to look for matches nothing, and its opposite everything
            (body("!!!", query_language), &nothing),
            (not(body("!!!", query_language)), &everything),
            (not(body("belle", query_language)), &nothing),
            (not(body("absent", query_language)), &everything),
        ] {
            let mut all_filters = vec![SearchFilter::eq(SearchField::AccountId, ACCOUNT_ID)];
            let description = format!("{query_language:?} {filters:?}");
            all_filters.extend(filters);
            let mut found = search
                .query_account(
                    SearchQuery::new(SearchIndex::Email)
                        .with_filters(all_filters)
                        .with_mask(RoaringBitmap::from_iter(everything.iter().copied())),
                )
                .await
                .unwrap();
            found.sort_unstable();
            assert_eq!(
                &found,
                expected,
                "{description}: found {:?}",
                found
                    .iter()
                    .map(|id| LANGUAGES[*id as usize])
                    .collect::<Vec<_>>()
            );
        }
    }

    // Different words for more than a megabyte, with and without a URL: the
    // start of the text is found, in a language with its own stems and without
    for (n, (language, url)) in [
        (Language::French, ""),
        (Language::French, "https://shop.example/storms "),
        (Language::English, "https://shop.example/storms "),
        (Language::Polish, "https://shop.example/storms "),
    ]
    .into_iter()
    .enumerate()
    {
        let document_id = 1000 + n as u32;
        let mut text = format!("Belle {url}");
        for word in 0..160_000 {
            text.push_str(&format!("w{word:x}x "));
        }
        assert!(text.len() > 1_048_576);
        let mut document = IndexDocument::new(SearchIndex::Email)
            .with_account_id(ACCOUNT_ID)
            .with_document_id(document_id);
        document.index_text(EmailSearchField::Body, &text, language);
        search
            .index(vec![document])
            .await
            .unwrap_or_else(|err| panic!("{language:?} {url:?}: {err:?}"));
        let mut filters = vec![SearchFilter::eq(SearchField::AccountId, ACCOUNT_ID)];
        // French has no room left for a copy, so it's found by its own stems
        filters.extend(body("belle", language));
        assert_eq!(
            search
                .query_account(
                    SearchQuery::new(SearchIndex::Email)
                        .with_filters(filters)
                        .with_mask(RoaringBitmap::from_iter([document_id])),
                )
                .await
                .unwrap(),
            vec![document_id],
            "{language:?} {url:?}"
        );
    }

    admin
        .sql_query::<usize>(&format!("DROP SCHEMA {SCHEMA} CASCADE"), vec![])
        .await
        .unwrap();
}

fn body(text: &str, language: Language) -> Vec<SearchFilter> {
    vec![SearchFilter::has_text(
        EmailSearchField::Body,
        text,
        language,
    )]
}

fn phrase(text: &str, language: Language) -> Vec<SearchFilter> {
    // Quoted text is searched as a phrase
    body(&format!("\"{text}\""), language)
}

fn not(filters: Vec<SearchFilter>) -> Vec<SearchFilter> {
    let mut result = vec![SearchFilter::Not];
    result.extend(filters);
    result.push(SearchFilter::End);
    result
}
