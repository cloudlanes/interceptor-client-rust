//! Matching server frames against a vector's patterns, and the values a vector carries from one
//! step to the next.
//!
//! A pattern is an Ion value read the same way as a frame, with four special forms:
//!
//! | Pattern | Matches |
//! |---|---|
//! | `'$any'` | any value; the field must be present |
//! | `'$absent'` | only a field that is not there |
//! | `bind::name` | any value, which is kept under `name` |
//! | `ref::name` | the value kept under `name` (also in `send` steps) |
//!
//! Otherwise a pattern matches a value of the same Ion type and annotations, and:
//!
//! - a struct matches when each of its fields matches the value's field of that name; fields the
//!   pattern leaves out are not checked, as a newer server may add fields (`ion-protocol.md`
//!   § Versioning);
//! - a list or s-expression matches one of the same length, element by element;
//! - any other value matches an equal one. A symbol never equals a string.
//!
//! The same rules as interceptor-server's reference matcher (`crates/conformance/src/pattern.rs`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ion_rs::{Element, IonType, Sequence, Struct};

/// The wildcard.
pub const ANY: &str = "$any";
/// A field that must not be there.
pub const ABSENT: &str = "$absent";
/// The annotation that keeps a value.
pub const BIND: &str = "bind";
/// The annotation that uses a kept value.
pub const REF: &str = "ref";

/// The values a vector kept so far, by name.
#[derive(Debug, Clone, Default)]
pub struct Bindings(BTreeMap<String, Element>);

impl Bindings {
    /// The value kept under `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Element> {
        self.0.get(name)
    }

    /// `value` with every `ref::name` replaced by its kept value.
    ///
    /// # Errors
    ///
    /// A `ref` to a name nothing was kept under.
    pub fn substitute(&self, value: &Element) -> Result<Element, String> {
        if let Some(name) = special(value, REF) {
            return self
                .0
                .get(name)
                .cloned()
                .ok_or_else(|| format!("ref::{name} before any bind::{name}"));
        }
        rebuild(value, |child| self.substitute(child))
    }
}

/// The name of `bind::name` / `ref::name` when `value` is that form of `annotation`.
fn special<'a>(value: &'a Element, annotation: &str) -> Option<&'a str> {
    (value.annotations().len() == 1
        && value.annotations().first() == Some(annotation)
        && value.ion_type() == IonType::Symbol)
        .then(|| value.as_text())
        .flatten()
}

fn is_symbol(value: &Element, text: &str) -> bool {
    value.annotations().is_empty()
        && value.ion_type() == IonType::Symbol
        && value.as_text() == Some(text)
}

/// `value` with each child replaced by `f(child)`, keeping its annotations.
fn rebuild(
    value: &Element,
    mut f: impl FnMut(&Element) -> Result<Element, String>,
) -> Result<Element, String> {
    let rebuilt: Element = match value.ion_type() {
        IonType::Struct if !value.is_null() => {
            let fields = value.as_struct().unwrap_or_else(|| unreachable!());
            let mut builder = Struct::builder();
            for (name, child) in fields.fields() {
                builder = builder.with_field(name.clone(), f(child)?);
            }
            builder.build().into()
        }
        IonType::List | IonType::SExp if !value.is_null() => {
            let items = value.as_sequence().unwrap_or_else(|| unreachable!());
            let children = items
                .elements()
                .map(&mut f)
                .collect::<Result<Vec<_>, _>>()?;
            let builder = Sequence::builder().push_all(children);
            if value.ion_type() == IonType::List {
                builder.build_list().into()
            } else {
                builder.build_sexp().into()
            }
        }
        _ => return Ok(value.clone()),
    };
    Ok(rebuilt.with_annotations(value.annotations().clone()))
}

/// Matches `actual` against `pattern` (module docs), keeping `bind` values in `bindings`.
///
/// # Errors
///
/// Where and how they differ, as `path: why`.
pub fn matches(pattern: &Element, actual: &Element, bindings: &mut Bindings) -> Result<(), String> {
    matches_at(pattern, actual, bindings, &mut String::new())
}

fn matches_at(
    pattern: &Element,
    actual: &Element,
    bindings: &mut Bindings,
    path: &mut String,
) -> Result<(), String> {
    let here = |why: String, path: &str| {
        Err(format!(
            "{}: {why}",
            if path.is_empty() { "." } else { path }
        ))
    };
    if is_symbol(pattern, ANY) {
        return Ok(());
    }
    if let Some(name) = special(pattern, BIND) {
        bindings.0.insert(name.to_owned(), actual.clone());
        return Ok(());
    }
    if let Some(name) = special(pattern, REF) {
        let Some(kept) = bindings.get(name).cloned() else {
            return here(format!("ref::{name} before any bind::{name}"), path);
        };
        return matches_at(&kept, actual, bindings, path);
    }
    if pattern.annotations() != actual.annotations() {
        return here(
            format!(
                "annotations {:?}, expected {:?}",
                annotations(actual),
                annotations(pattern)
            ),
            path,
        );
    }
    if pattern.ion_type() != actual.ion_type() || pattern.is_null() != actual.is_null() {
        return here(format!("{actual}, expected {pattern}"), path);
    }
    match (pattern.as_struct(), actual.as_struct()) {
        (Some(expected), Some(got)) => {
            for (name, value) in expected.fields() {
                let name = name.text().unwrap_or_default();
                let len = path.len();
                path.push('.');
                path.push_str(name);
                let result = match got.get(name) {
                    None if is_symbol(value, ABSENT) => Ok(()),
                    None => here("missing".to_owned(), path),
                    Some(found) if is_symbol(value, ABSENT) => {
                        here(format!("{found}, expected no such field"), path)
                    }
                    Some(found) => matches_at(value, found, bindings, path),
                };
                path.truncate(len);
                result?;
            }
            return Ok(());
        }
        (None, None) => {}
        _ => return here(format!("{actual}, expected {pattern}"), path),
    }
    match (pattern.as_sequence(), actual.as_sequence()) {
        (Some(expected), Some(got)) => {
            if expected.len() != got.len() {
                return here(
                    format!("{} elements, expected {}", got.len(), expected.len()),
                    path,
                );
            }
            for (i, (value, found)) in expected.elements().zip(got.elements()).enumerate() {
                let len = path.len();
                let _ = write!(path, "[{i}]");
                let result = matches_at(value, found, bindings, path);
                path.truncate(len);
                result?;
            }
            Ok(())
        }
        _ if pattern == actual => Ok(()),
        _ => here(format!("{actual}, expected {pattern}"), path),
    }
}

fn annotations(value: &Element) -> Vec<String> {
    value
        .annotations()
        .iter()
        .map(|a| a.text().unwrap_or_default().to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rstest::rstest;

    use super::*;

    fn ion(text: &str) -> Element {
        Element::read_one(text.as_bytes()).unwrap()
    }

    #[rstest]
    #[case::equal(
        "Flow::{ link_id: 1, credit: 5 }",
        "Flow::{ link_id: 1, credit: 5 }",
        None
    )]
    #[case::extra_fields_allowed(
        "Sent::{ delivery_id: 1 }",
        "Sent::{ delivery_id: 1, stored: [] }",
        None
    )]
    #[case::any("Sent::{ stored: '$any' }", "Sent::{ stored: [1, 2] }", None)]
    #[case::any_needs_the_field("Sent::{ stored: '$any' }", "Sent::{}", Some(".stored: missing"))]
    #[case::absent("Sent::{ unroutable: '$absent' }", "Sent::{ delivery_id: 1 }", None)]
    #[case::absent_but_there(
        "Sent::{ unroutable: '$absent' }",
        "Sent::{ unroutable: true }",
        Some(".unroutable: true, expected no such field")
    )]
    #[case::wrong_type_annotation("Sent::{}", "Error::{}", Some(".: annotations"))]
    #[case::wrong_value(
        "Flow::{ credit: 5 }",
        "Flow::{ credit: 6 }",
        Some(".credit: 6, expected 5")
    )]
    #[case::symbol_is_not_string(
        "Authenticate::{ kind: sas }",
        "Authenticate::{ kind: \"sas\" }",
        Some(".kind:")
    )]
    #[case::list_length(
        "Sent::{ stored: [1] }",
        "Sent::{ stored: [1, 2] }",
        Some(".stored: 2 elements, expected 1")
    )]
    #[case::nested(
        "{ a: [ { b: 1 } ] }",
        "{ a: [ { b: 2 } ] }",
        Some(".a[0].b: 2, expected 1")
    )]
    fn patterns(#[case] pattern: &str, #[case] actual: &str, #[case] error: Option<&str>) {
        let result = matches(&ion(pattern), &ion(actual), &mut Bindings::default());
        match (result, error) {
            (Ok(()), None) => {}
            (Err(got), Some(want)) => assert!(got.contains(want), "{got} vs {want}"),
            (got, want) => panic!("{pattern} vs {actual}: got {got:?}, want {want:?}"),
        }
    }

    #[test]
    fn bound_values_are_used_again() {
        let mut bindings = Bindings::default();
        matches(
            &ion("Deliver::{ lock_token: bind::lock }"),
            &ion("Deliver::{ lock_token: { partition_id: 0, sequence_number: 7 } }"),
            &mut bindings,
        )
        .unwrap();
        let settle = bindings
            .substitute(&ion("Settle::{ lock_token: ref::lock, outcome: accepted }"))
            .unwrap();
        assert_eq!(
            settle,
            ion(
                "Settle::{ lock_token: { partition_id: 0, sequence_number: 7 }, outcome: accepted }"
            )
        );
        assert!(
            matches(
                &ion("Settled::{ lock_token: ref::lock }"),
                &ion("Settled::{ lock_token: { partition_id: 0, sequence_number: 8 } }"),
                &mut bindings
            )
            .is_err()
        );
        assert!(
            Bindings::default()
                .substitute(&ion("ref::nothing"))
                .is_err()
        );
    }

    fn value() -> impl Strategy<Value = Element> {
        let leaf = prop_oneof![
            any::<i64>().prop_map(Element::int),
            "[a-z]{0,4}".prop_map(Element::string),
            "[a-z]{1,4}".prop_map(Element::symbol),
            any::<bool>().prop_map(Element::boolean),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(|items| Sequence::builder(
                )
                .push_all(items)
                .build_list()
                .into()),
                proptest::collection::btree_map("[a-z]{1,3}", inner, 0..4).prop_map(|fields| {
                    let mut builder = Struct::builder();
                    for (name, value) in fields {
                        builder = builder.with_field(name, value);
                    }
                    Element::from(builder.build())
                }),
            ]
        })
    }

    proptest! {
        // A test target outside `src/` and `tests/` has no place for regression files.
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

        /// Every value matches itself, substitution without refs changes nothing, and a value
        /// read back from its own Ion text matches it.
        #[test]
        fn values_match_themselves(value in value()) {
            prop_assert!(matches(&value, &value, &mut Bindings::default()).is_ok());
            prop_assert_eq!(Bindings::default().substitute(&value).unwrap(), value.clone());
            let text = value.encode_as(ion_rs::v1_0::Text).unwrap();
            let read = Element::read_one(text.as_bytes()).unwrap();
            prop_assert!(matches(&value, &read, &mut Bindings::default()).is_ok());
        }
    }
}
